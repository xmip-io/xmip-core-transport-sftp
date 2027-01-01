//! The kept SSH connection, shared by the pool and the arrivals of the
//! receive that listed on it.
//!
//! A receive lists and claims over one channel (the file family's claim,
//! `transport::claim`, in SFTP's words, `site.rs`) and hands each claimed
//! file back unread. The channel stays open until every arrival of that
//! receive has its verdict: its body reads the file a request's worth at a
//! time (`READ`) as the runtime asks, and its verdict is told over the same
//! channel — `Accepted` removes the claimed file, `Refused` and `Failed`
//! rename it back under its dropped name, one let go without a verdict too
//! — so no round trip is added to what the receive did when it took and
//! removed every file itself. The library's channel borrows its connection,
//! so the channel is held by one thread for the receive — the harvest — and
//! the arrivals ask it, through a channel of one; it ends, and the
//! connection goes back to the pool, at the last verdict
//! (`transport::together`). A send that finds the connection lent to a
//! harvest fails, and the pool opens it one of its own.

use std::sync::mpsc::{Receiver, RecvError, SendError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use xcore::lock::Locked;

use transport::body::chunked;
use transport::claim::{Claiming, Taken};
use transport::error::{Result, TransportError, classify, protocol_error};
use transport::pool::Pooled;
use transport::together::together;
use transport::{Acknowledgement, Arrived, Verdict};

use crate::client::Client;
use crate::site::SftpSite;
use crate::subsystem::{Sftp, Stamp};

/// Where the client is.
#[derive(Debug)]
enum Line {
    Here(Client),
    /// Lent to the harvest of a receive whose arrivals await their verdict.
    Harvesting,
    /// Gone: a harvest's connection broke.
    Broken,
}

/// A connected, authenticated client, kept by the pool and lent to one
/// receive's harvest at a time.
#[derive(Clone, Debug)]
pub struct Connection(Arc<Mutex<Line>>);

/// What an arrival asks of its harvest.
enum Request {
    /// The file's chunks, in order, `None` after the last.
    Read(String, SyncSender<Result<Option<Vec<u8>>>>),
    /// The verdict on a claimed file, `None` where it was let go without
    /// one.
    Told(String, Option<Verdict>, SyncSender<Result<()>>),
    /// Every arrival has its verdict: close the channel, give the client
    /// back, then say so.
    Finish(SyncSender<()>),
}

/// How a harvest's channel ended.
enum Ended {
    /// Nothing was claimed.
    Empty,
    /// The arrivals were answered; the last asked to be told when the
    /// client is back.
    Answered(Option<SyncSender<()>>),
}

impl Connection {
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self(Arc::new(Mutex::new(Line::Here(client))))
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.0.locked()
    }

    /// Run `act` on the client while it is not lent to a harvest.
    ///
    /// # Errors
    /// Where the client is lent or broken — the pool then opens a
    /// connection of its own — or as `act`.
    pub fn with<T>(&self, act: impl FnOnce(&mut Client) -> Result<T>) -> Result<T> {
        match &mut *self.line() {
            Line::Here(client) => act(client),
            Line::Harvesting => Err(TransportError::retryable(
                "the connection is lent to a receive whose files await their verdict",
            )),
            Line::Broken => Err(protocol_error("the connection broke during a receive")),
        }
    }

    /// List and claim at most `most` of `directory` — a path from where the
    /// login lands, empty for there — on a channel of its own, as `claiming`
    /// claims, the rest left for a later harvest, and hand back each claimed
    /// file as an arrival read and told over that channel: `origin` makes
    /// its origin from its dropped name.
    ///
    /// # Errors
    /// Where the client is lent or broken, or the listing failed.
    pub fn harvest(
        &self,
        (directory, origin): (&str, impl Fn(&str) -> String),
        claiming: &Claiming<Stamp>,
        most: usize,
    ) -> Result<Vec<Arrived>> {
        let lent = std::mem::replace(&mut *self.line(), Line::Harvesting);
        let client = match lent {
            Line::Here(client) => client,
            other => {
                *self.line() = other;
                return self.with(|_| Ok(Vec::new()));
            }
        };
        let (listed, taken) = sync_channel(1);
        let (asking, requests) = channel();
        let line = Arc::clone(&self.0);
        let (claims, directory) = (claiming.clone(), directory.to_string());
        std::thread::Builder::new()
            .name("sftp-harvest".to_string())
            .spawn(move || {
                let over = (&*line, directory.as_str());
                harvesting(client, over, most, &claims, &listed, &requests);
            })
            .map_err(|e| classify("starting a harvest", &e))?;
        let taken = taken
            .recv()
            .map_err(|RecvError| protocol_error("the harvest ended before it listed"))??;
        if taken.is_empty() {
            return Ok(Vec::new());
        }
        let claimed: Arc<Vec<String>> = Arc::new(taken.iter().map(|t| t.claimed.clone()).collect());
        let (telling, finishing, letting_go) =
            (asking.clone(), asking.clone(), Arc::clone(&claimed));
        // The last verdict, or the last let go without one, returns what
        // was let go, ends the harvest and waits until the client is back,
        // so the receive after finds it (`transport::together`).
        let acknowledgements = together(
            taken.len(),
            move |at, verdict| match claimed.get(at) {
                Some(claimed) => told(&telling, claimed, Some(verdict)),
                None => Err(protocol_error("a verdict on no file this receive claimed")),
            },
            move |verdicts| {
                for (verdict, claimed) in verdicts.iter().zip(letting_go.iter()) {
                    if verdict.is_none() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "a return the far end refuses is held by the claim and \
                                      tried again; one a broken harvest never made lies \
                                      claimed until its node starts again"
                        )]
                        let _ = told(&finishing, claimed, None);
                    }
                }
                finish(&finishing);
                Ok(())
            },
        );
        Ok(taken
            .into_iter()
            .zip(acknowledgements)
            .map(
                |(
                    Taken {
                        dropped,
                        claimed,
                        modified,
                    },
                    told,
                )| {
                    // The name it was dropped under, which the Message Context
                    // keeps for a send to write it by (ADR-0024, amendment
                    // 2026-10-20), as a file dropped in a folder carries it.
                    let from = origin(&dropped);
                    arrival(from, claimed, &asking, told)
                        .named(dropped)
                        .written_at(modified)
                },
            )
            .collect())
    }
}

impl Pooled for Connection {
    /// A connection lent to a harvest is kept: it comes back when the
    /// harvest's arrivals are let go.
    fn usable(&mut self) -> bool {
        match &mut *self.line() {
            Line::Here(client) => client.usable(),
            Line::Harvesting => true,
            Line::Broken => false,
        }
    }
}

/// The harvest's thread: list and claim in `directory`, answer the arrivals
/// until the last is let go, close the channel, and give the client back to
/// `line`. An empty harvest, and the last arrival's finish, are answered
/// once the client is back, so the next receive finds it.
fn harvesting(
    mut client: Client,
    (line, directory): (&Mutex<Line>, &str),
    most: usize,
    claiming: &Claiming<Stamp>,
    listed: &SyncSender<Result<Vec<Taken>>>,
    requests: &Receiver<Request>,
) {
    let harvested = client.with_subsystem(directory, |sftp| {
        let taken = claiming.take(&SftpSite::new(sftp), most)?;
        if taken.is_empty() {
            return Ok(Ended::Empty);
        }
        // The receive is waiting for it; nothing else can fail this send.
        reply(listed, Ok(taken));
        answering(sftp, claiming, requests).map(Ended::Answered)
    });
    let mut kept = line.locked();
    match harvested {
        Ok(ended) => {
            *kept = Line::Here(client);
            drop(kept);
            match ended {
                Ended::Empty => reply(listed, Ok(Vec::new())),
                Ended::Answered(Some(finished)) => reply(&finished, ()),
                Ended::Answered(None) => {}
            }
        }
        Err(error) => {
            *kept = Line::Broken;
            drop(kept);
            // Where the names went out already, nobody waits for this.
            reply(listed, Err(error));
        }
    }
}

/// `answer` sent to whoever asked through `asker`.
fn reply<T>(asker: &SyncSender<T>, answer: T) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a send fails only where the asker let its end go, and then nobody waits for \
                  the answer"
    )]
    let _ = asker.send(answer);
}

/// Answer what the arrivals ask, one at a time, until the last is let go:
/// what to tell once the client is back, where the last asked.
fn answering(
    sftp: &mut Sftp<'_, '_>,
    claiming: &Claiming<Stamp>,
    requests: &Receiver<Request>,
) -> Result<Option<SyncSender<()>>> {
    while let Ok(request) = requests.recv() {
        match request {
            Request::Read(name, chunks) => reading(sftp, &name, &chunks)?,
            Request::Told(claimed, verdict, done) => {
                let site = SftpSite::new(sftp);
                reply(&done, claiming.told(&site, &claimed, verdict));
            }
            Request::Finish(finished) => return Ok(Some(finished)),
        }
    }
    Ok(None)
}

/// Read `name` to its end into `chunks`, or until its body is let go; the
/// handle is closed either way. A refusal of the file is the body's; a
/// close that fails ends the harvest.
fn reading(
    sftp: &mut Sftp<'_, '_>,
    name: &str,
    chunks: &SyncSender<Result<Option<Vec<u8>>>>,
) -> Result<()> {
    let handle = match sftp.open_for_reading(name) {
        Ok(handle) => handle,
        Err(error) => {
            reply(chunks, Err(error));
            return Ok(());
        }
    };
    let mut offset = 0u64;
    let ended = loop {
        match sftp.read_at(&handle, offset) {
            Ok(Some(chunk)) => {
                let past = u64::try_from(chunk.len())
                    .ok()
                    .and_then(|read| offset.checked_add(read));
                let Some(past) = past else {
                    break Some(Err(protocol_error("a file longer than SFTP's 2^64 bytes")));
                };
                offset = past;
                if chunks.send(Ok(Some(chunk))).is_err() {
                    break None;
                }
            }
            Ok(None) => break Some(Ok(None)),
            Err(error) => break Some(Err(error)),
        }
    };
    sftp.close(&handle)?;
    if let Some(ended) = ended {
        reply(chunks, ended);
    }
    Ok(())
}

/// Tell the harvest the verdict on `claimed`.
fn told(asking: &Sender<Request>, claimed: &str, verdict: Option<Verdict>) -> Result<()> {
    let (done, answer) = sync_channel(1);
    asking
        .send(Request::Told(claimed.to_string(), verdict, done))
        .map_err(|SendError(_)| {
            protocol_error("the receive's channel closed before the verdict")
        })?;
    answer
        .recv()
        .map_err(|RecvError| protocol_error("the receive's channel closed during the verdict"))?
}

/// End the harvest, and wait until the client is back.
fn finish(asking: &Sender<Request>) {
    let (done, finished) = sync_channel(1);
    if asking.send(Request::Finish(done)).is_ok() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an error is a harvest already ended: nothing to wait for"
        )]
        let _ = finished.recv();
    }
}

/// One claimed file: read through the harvest as the runtime asks, its
/// verdict given by `acknowledgement`.
fn arrival(
    origin: String,
    claimed: String,
    asking: &Sender<Request>,
    acknowledgement: Acknowledgement,
) -> Arrived {
    let mut fetch = Fetch {
        asking: asking.clone(),
        name: claimed,
        chunks: None,
    };
    Arrived::new(origin, chunked(move || fetch.next_chunk()), acknowledgement).detected()
}

/// One file's body: asked of the harvest on the first read, a chunk at a
/// time after.
struct Fetch {
    asking: Sender<Request>,
    name: String,
    chunks: Option<Receiver<Result<Option<Vec<u8>>>>>,
}

impl Fetch {
    /// The next chunk the harvest read, `None` at the end.
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let chunks = if let Some(chunks) = &self.chunks {
            chunks
        } else {
            // The name goes with the one request that reads it: a send that
            // fails found the harvest gone, and every later one would too.
            let (chunks, receiving) = sync_channel(1);
            self.asking
                .send(Request::Read(std::mem::take(&mut self.name), chunks))
                .map_err(|SendError(_)| protocol_error("the receive's channel closed"))?;
            self.chunks.insert(receiving)
        };
        chunks
            .recv()
            .map_err(|RecvError| protocol_error("the receive's channel closed mid-read"))?
    }
}
