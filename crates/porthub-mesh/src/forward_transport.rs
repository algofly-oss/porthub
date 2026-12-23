//! TCP multiplexing over an authenticated PortHub byte stream.
//! Dropping either command endpoint closes its listener and all child streams.
use anyhow::{bail, ensure, Context, Result};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const LIMIT: usize = 128;
const CHUNK: usize = 16 * 1024;
const OPEN: u8 = 1;
const DATA: u8 = 2;
const EOF: u8 = 3;
const CLOSE: u8 = 4;
const READY: u8 = 5;
const WINDOW: u8 = 6;
const CREDITS: usize = 16;

struct Frame {
    kind: u8,
    id: u32,
    bytes: Vec<u8>,
}
impl Frame {
    fn signal(kind: u8, id: u32) -> Self {
        Self {
            kind,
            id,
            bytes: Vec::new(),
        }
    }
}
async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame> {
    let kind = reader.read_u8().await?;
    let id = reader.read_u32().await?;
    let length = reader.read_u32().await? as usize;
    ensure!(
        matches!(kind, OPEN | DATA | EOF | CLOSE | READY | WINDOW),
        "Invalid forward frame"
    );
    ensure!(
        length <= CHUNK && (kind == DATA || length == 0),
        "Invalid forward frame size"
    );
    ensure!((kind == READY) == (id == 0), "Invalid forward stream ID");
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(Frame { kind, id, bytes })
}
async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: Frame) -> Result<()> {
    writer.write_u8(frame.kind).await?;
    writer.write_u32(frame.id).await?;
    writer.write_u32(frame.bytes.len() as u32).await?;
    writer.write_all(&frame.bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn connection(
    id: u32,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    mut incoming: mpsc::Receiver<Frame>,
    outgoing: mpsc::Sender<Frame>,
    credits: Arc<Semaphore>,
) -> Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let sent = CancellationToken::new();
    let sending = async {
        let mut bytes = vec![0; CHUNK];
        loop {
            let permit = credits.acquire().await?;
            let count = read.read(&mut bytes).await?;
            if count != 0 {
                permit.forget();
            }
            let frame = if count == 0 {
                Frame::signal(EOF, id)
            } else {
                Frame {
                    kind: DATA,
                    id,
                    bytes: bytes[..count].to_vec(),
                }
            };
            outgoing.send(frame).await.context("Forward closed")?;
            if count == 0 {
                sent.cancel();
                return Ok::<_, anyhow::Error>(());
            }
        }
    };
    let receiving = async {
        let mut eof = false;
        loop {
            let frame = tokio::select! {
                _ = sent.cancelled(), if eof => return Ok(()),
                frame = incoming.recv() => frame.context("Forward closed")?,
            };
            match frame.kind {
                DATA => {
                    ensure!(!eof, "Forward data after EOF");
                    write.write_all(&frame.bytes).await?;
                    outgoing
                        .send(Frame::signal(WINDOW, id))
                        .await
                        .context("Forward closed")?;
                }
                EOF => {
                    write.shutdown().await?;
                    eof = true;
                }
                CLOSE => bail!("Forward peer closed connection"),
                _ => bail!("Unexpected stream frame"),
            }
        }
    };
    tokio::try_join!(sending, receiving)?;
    Ok(())
}

/// The listener side accepts local sockets. The connector side dials the fixed
/// destination selected by the authorized request, never an address from a frame.
pub async fn run<S>(
    stream: S,
    listener: Option<TcpListener>,
    destination: Option<SocketAddr>,
    cancel: CancellationToken,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve(stream, listener.map(Source::Tcp), destination, cancel).await
}

enum Source {
    Tcp(TcpListener),
    Internal(mpsc::Receiver<tokio::io::DuplexStream>),
}

trait Socket: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Socket for T {}
impl Source {
    async fn accept(&mut self) -> Result<Box<dyn Socket>> {
        match self {
            Self::Tcp(listener) => {
                let (socket, _) = listener.accept().await?;
                socket.set_nodelay(true)?;
                Ok(Box::new(socket))
            }
            Self::Internal(rx) => Ok(Box::new(rx.recv().await.context("Provider retired")?)),
        }
    }
}

/// Multiplex internal clients without binding a host TCP listener.
pub async fn internal<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    clients: mpsc::Receiver<tokio::io::DuplexStream>,
) -> Result<()> {
    serve(
        stream,
        Some(Source::Internal(clients)),
        None,
        CancellationToken::new(),
    )
    .await
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    mut listener: Option<Source>,
    destination: Option<SocketAddr>,
    cancel: CancellationToken,
) -> Result<()> {
    ensure!(
        listener.is_some() != destination.is_some(),
        "Choose a listener or a destination"
    );
    let (mut read, mut write) = tokio::io::split(stream);
    let (outgoing, mut output) = mpsc::channel::<Frame>(32);
    let (incoming, mut input) = mpsc::channel::<Result<Frame>>(32);
    let reader = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut read).await;
            let failed = frame.is_err();
            if incoming.send(frame).await.is_err() || failed {
                break;
            }
        }
    }));
    let writer = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        while let Some(frame) = output.recv().await {
            write_frame(&mut write, frame).await?;
        }
        Ok::<_, anyhow::Error>(())
    }));
    let mut writer = writer;
    outgoing.send(Frame::signal(READY, 0)).await?;
    let mut ready = false;
    let mut next = 1u32;
    let mut streams = HashMap::<u32, (mpsc::Sender<Frame>, Arc<Semaphore>)>::new();
    let mut jobs = JoinSet::new();
    let mut closing = VecDeque::new();
    let internal = matches!(listener, Some(Source::Internal(_)));
    let run_loop = async {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(300)), if internal && streams.is_empty() => return Ok(()),
                result = &mut writer => { result??; bail!("Forward writer closed"); }
                Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                    let id = result?;
                    streams.remove(&id);
                    ensure!(closing.len() < LIMIT * 2, "Forward close queue exceeded");
                    closing.push_back(Frame::signal(CLOSE,id));
                }
                permit = outgoing.reserve(), if !closing.is_empty() => {
                    permit?.send(closing.pop_front().unwrap());
                }
                accepted = async {
                    let permit = outgoing.reserve().await?;
                    let socket = listener.as_mut().unwrap().accept().await?;
                    anyhow::Ok((socket,permit))
                }, if listener.is_some() && ready && streams.len() < LIMIT && closing.is_empty() => {
                    let (socket,permit) = accepted?;
                    let id = next;
                    next = next.checked_add(1).context("Forward stream IDs exhausted")?;
                    let (tx, rx) = mpsc::channel(CREDITS + 2);
                    let credits = Arc::new(Semaphore::new(CREDITS));
                    streams.insert(id, (tx, credits.clone()));
                    permit.send(Frame::signal(OPEN,id));
                    let output = outgoing.clone();
                    jobs.spawn(async move {
                        let _ = connection(id, socket, rx, output, credits).await;
                        id
                    });
                }
                frame = input.recv() => {
                    let frame = frame.context("Forward transport closed")??;
                    if frame.kind == READY {
                        ensure!(!ready, "Duplicate forward readiness");
                        ready = true;
                        continue;
                    }
                    ensure!(ready, "Forward peer is not ready");
                    if frame.kind == OPEN {
                        let address = destination.context("Listener cannot receive open requests")?;
                        ensure!(!streams.contains_key(&frame.id) && streams.len() < LIMIT,
                            "Invalid or excessive forward streams");
                        let id = frame.id;
                        let (tx, rx) = mpsc::channel(CREDITS + 2);
                        let credits = Arc::new(Semaphore::new(CREDITS));
                        streams.insert(id, (tx, credits.clone()));
                        let output = outgoing.clone();
                        jobs.spawn(async move {
                            if let Ok(Ok(socket)) = tokio::time::timeout(
                                Duration::from_secs(10), TcpStream::connect(address)).await {
                                let _ = socket.set_nodelay(true);
                                let _ = connection(id, socket, rx, output, credits).await;
                            }
                            id
                        });
                    } else if let Some((tx, credits)) = streams.get(&frame.id) {
                        if frame.kind == WINDOW {
                            ensure!(credits.available_permits() < CREDITS, "Excess forward credit");
                            credits.add_permits(1);
                            continue;
                        }
                        // Each sender may have only CREDITS data frames in flight;
                        // stalled sockets stop that stream without blocking others.
                        match tx.try_send(frame) {
                            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {},
                            Err(mpsc::error::TrySendError::Full(_)) => bail!("Forward destination exceeded its credit window"),
                        }
                    }
                }
            }
        }
    };
    let result = tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        result = run_loop => result,
    };
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
    drop(reader);
    drop(writer);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn both_roles_preserve_half_close_and_release_listener() -> Result<()> {
        for reverse in [false, true] {
            let target = TcpListener::bind("127.0.0.1:0").await?;
            let destination = target.local_addr()?;
            let target_job = tokio::spawn(async move {
                let (mut socket, _) = target.accept().await?;
                let mut body = Vec::new();
                socket.read_to_end(&mut body).await?;
                socket.write_all(&body).await?;
                Ok::<_, anyhow::Error>(())
            });
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let (left, right) = tokio::io::duplex(65536);
            let stop = CancellationToken::new();
            let (listening, connecting) = if reverse {
                (right, left)
            } else {
                (left, right)
            };
            let local_job = tokio::spawn(run(listening, Some(listener), None, stop.clone()));
            let remote_job = tokio::spawn(run(connecting, None, Some(destination), stop.clone()));
            let mut client = TcpStream::connect(address).await?;
            client.write_all(b"loopback callback").await?;
            client.shutdown().await?;
            let mut reply = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut reply)).await??;
            ensure!(reply == b"loopback callback");
            target_job.await??;
            stop.cancel();
            let _ = local_job.await?;
            let _ = remote_job.await?;
            let rebound = TcpListener::bind(address).await?;
            drop(rebound);
        }
        Ok(())
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected_before_allocation() -> Result<()> {
        let (mut client, mut server) = tokio::io::duplex(32);
        client.write_u8(DATA).await?;
        client.write_u32(1).await?;
        client.write_u32(CHUNK as u32 + 1).await?;
        ensure!(read_frame(&mut server).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn stalled_or_closed_connection_does_not_stop_other_streams() -> Result<()> {
        let target = TcpListener::bind("127.0.0.1:0").await?;
        let destination = target.local_addr()?;
        let stop = CancellationToken::new();
        let child_stop = stop.clone();
        let _echo = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    _ = child_stop.cancelled() => break,
                    Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
                    result = target.accept() => {
                        let (mut socket,_) = result?;
                        jobs.spawn(async move {
                            if socket.read_u8().await? == 0 {std::future::pending::<()>().await;}
                            let mut data = Vec::new();socket.read_to_end(&mut data).await?;
                            socket.write_all(&data).await?;anyhow::Ok(())
                        });
                    }
                }
            }
            anyhow::Ok(())
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (left, right) = tokio::io::duplex(32768);
        let a = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(run(
            left,
            Some(listener),
            None,
            stop.clone(),
        )));
        let b = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(run(
            right,
            None,
            Some(destination),
            stop.clone(),
        )));
        let _stalled = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(&vec![0; 8 * 1024 * 1024]).await?;
            anyhow::Ok(())
        }));
        tokio::time::timeout(Duration::from_secs(10), async {
            for _ in 0..20 {
                let mut socket = TcpStream::connect(address).await?;
                let payload = vec![42; 65536];
                socket.write_u8(1).await?;
                socket.write_all(&payload).await?;
                socket.shutdown().await?;
                let mut reply = Vec::new();
                socket.read_to_end(&mut reply).await?;
                ensure!(reply == payload);
            }
            anyhow::Ok(())
        })
        .await??;
        stop.cancel();
        a.await??;
        b.await??;
        Ok(())
    }
}
