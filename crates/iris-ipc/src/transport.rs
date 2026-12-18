//! async named-pipe transport shared by the service (listener) and UI (client).
//! frames are the same length-prefixed bincode as [`crate::codec`], read and
//! written over tokio. the duplex stream splits into independent recv/send
//! halves so the service can push ticks while a reader handles commands.

use crate::codec::MAX_FRAME_LEN;
use crate::{ADMIN_PIPE_NAME, PIPE_NAME, PLUGIN_PIPE_NAME};
use interprocess::local_socket::tokio::prelude::*;
use interprocess::local_socket::{GenericFilePath, ListenerOptions};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

pub use interprocess::local_socket::tokio::{Listener, Stream};

// the telemetry pipe: SYSTEM + Administrators full, read/write to interactively
// logged-on users (the unprivileged UI), medium integrity label so sandboxed
// low-integrity processes are excluded.
const TELEMETRY_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)";
// the admin pipe: SYSTEM and Administrators only, no interactive-user grant. a
// non-elevated process (even an admin user's, whose UAC-filtered token has the
// Administrators SID as deny-only) cannot open it, so the OS enforces "elevation
// required" for the privileged rule mutations carried here, with no impersonation
// code on the service side.
const ADMIN_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
// the plugin pipe requires both the child's normal SYSTEM SID and its restricting
// SID, with a low integrity label so the sandbox can open it
const PLUGIN_SDDL: &str = "D:(A;;GA;;;SY)(A;;GRGW;;;RC)S:(ML;;NW;;;LW)";

/// bind the service listener for the unprivileged telemetry pipe.
pub fn listen() -> io::Result<Listener> {
    listen_with(PIPE_NAME, TELEMETRY_SDDL)
}

/// bind the service listener for the admin-only pipe that carries rule mutations.
pub fn listen_admin() -> io::Result<Listener> {
    listen_with(ADMIN_PIPE_NAME, ADMIN_SDDL)
}

/// bind the service listener for the out-of-process plugin pipe.
pub fn listen_plugins() -> io::Result<Listener> {
    listen_with(PLUGIN_PIPE_NAME, PLUGIN_SDDL)
}

fn listen_with(name: &str, sddl: &str) -> io::Result<Listener> {
    use interprocess::os::windows::local_socket::ListenerOptionsExt;
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;

    let fs_name = name.to_fs_name::<GenericFilePath>()?;
    let wide =
        U16CString::from_str(sddl).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let sd = SecurityDescriptor::deserialize(wide.as_ucstr())?;
    ListenerOptions::new()
        .name(fs_name)
        .security_descriptor(sd)
        .create_tokio()
}

/// connect the UI client to the telemetry pipe.
pub async fn connect() -> io::Result<Stream> {
    connect_to(PIPE_NAME).await
}

/// connect to the admin pipe (only an elevated caller can open it).
pub async fn connect_admin() -> io::Result<Stream> {
    connect_to(ADMIN_PIPE_NAME).await
}

/// connect a plugin child back to the service's plugin pipe.
pub async fn connect_plugins() -> io::Result<Stream> {
    connect_to(PLUGIN_PIPE_NAME).await
}

async fn connect_to(pipe: &str) -> io::Result<Stream> {
    let name = pipe.to_fs_name::<GenericFilePath>()?;
    Stream::connect(name).await
}

/// accept the next client on a listener. wraps the interprocess trait method so
/// callers need not import its traits.
pub async fn accept(listener: &Listener) -> io::Result<Stream> {
    listener.accept().await
}

/// the reading side of a stream shared with its [`SendHalf`]
pub struct RecvHalf(Arc<Stream>);

/// the writing side of a stream shared with its [`RecvHalf`]
pub struct SendHalf(Arc<Stream>);

/// split a duplex stream into independent recv/send halves for concurrent read
/// and write. both share the stream, which reads and writes through `&Stream`
pub fn split(stream: Stream) -> (RecvHalf, SendHalf) {
    let stream = Arc::new(stream);
    (RecvHalf(stream.clone()), SendHalf(stream))
}

impl AsyncRead for RecvHalf {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SendHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut &*self.0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self.0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut &*self.0).poll_shutdown(cx)
    }
}

/// return the process id attached to a Windows named-pipe peer
#[cfg(windows)]
pub fn peer_pid(stream: &Stream) -> io::Result<u32> {
    use interprocess::local_socket::traits::StreamCommon;

    stream
        .peer_creds()?
        .pid()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer pid unavailable"))
}

/// Keep a session's reads independent of its writes. A partially read frame must
/// survive other select branches, but not the session itself: even a silent
/// peer keeps the shared stream alive until this reader lets go.
pub fn incoming<R, T>(mut recv: R) -> mpsc::Receiver<io::Result<T>>
where
    R: AsyncRead + Unpin + Send + 'static,
    T: DeserializeOwned + Send + 'static,
{
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let forward = async {
            loop {
                let frame = read_frame(&mut recv)
                    .await
                    .and_then(|msg| msg.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof)));
                let done = frame.is_err();
                if tx.send(frame).await.is_err() || done {
                    break;
                }
            }
        };
        tokio::select! {
            _ = tx.closed() => {}
            _ = forward => {}
        }
    });
    rx
}

/// write one length-prefixed bincode frame.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
    T: Serialize,
{
    let payload =
        bincode::serialize(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.len() as u64 > MAX_FRAME_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    w.write_all(&(payload.len() as u32).to_le_bytes()).await?;
    w.write_all(&payload).await?;
    w.flush().await?;
    Ok(())
}

/// read one frame, or `Ok(None)` on a clean EOF at a frame boundary.
pub async fn read_frame<R, T>(r: &mut R) -> io::Result<Option<T>>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
{
    read_frame_limited(r, MAX_FRAME_LEN).await
}

/// read one frame with a caller-specific size ceiling
pub async fn read_frame_limited<R, T>(r: &mut R, max_len: u32) -> io::Result<Option<T>>
where
    R: AsyncReadExt + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf);
    if len > max_len.min(MAX_FRAME_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await?;
    let msg = bincode::deserialize(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::{incoming, write_frame};
    use crate::message::{ClientMessage, ServerMessage};
    use std::io::ErrorKind;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    #[tokio::test]
    async fn closing_the_session_releases_a_partial_read_without_peer_eof() {
        // A one-byte pipe forces the reader to start the frame before the
        // write completes. The peer sends no more bytes and stays open.
        let (mut peer, stream) = duplex(1);
        let frames = incoming::<_, ServerMessage>(stream);
        peer.write_all(&[32, 0, 0, 0, 1, 2]).await.unwrap();
        drop(frames);
        let mut buf = [0];
        let read = timeout(Duration::from_secs(3), peer.read(&mut buf)).await;
        assert_eq!(read.unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_full_queue_delivers_each_frame_then_one_terminal_error() {
        let (mut peer, stream) = duplex(4096);
        let mut frames = incoming::<_, ClientMessage>(stream);
        for req in 0..32 {
            write_frame(&mut peer, &ClientMessage::Ping { req }).await.unwrap();
        }
        peer.shutdown().await.unwrap();
        for req in 0..32 {
            let frame = frames.recv().await.unwrap().unwrap();
            assert_eq!(frame, ClientMessage::Ping { req });
        }
        let err = frames.recv().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        assert!(frames.recv().await.is_none());
    }
}
