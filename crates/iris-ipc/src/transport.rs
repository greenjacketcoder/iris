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
// low-integrity processes are excluded. 0x12019B is FILE_GENERIC_READ |
// FILE_GENERIC_WRITE without FILE_APPEND_DATA, which on a pipe is
// FILE_CREATE_PIPE_INSTANCE: GRGW would let any user add a rogue server
// instance under the engine's pipe name and answer the UI in its place.
const TELEMETRY_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019B;;;IU)S:(ML;;NW;;;ME)";
// the admin pipe: SYSTEM and Administrators only, no interactive-user grant. a
// non-elevated process (even an admin user's, whose UAC-filtered token has the
// Administrators SID as deny-only) cannot open it, so the OS enforces "elevation
// required" for the privileged rule mutations carried here, with no impersonation
// code on the service side.
const ADMIN_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";
// the plugin pipe requires both the child's normal SYSTEM SID and its restricting
// SID, with a low integrity label so the sandbox can open it. read/write without
// create-instance, as for the telemetry pipe
const PLUGIN_SDDL: &str = "D:(A;;GA;;;SY)(A;;0x12019B;;;RC)S:(ML;;NW;;;LW)";
/// the service that serves the telemetry pipe
const SERVICE_NAME: &str = "IrisEngine";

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

/// connect the UI client to the telemetry pipe, refusing a server that is not
/// the IrisEngine service: with the engine stopped, any user could create the
/// pipe name first and pose as it
pub async fn connect() -> io::Result<Stream> {
    let stream = connect_to(PIPE_NAME).await?;
    let server = server_pid(&stream)?;
    let service = tokio::task::spawn_blocking(service_pid).await.map_err(io::Error::other)?;
    if !served_by_engine(server, service, cfg!(debug_assertions)) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the engine pipe is not served by the IrisEngine service",
        ));
    }
    Ok(stream)
}

/// whether the pipe's server process is the engine service. `dev` (debug
/// builds) also takes a server while the service is not running, for an
/// engine started from a console
fn served_by_engine(server: u32, service: Option<u32>, dev: bool) -> bool {
    match service {
        Some(service) => server == service,
        None => dev,
    }
}

#[cfg(windows)]
fn server_pid(stream: &Stream) -> io::Result<u32> {
    use std::os::windows::io::{AsHandle, AsRawHandle};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;

    let Stream::NamedPipe(pipe) = stream;
    let mut pid = 0u32;
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_handle().as_raw_handle()), &mut pid) }
        .map_err(io::Error::other)?;
    Ok(pid)
}

/// the IrisEngine service's process id, or none when it is not running or
/// cannot be queried
#[cfg(windows)]
fn service_pid() -> Option<u32> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };

    let name: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), w!("ServicesActive"), SC_MANAGER_CONNECT).ok()?;
        let service = OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS);
        let _ = CloseServiceHandle(scm);
        let service = service.ok()?;
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        // a typed buffer keeps the struct's alignment
        let bytes = std::slice::from_raw_parts_mut(
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        let queried = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed);
        let _ = CloseServiceHandle(service);
        queried.ok()?;
        (status.dwProcessId != 0).then_some(status.dwProcessId)
    }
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
    use super::{incoming, read_frame, read_frame_limited, write_frame, MAX_FRAME_LEN};
    use super::{listen_with, served_by_engine, TELEMETRY_SDDL};

    /// the telemetry DACL with its user grant moved to Everyone and the
    /// Administrators grant dropped, so the check holds whether or not the
    /// test runs elevated
    fn as_any_user(sddl: &str) -> String {
        sddl.replace("(A;;GA;;;BA)", "").replace(";;;IU)", ";;;WD)")
    }

    /// try to add a second server instance under `name`, as a squatter would
    #[cfg(windows)]
    fn squat(name: &str) -> bool {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES};

        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let handle = unsafe {
            CreateNamedPipeW(PCWSTR(wide.as_ptr()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, 0, 0, 0, None)
        };
        let made = !handle.is_invalid();
        if made {
            let _ = unsafe { CloseHandle(handle) };
        }
        made
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_user_can_connect_but_not_add_a_rogue_server_instance() {
        let name = format!(r"\\.\pipe\iris-dacl-test-{}", std::process::id());
        let _listener = listen_with(&name, &as_any_user(TELEMETRY_SDDL)).unwrap();
        assert!(!squat(&name), "a user must not be able to create another instance");
        // a client open still works: it is not refused the create-instance bit
        super::connect_to(&name).await.unwrap();

        // the old GRGW grant is what let the squatter in
        let old = format!(r"\\.\pipe\iris-dacl-old-{}", std::process::id());
        let _old = listen_with(&old, &as_any_user(TELEMETRY_SDDL).replace("0x12019B", "GRGW")).unwrap();
        assert!(squat(&old));
    }

    #[test]
    fn the_ui_only_trusts_the_engine_service_as_the_pipe_server() {
        assert!(served_by_engine(40, Some(40), false));
        assert!(!served_by_engine(41, Some(40), false));
        assert!(!served_by_engine(41, Some(40), true));
        assert!(!served_by_engine(41, None, false));
        assert!(served_by_engine(41, None, true));
    }
    use crate::message::{ClientMessage, Reply, ServerMessage};
    use iris_core::{
        Alert, AlertKind, AlertTriage, AppId, AppSample, BackupChange, BackupPreview, BackupSection, ByteCounts, Direction,
        FeedInfo, FeedKind, FeedLookup, FeedState, FirewallMode, Flagged, Heuristics, HistoryEntry, HistoryPage, HistoryQuery,
        LoggedConnection, PlaceUsage, PortRange, Profile, ProfileState, Quota, QuotaAction, QuotaLimit, QuotaPeriod, Rule,
        RuleLifetime, StatsTick, StoredRule, WatchReason,
    };
    use serde::{de::DeserializeOwned, Serialize};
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
        let read = timeout(Duration::from_secs(30), peer.read(&mut buf)).await;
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

    #[tokio::test]
    async fn oversize_length_prefix_is_rejected() {
        // the payload is cut short, so a reader that trusted the length would
        // fail with an end of file instead
        for (limit, len) in [(u32::MAX, MAX_FRAME_LEN + 1), (64, 65)] {
            let mut framed = len.to_le_bytes().to_vec();
            framed.extend_from_slice(&[0u8; 8]);
            let read = read_frame_limited::<_, ClientMessage>(&mut framed.as_slice(), limit).await;
            assert_eq!(read.unwrap_err().kind(), ErrorKind::InvalidData);
        }
    }

    async fn over_the_pipe<T: Serialize + DeserializeOwned>(msg: &T) -> T {
        let mut frame = Vec::new();
        write_frame(&mut frame, msg).await.unwrap();
        read_frame(&mut frame.as_slice()).await.unwrap().unwrap()
    }

    /// a frame carries no field names, so an attribute that leaves out an empty
    /// value would shift everything after it: hence all the empty values here
    #[tokio::test]
    async fn messages_survive_a_binary_frame() {
        let app = AppId::from_path("c:/a.exe");
        let bytes = ByteCounts::default();
        let plain = Rule::block_outbound(app.clone());
        let mut timed = plain.clone();
        timed.lifetime = RuleLifetime::Until { at_ms: 5 };
        timed.scope.ports = Some(PortRange { start: 0, end: 65535 });
        timed.scope.remote = iris_core::Cidr::parse("203.0.113.0/24");
        let limit = QuotaLimit {
            period: QuotaPeriod::Month,
            bytes: 5,
            reset_day: 3,
            action: QuotaAction::Throttle { bytes_per_sec: 50 },
        };
        for msg in [
            ClientMessage::AddRule { req: 1, rule: plain.clone() },
            ClientMessage::AddRule { req: 1, rule: timed },
            ClientMessage::SetRuleNote { req: 1, id: 3, note: None },
            ClientMessage::SetQuota { req: 1, app: None, limit: Some(limit) },
            ClientMessage::PreviewGroup { req: 1, name: "Games".into(), action: None },
            ClientMessage::SearchHistory { req: 1, query: HistoryQuery::default() },
            ClientMessage::HostNames { req: 1, asked: vec![(None, "::1".parse().unwrap())] },
        ] {
            assert_eq!(over_the_pipe(&msg).await, msg);
        }

        let alert = |kind| ServerMessage::Alert(Alert { id: 1, at_ms: 2, kind, acknowledged: false, triage: AlertTriage::New });
        let watch = |detail| alert(AlertKind::Watch { reason: WatchReason::ThreatFeed, app: None, message: "m".into(), detail });
        let sample = AppSample {
            app: app.clone(),
            name: None,
            rate_sent: 0,
            rate_recv: 0,
            total: bytes,
            connections: 0,
            online: true,
            hosts: Vec::new(),
            processes: Vec::new(),
        };
        let tick = StatsTick {
            at_ms: 1,
            total_rate_sent: 0,
            total_rate_recv: 0,
            apps: vec![sample],
            adapters: Vec::new(),
            mode: FirewallMode::Lockdown,
        };
        let pushes = [
            ServerMessage::Tick(tick),
            alert(AlertKind::NewApp { app: app.clone(), remote: None, direction: None }),
            watch(None),
            watch(Some(Flagged::default())),
        ];
        let feed = FeedInfo {
            id: "feodo".into(),
            name: "Feodo".into(),
            kind: FeedKind::Ip,
            url: None,
            enabled: true,
            entries: 5,
            updated_ms: None,
            error: None,
            custom: false,
            skipped: 0,
        };
        let connection = LoggedConnection {
            id: 1,
            app: app.clone(),
            remote: None,
            host: None,
            local_port: None,
            direction: Direction::Inbound,
            country: None,
            first_ms: 1,
            last_ms: 2,
            count: 3,
            bytes,
        };
        let change = BackupChange { what: "Mode".into(), path: None, before: None, after: None };
        let section = BackupSection { title: "Mode".into(), changes: vec![change] };
        let replies = [
            Reply::Rules(vec![StoredRule { id: 1, rule: plain, filter_ids: Vec::new(), enabled: true, blocked: None, overridden: None }]),
            Reply::Heuristics(Heuristics::default()),
            Reply::Profiles(ProfileState {
                profiles: vec![Profile { name: "home".into(), networks: Vec::new(), mode: None }],
                ..Default::default()
            }),
            Reply::Quotas(vec![Quota { app: None, limit, used: 7, period_start_ms: 1, period_end_ms: 2 }]),
            Reply::Feeds(FeedState { feeds: vec![feed], ..Default::default() }),
            Reply::FeedLookups(vec![Ok(FeedLookup::default()), Err("not an address".into())]),
            Reply::History(HistoryPage { entries: vec![HistoryEntry::Connection(connection)], more: true }),
            Reply::BackupPreview(BackupPreview { id: 7, sections: vec![section], notes: Vec::new() }),
            Reply::PlaceUsage(vec![PlaceUsage { place: None, app, host: String::new(), bytes }]),
            Reply::HostNames(vec![None, Some("updates.example".into())]),
        ];
        for msg in pushes.into_iter().chain(replies.map(|result| ServerMessage::Reply { req: 1, result })) {
            assert_eq!(over_the_pipe(&msg).await, msg);
        }
    }
}
