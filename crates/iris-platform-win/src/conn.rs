//! per-process connection enumeration from the IP Helper tables. cheap and does
//! not need admin, so the activity view shows what each app is connected to even
//! when the ETW byte monitor could not start. reports active TCP connections
//! (anything past LISTEN) plus UDP endpoints with their remote address.

use crate::dns::DnsMap;
use crate::proc::PidCache;
use iris_core::{Conn, ConnState, Direction, Endpoint, Protocol};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

// MIB_TCP_STATE_DELETE_TCB: writing this state via SetTcpEntry tears the
// connection down
const DELETE_TCB: u32 = 12;

unsafe fn process_session(pid: u32) -> Option<u32> {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session: u32 = 0;
    ProcessIdToSessionId(pid, &mut session)
        .ok()
        .map(|()| session)
}

/// terminate an established TCP connection matching the tuple. IPv4 only, since
/// SetTcpEntry has no v6 form. returns true if a matching connection was killed.
pub fn kill_connection(
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
    caller_session: u32,
) -> bool {
    let IpAddr::V4(rip) = remote else {
        return false;
    };
    let want_remote = u32::from_ne_bytes(rip.octets());
    unsafe {
        let mut buf = Vec::new();
        if !fetch_tcp(AF_INET.0 as u32, &mut buf) {
            return false;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for r in rows {
            if port(r.dwLocalPort) == local_port
                && r.dwRemoteAddr == want_remote
                && port(r.dwRemotePort) == remote_port
            {
                if process_session(r.dwOwningPid) != Some(caller_session) {
                    return false;
                }
                let mut row: MIB_TCPROW_LH = std::mem::zeroed();
                row.Anonymous.dwState = DELETE_TCB;
                row.dwLocalAddr = r.dwLocalAddr;
                row.dwLocalPort = r.dwLocalPort;
                row.dwRemoteAddr = r.dwRemoteAddr;
                row.dwRemotePort = r.dwRemotePort;
                return SetTcpEntry(&row) == 0;
            }
        }
    }
    false
}

/// how many connections to keep per process on the wire; the count stays exact
const MAX_CONNS_PER_PROC: usize = 64;

struct RawConn {
    pid: u32,
    remote: Endpoint,
    local_port: u16,
    state: ConnState,
}

// the endpoint with the lower port is almost always the server; if that is us,
// the connection came inbound, otherwise we dialed out
fn direction(local_port: u16, remote_port: u16) -> Direction {
    if local_port < remote_port {
        Direction::Inbound
    } else {
        Direction::Outbound
    }
}

/// connection enumeration keyed by process, with host names filled from captured
/// DNS. reuses a PID cache so it does not open a handle per socket every second.
pub struct ConnCounter {
    cache: PidCache,
    dns: DnsMap,
    /// the TCP table buffer, kept between ticks so its size is probed only
    /// when the table outgrows it
    table: Vec<u64>,
}

impl ConnCounter {
    pub fn new(dns: DnsMap) -> Self {
        ConnCounter {
            cache: PidCache::new(),
            dns,
            table: Vec::new(),
        }
    }

    /// clear the PID->path cache to bound PID-reuse staleness
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// current connections grouped by owning PID, each with the process path
    pub fn by_pid(&mut self) -> HashMap<u32, (String, Vec<Conn>)> {
        let raw = snapshot(&mut self.table);
        let mut out: HashMap<u32, (String, Vec<Conn>)> = HashMap::new();
        for r in raw {
            let Some(path) = self.cache.resolve(r.pid) else {
                continue;
            };
            let entry = out.entry(r.pid).or_insert_with(|| (path.to_string(), Vec::new()));
            if entry.1.len() < MAX_CONNS_PER_PROC {
                let dir = direction(r.local_port, r.remote.port);
                entry.1.push(Conn {
                    remote: r.remote,
                    host: None,
                    local_port: r.local_port,
                    direction: dir,
                    state: r.state,
                    rate_sent: 0,
                    rate_recv: 0,
                });
            }
        }
        // one DnsMap lock per tick instead of one per socket
        if let Ok(names) = self.dns.lock() {
            for conn in out.values_mut().flat_map(|(_, conns)| conns) {
                conn.host = names.get(&conn.remote.addr).cloned();
            }
        }
        out
    }
}

// only TCP: its table carries the remote address, so each row is a real
// connection with somewhere to show. UDP tables list local bindings with no
// remote, so they would only add rows to nowhere. UDP still shows in byte counts.
fn snapshot(table: &mut Vec<u64>) -> Vec<RawConn> {
    let mut out = Vec::new();
    unsafe {
        tcp4(table, &mut out);
        tcp6(table, &mut out);
    }
    out
}

// MIB port fields hold the port in network byte order in the low 16 bits
fn port(dw: u32) -> u16 {
    u16::from_be_bytes([(dw & 0xff) as u8, ((dw >> 8) & 0xff) as u8])
}

fn v4(dw: u32) -> IpAddr {
    let o = dw.to_ne_bytes();
    IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3]))
}

fn tcp_state(dw: u32) -> ConnState {
    if dw == MIB_TCP_STATE_ESTAB.0 as u32 {
        ConnState::Active
    } else {
        ConnState::Closing
    }
}

/// fill `buf` with one TCP table. the buffer is reused as is, so a table that
/// still fits takes one call; only one that outgrew it is sized again, with
/// headroom. `u64` words keep the rows aligned
unsafe fn fetch_tcp(af: u32, buf: &mut Vec<u64>) -> bool {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    // on a busy machine the table can grow between the sizing and the fetch;
    // on ERROR_INSUFFICIENT_BUFFER the call updates `size` to the new
    // requirement, so retry rather than blanking the connection view
    for _ in 0..5 {
        let mut size = (buf.len() * 8) as u32;
        let ptr = (!buf.is_empty()).then_some(buf.as_mut_ptr() as *mut core::ffi::c_void);
        match GetExtendedTcpTable(ptr, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0) {
            0 => return true,
            ERROR_INSUFFICIENT_BUFFER if size > 0 => {
                let words = (size as usize).div_ceil(8);
                buf.resize(words + words / 4, 0);
            }
            _ => return false,
        }
    }
    false
}

unsafe fn tcp4(buf: &mut Vec<u64>, out: &mut Vec<RawConn>) {
    if !fetch_tcp(AF_INET.0 as u32, buf) {
        return;
    }
    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
    let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
    for r in rows {
        if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32 || r.dwState == MIB_TCP_STATE_CLOSED.0 as u32
        {
            continue;
        }
        out.push(RawConn {
            pid: r.dwOwningPid,
            remote: Endpoint {
                addr: v4(r.dwRemoteAddr),
                port: port(r.dwRemotePort),
                protocol: Protocol::Tcp,
            },
            local_port: port(r.dwLocalPort),
            state: tcp_state(r.dwState),
        });
    }
}

unsafe fn tcp6(buf: &mut Vec<u64>, out: &mut Vec<RawConn>) {
    if !fetch_tcp(AF_INET6.0 as u32, buf) {
        return;
    }
    let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
    let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
    for r in rows {
        if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32 || r.dwState == MIB_TCP_STATE_CLOSED.0 as u32
        {
            continue;
        }
        out.push(RawConn {
            pid: r.dwOwningPid,
            remote: Endpoint {
                addr: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                port: port(r.dwRemotePort),
                protocol: Protocol::Tcp,
            },
            local_port: port(r.dwLocalPort),
            state: tcp_state(r.dwState),
        });
    }
}

