//! per-process connection enumeration from the IP Helper tables. cheap and does
//! not need admin, so the activity view shows what each app is connected to even
//! when the ETW byte monitor could not start. reports active TCP connections
//! (anything past LISTEN) plus UDP endpoints with their remote address.

use crate::dns::{self, DnsMap};
use crate::proc::PidCache;
use iris_core::{Conn, ConnState, Direction, Endpoint, Protocol};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    local: SocketAddr,
    state: ConnState,
}

/// one read of the TCP tables: the connections, and where something listens
#[derive(Default)]
struct Snapshot {
    conns: Vec<RawConn>,
    listening: HashSet<SocketAddr>,
}

/// a connection's two ends, this PC's first
type Ends = (SocketAddr, SocketAddr);

/// inbound when something listens where the connection arrives. the owner is
/// not compared, since a server can hand a connection to another process, and
/// Windows does not pick a port that is listened on to dial out from. it lists
/// some listeners that take IPv4 (file sharing, for one) only under `::`, so
/// IPv4 looks there too
fn is_inbound(listening: &HashSet<SocketAddr>, local: SocketAddr) -> bool {
    let at = |addr| listening.contains(&SocketAddr::new(addr, local.port()));
    at(local.ip()) || at(Ipv6Addr::UNSPECIFIED.into()) || (local.is_ipv4() && at(Ipv4Addr::UNSPECIFIED.into()))
}

/// the direction of one connection. one that came in `before` stays inbound
/// after its server stops listening
fn direction(listening: &HashSet<SocketAddr>, ends: Ends, before: &HashSet<Ends>, inbound: &mut HashSet<Ends>) -> Direction {
    if before.contains(&ends) || is_inbound(listening, ends.0) {
        inbound.insert(ends);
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
    /// last tick's inbound connections
    inbound: HashSet<Ends>,
}

impl ConnCounter {
    pub fn new(dns: DnsMap) -> Self {
        ConnCounter {
            cache: PidCache::new(),
            dns,
            table: Vec::new(),
            inbound: HashSet::new(),
        }
    }

    /// clear the PID->path cache to bound PID-reuse staleness
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// the name `app` itself looked `addr` up as
    pub fn own_name(&self, app: &str, addr: IpAddr) -> Option<String> {
        dns::own_name(&*self.dns.lock().ok()?, app, addr)
    }

    /// current connections grouped by owning PID, each with the process path
    pub fn by_pid(&mut self) -> HashMap<u32, (String, Vec<Conn>)> {
        let Snapshot { conns, listening } = snapshot(&mut self.table);
        let before = std::mem::take(&mut self.inbound);
        let mut out: HashMap<u32, (String, Vec<Conn>)> = HashMap::new();
        for r in conns {
            let Some(path) = self.cache.resolve(r.pid) else {
                continue;
            };
            let entry = out.entry(r.pid).or_insert_with(|| (path.to_string(), Vec::new()));
            if entry.1.len() < MAX_CONNS_PER_PROC {
                let ends = (r.local, SocketAddr::new(r.remote.addr, r.remote.port));
                entry.1.push(Conn {
                    remote: r.remote,
                    host: None,
                    local_port: r.local.port(),
                    direction: direction(&listening, ends, &before, &mut self.inbound),
                    state: r.state,
                    rate_sent: 0,
                    rate_recv: 0,
                });
            }
        }
        // one DnsMap lock per tick instead of one per socket
        if let Ok(names) = self.dns.lock() {
            for (path, conns) in out.values_mut() {
                for conn in conns {
                    conn.host = dns::name_for(&names, path, conn.remote.addr);
                }
            }
        }
        out
    }
}

// only TCP: its table carries the remote address, so each row is a real
// connection with somewhere to show. UDP tables list local bindings with no
// remote, so they would only add rows to nowhere. UDP still shows in byte counts.
fn snapshot(table: &mut Vec<u64>) -> Snapshot {
    let mut out = Snapshot::default();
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

unsafe fn tcp4(buf: &mut Vec<u64>, out: &mut Snapshot) {
    if !fetch_tcp(AF_INET.0 as u32, buf) {
        return;
    }
    let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
    let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
    for r in rows {
        let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
        if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32 {
            out.listening.insert(local);
            continue;
        }
        if r.dwState == MIB_TCP_STATE_CLOSED.0 as u32 {
            continue;
        }
        out.conns.push(RawConn {
            pid: r.dwOwningPid,
            remote: Endpoint {
                addr: v4(r.dwRemoteAddr),
                port: port(r.dwRemotePort),
                protocol: Protocol::Tcp,
            },
            local,
            state: tcp_state(r.dwState),
        });
    }
}

unsafe fn tcp6(buf: &mut Vec<u64>, out: &mut Snapshot) {
    if !fetch_tcp(AF_INET6.0 as u32, buf) {
        return;
    }
    let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
    let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
    for r in rows {
        let local = SocketAddr::new(Ipv6Addr::from(r.ucLocalAddr).into(), port(r.dwLocalPort));
        if r.dwState == MIB_TCP_STATE_LISTEN.0 as u32 {
            out.listening.insert(local);
            continue;
        }
        if r.dwState == MIB_TCP_STATE_CLOSED.0 as u32 {
            continue;
        }
        out.conns.push(RawConn {
            pid: r.dwOwningPid,
            remote: Endpoint {
                addr: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                port: port(r.dwRemotePort),
                protocol: Protocol::Tcp,
            },
            local,
            state: tcp_state(r.dwState),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direction_of(listening: &[&str], local: &str, remote: &str) -> Direction {
        let listening = listening.iter().map(|at| at.parse().unwrap()).collect();
        direction(&listening, (local.parse().unwrap(), remote.parse().unwrap()), &HashSet::new(), &mut HashSet::new())
    }

    #[test]
    fn a_connection_is_inbound_only_where_something_listens() {
        // the port numbers alone say the opposite of each
        assert_eq!(direction_of(&["0.0.0.0:51413"], "192.0.2.5:51413", "203.0.113.7:6881"), Direction::Inbound);
        assert_eq!(direction_of(&["0.0.0.0:51413"], "192.0.2.5:50000", "203.0.113.7:51413"), Direction::Outbound);
        assert_eq!(direction_of(&["192.0.2.5:3389"], "192.0.2.5:3389", "203.0.113.7:50000"), Direction::Inbound);
        // a listener on another address of this PC is not reached here
        assert_eq!(direction_of(&["127.0.0.1:50000", "[::1]:50000"], "192.0.2.5:50000", "203.0.113.7:443"), Direction::Outbound);
    }

    #[test]
    fn a_listener_under_the_ipv6_any_address_takes_ipv4_but_not_the_reverse() {
        assert_eq!(direction_of(&["[::]:445"], "192.0.2.5:445", "192.0.2.9:50000"), Direction::Inbound);
        assert_eq!(direction_of(&["[::]:445"], "[2001:db8::5]:445", "[2001:db8::9]:50000"), Direction::Inbound);
        assert_eq!(direction_of(&["0.0.0.0:445"], "[2001:db8::5]:445", "[2001:db8::9]:50000"), Direction::Outbound);
    }

    #[test]
    fn an_inbound_connection_stays_inbound_when_its_server_stops_listening() {
        let ends: Ends = ("192.0.2.5:8080".parse().unwrap(), "203.0.113.7:50000".parse().unwrap());
        let mut inbound = HashSet::new();
        direction(&HashSet::from([ends.0]), ends, &HashSet::new(), &mut inbound);
        let before = std::mem::take(&mut inbound);
        assert_eq!(direction(&HashSet::new(), ends, &before, &mut inbound), Direction::Inbound);
        assert!(inbound.contains(&ends));
    }
}
