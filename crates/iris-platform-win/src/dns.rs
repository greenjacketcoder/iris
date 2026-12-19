//! a small IP -> hostname map fed by the DNS-Client ETW provider, so a
//! connection can show the name the process actually looked up (e.g.
//! updates.example.net) rather than the bare address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub type DnsMap = Arc<Mutex<HashMap<IpAddr, String>>>;

pub fn new_map() -> DnsMap {
    Arc::new(Mutex::new(HashMap::new()))
}

/// v4-mapped v6 addresses (::ffff:a.b.c.d) collapse to their v4 form so lookups
/// by the connection table's v4 address hit
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// parse a DNS-Client `QueryResults` string ("type: 5 cname;::ffff:1.2.3.4;...")
/// and map every resolved address to `host`
pub fn record_results(map: &DnsMap, host: &str, results: &str) {
    if host.is_empty() {
        return;
    }
    let Ok(mut guard) = map.lock() else {
        return;
    };
    // bound memory: DNS churn is unbounded over a long session. evict roughly
    // half before inserting, so the names just resolved always survive and the
    // view never blanks back to raw ips
    if guard.len() >= 8192 {
        let victims: Vec<IpAddr> = guard.keys().take(guard.len() - 4096).copied().collect();
        for victim in victims {
            guard.remove(&victim);
        }
    }
    for tok in results.split(';') {
        let tok = tok.trim();
        if tok.is_empty() || tok.starts_with("type:") {
            continue;
        }
        if let Ok(ip) = tok.parse::<IpAddr>() {
            guard.insert(normalize(ip), host.to_string());
        }
    }
}

/// every address currently mapped to `host`, so a name the views show can be
/// acted on by address. a linear scan, as the map is bounded
pub fn addresses_of(map: &DnsMap, host: &str) -> Vec<IpAddr> {
    let Ok(guard) = map.lock() else {
        return Vec::new();
    };
    let mut addresses: Vec<IpAddr> = guard
        .iter()
        .filter(|(_, name)| name.eq_ignore_ascii_case(host))
        .map(|(addr, _)| *addr)
        .collect();
    addresses.sort();
    addresses
}

/// the name each address was looked up as, none for an address iris never
/// saw resolved
pub fn names_of(map: &DnsMap, addrs: &[IpAddr]) -> Vec<Option<String>> {
    let Ok(guard) = map.lock() else {
        return vec![None; addrs.len()];
    };
    addrs.iter().map(|addr| guard.get(&normalize(*addr)).cloned()).collect()
}

#[cfg(test)]
mod tests {
    use super::{addresses_of, names_of, new_map, record_results, IpAddr};

    #[test]
    fn names_come_from_the_log_and_unknown_addresses_have_none() {
        let map = new_map();
        record_results(&map, "updates.example", "type: 5 cdn.example;::ffff:192.0.2.7;");
        let known: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let unknown: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(
            names_of(&map, &[known, mapped, unknown]),
            vec![Some("updates.example".into()), Some("updates.example".into()), None]
        );
    }

    #[test]
    fn a_full_map_keeps_the_newest_names() {
        let map = new_map();
        for i in 0..8192u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000u32 + i);
            record_results(&map, "old.example", &ip.to_string());
        }
        record_results(&map, "new.example", "198.51.100.7");
        assert_eq!(
            map.lock().unwrap().get(&"198.51.100.7".parse::<IpAddr>().unwrap()).cloned(),
            Some("new.example".to_string())
        );
        let len = map.lock().unwrap().len();
        assert!((4096..=8192).contains(&len), "map holds {len} names");
    }

    #[test]
    fn a_name_lists_every_address_it_resolved_to() {
        let map = new_map();
        record_results(&map, "cdn.example", "type: 5 cname;203.0.113.9;::ffff:198.51.100.4;");
        record_results(&map, "other.example", "192.0.2.1");
        assert_eq!(
            addresses_of(&map, "CDN.example"),
            vec!["198.51.100.4".parse::<std::net::IpAddr>().unwrap(), "203.0.113.9".parse().unwrap()]
        );
        assert!(addresses_of(&map, "unknown.example").is_empty());
    }

    #[test]
    fn mapped_v6_answers_resolve_by_their_v4_address() {
        let map = new_map();
        record_results(&map, "cdn.example", "type: 5 cname;::ffff:203.0.113.9;");
        assert_eq!(
            map.lock().unwrap().get(&"203.0.113.9".parse::<IpAddr>().unwrap()).cloned(),
            Some("cdn.example".to_string())
        );
    }
}
