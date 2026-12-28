//! a small IP -> hostname map fed by the DNS-Client ETW provider, so a
//! connection can show the name the process actually looked up (e.g.
//! updates.example.net) rather than the bare address.

use iris_core::AppId;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

pub type DnsMap = Arc<Mutex<HashMap<IpAddr, Vec<Lookup>>>>;

/// apps whose name for one address is remembered
const APPS_PER_ADDRESS: usize = 16;

/// a name an address was looked up as. an address keeps one per app, newest last
pub struct Lookup {
    /// the image path of the app that asked, when known
    app: Option<Arc<str>>,
    host: Arc<str>,
}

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
/// and map every resolved address to `host` for `app`, the one that asked
pub fn record_results(map: &DnsMap, app: Option<&str>, host: &str, results: &str) {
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
    let (app, host): (Option<Arc<str>>, Arc<str>) = (app.map(Arc::from), Arc::from(host));
    for tok in results.split(';') {
        let tok = tok.trim();
        if tok.is_empty() || tok.starts_with("type:") {
            continue;
        }
        if let Ok(ip) = tok.parse::<IpAddr>() {
            let names = guard.entry(normalize(ip)).or_default();
            names.retain(|known| known.app != app);
            if names.len() == APPS_PER_ADDRESS {
                names.remove(0);
            }
            names.push(Lookup { app: app.clone(), host: host.clone() });
        }
    }
}

/// the name `app` itself looked `addr` up as
pub(crate) fn own_name(names: &HashMap<IpAddr, Vec<Lookup>>, app: &str, addr: IpAddr) -> Option<String> {
    let known = names.get(&normalize(addr))?;
    let own = known.iter().find(|name| name.app.as_deref().is_some_and(|by| by.eq_ignore_ascii_case(app)))?;
    Some(own.host.to_string())
}

/// the name to show for `app`'s connection to `addr`. sites share addresses, so
/// another app's name is only used when the app never asked itself
pub(crate) fn name_for(names: &HashMap<IpAddr, Vec<Lookup>>, app: &str, addr: IpAddr) -> Option<String> {
    own_name(names, app, addr).or_else(|| Some(names.get(&normalize(addr))?.last()?.host.to_string()))
}

/// every address currently mapped to `host`, so a name the views show can be
/// acted on by address. a linear scan, as the map is bounded
pub fn addresses_of(map: &DnsMap, host: &str) -> Vec<IpAddr> {
    let Ok(guard) = map.lock() else {
        return Vec::new();
    };
    let mut addresses: Vec<IpAddr> = guard
        .iter()
        .filter(|(_, names)| names.iter().any(|name| name.host.eq_ignore_ascii_case(host)))
        .map(|(addr, _)| *addr)
        .collect();
    addresses.sort();
    addresses
}

/// the name to show for each app and address, none for an address iris never
/// saw resolved. without an app it is the newest name
pub fn names_of(map: &DnsMap, asked: &[(Option<AppId>, IpAddr)]) -> Vec<Option<String>> {
    let Ok(guard) = map.lock() else {
        return vec![None; asked.len()];
    };
    asked.iter().map(|(app, addr)| name_for(&guard, app.as_ref().map_or("", AppId::as_str), *addr)).collect()
}

#[cfg(test)]
mod tests {
    use super::{addresses_of, name_for, names_of, new_map, record_results, AppId, IpAddr, APPS_PER_ADDRESS};

    #[test]
    fn names_come_from_the_log_and_unknown_addresses_have_none() {
        let map = new_map();
        record_results(&map, None, "updates.example", "type: 5 cdn.example;::ffff:192.0.2.7;");
        let known: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        let unknown: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(
            names_of(&map, &[(None, known), (None, mapped), (None, unknown)]),
            vec![Some("updates.example".into()), Some("updates.example".into()), None]
        );
    }

    #[test]
    fn a_full_map_keeps_the_newest_names() {
        let map = new_map();
        for i in 0..8192u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000u32 + i);
            record_results(&map, None, "old.example", &ip.to_string());
        }
        record_results(&map, None, "new.example", "198.51.100.7");
        assert_eq!(names_of(&map, &[(None, "198.51.100.7".parse().unwrap())]), [Some("new.example".to_string())]);
        let len = map.lock().unwrap().len();
        assert!((4096..=8192).contains(&len), "map holds {len} names");
    }

    #[test]
    fn a_name_lists_every_address_it_resolved_to() {
        let map = new_map();
        record_results(&map, None, "cdn.example", "type: 5 cname;203.0.113.9;::ffff:198.51.100.4;");
        record_results(&map, None, "other.example", "192.0.2.1");
        assert_eq!(
            addresses_of(&map, "CDN.example"),
            vec!["198.51.100.4".parse::<std::net::IpAddr>().unwrap(), "203.0.113.9".parse().unwrap()]
        );
        assert!(addresses_of(&map, "unknown.example").is_empty());
    }

    #[test]
    fn mapped_v6_answers_resolve_by_their_v4_address() {
        let map = new_map();
        record_results(&map, None, "cdn.example", "type: 5 cname;::ffff:203.0.113.9;");
        assert_eq!(name_for(&map.lock().unwrap(), "a.exe", "203.0.113.9".parse().unwrap()), Some("cdn.example".to_string()));
    }

    #[test]
    fn an_app_keeps_its_own_name_for_a_shared_address() {
        let map = new_map();
        let addr: IpAddr = "192.0.2.1".parse().unwrap();
        let name = |app: &str| name_for(&map.lock().unwrap(), app, addr);
        record_results(&map, Some(r"C:\Apps\A.exe"), "a.example", "192.0.2.1");
        record_results(&map, Some(r"C:\Apps\B.exe"), "b.example", "192.0.2.1");
        assert_eq!(name(r"c:\apps\a.exe").as_deref(), Some("a.example"));
        assert_eq!(name(r"c:\apps\b.exe").as_deref(), Some("b.example"));
        assert_eq!(name(r"c:\apps\never-asked.exe").as_deref(), Some("b.example"), "the newest name");
        let asked = [(Some(AppId::from_path(r"C:\Apps\A.exe")), addr), (None, addr)];
        assert_eq!(names_of(&map, &asked), [Some("a.example".to_string()), Some("b.example".to_string())]);
        // a name any view shows still leads to its address
        assert_eq!((addresses_of(&map, "a.example"), addresses_of(&map, "b.example")), (vec![addr], vec![addr]));

        record_results(&map, Some(r"C:\Apps\A.exe"), "new.example", "192.0.2.1");
        assert_eq!(name(r"c:\apps\a.exe").as_deref(), Some("new.example"));
        assert!(addresses_of(&map, "a.example").is_empty(), "replaced by the app's newer name");

        for n in 0..2 * APPS_PER_ADDRESS {
            record_results(&map, Some(&format!("{n}.exe")), "many.example", "192.0.2.1");
        }
        assert_eq!(map.lock().unwrap()[&addr].len(), APPS_PER_ADDRESS);
    }
}
