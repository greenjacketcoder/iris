//! small helpers the engine, the platform crate and the app all need

/// milliseconds since the Unix epoch, 0 if the clock reads before it
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// a data amount for the user. data plans are quoted decimally, so this matches
/// the meter in the UI
pub fn amount(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1e9)
    } else {
        format!("{:.0} MB", bytes as f64 / 1e6)
    }
}

/// this PC's own loopback, IPv4-mapped forms included. LAN, link-local and
/// multicast addresses are elsewhere, so they never count
pub fn is_loopback(addr: std::net::IpAddr) -> bool {
    addr.to_canonical().is_loopback()
}

/// `text` as a NUL-terminated UTF-16 string, for Win32 calls
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// the `RUST_LOG` filter, or `default` when it is unset or unreadable. empty
/// entries are dropped: tracing's `Targets` reads one as every target at trace
pub fn log_filter<T: std::str::FromStr + Default>(default: T) -> T {
    let Ok(dirs) = std::env::var("RUST_LOG") else {
        return default;
    };
    let dirs: Vec<&str> = dirs.split(',').filter(|dir| !dir.is_empty()).collect();
    if dirs.is_empty() {
        return T::default();
    }
    dirs.join(",").parse().unwrap_or(default)
}

