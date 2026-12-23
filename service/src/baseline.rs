//! unusual traffic, judged against each app's own past: an app that sent far
//! more in a day than on its busiest day before, or reached far more hosts.
//! what is usual is read from the traffic already saved per app, host and hour,
//! so nothing more is collected and a restart forgets nothing. comparing with
//! the busiest day, not the average, is what keeps backups, calls and browsers
//! quiet. like the checks in `suspect`, these are guesses and say so.

use crate::quota::amount;
use crate::respond::off_limits;
use crate::suspect::{is_public, LOCAL_SUFFIXES};
use iris_core::{Alert, AlertKind, AppId, Flagged, Granularity, Heuristics, WatchReason};
use iris_store::Store;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard};

const DAY_MS: u64 = 86_400_000;

/// whole days an app is compared with. hosts are saved for 45, so the oldest
/// of those is not a whole one
const PAST_DAYS: u64 = 44;
/// an app is judged once its saved traffic reaches back this far and it was
/// active on this many days; before that it is still showing what is usual
const MIN_AGE_DAYS: u64 = 14;
const MIN_ACTIVE_DAYS: usize = 7;

/// a day must reach this and [`FACTOR`] times the app's busiest day before it
const UPLOAD_FLOOR_BYTES: u64 = 1_000_000_000;
const HOSTS_FLOOR: u64 = 500;
const FACTOR: u64 = 5;

/// one alert per app and check in this long. the day that raised it is then the
/// busiest day, so the next one has to be far above that again
const REPEAT_AFTER_MS: u64 = 7 * DAY_MS;
/// a day the PC slept through is judged up to this many days late. an alert it
/// raised at the time is then still within [`REPEAT_AFTER_MS`], so none repeats
const LATE_DAYS: u64 = 6;
/// local names that look public: Tailscale's, and those of a common router
const LOCAL_DOMAINS: [&str; 2] = ["ts.net", "fritz.box"];
/// a file changed this recently is mentioned as a possible cause
const RECENT_CHANGE_MS: u64 = 7 * DAY_MS;

/// one app's internet traffic in one day (UTC)
struct Day {
    app: AppId,
    sent: u64,
    hosts: u64,
    /// the host that was sent the most, and how much
    top: (String, u64),
}

/// an app's busiest day on record, each figure on its own
struct Usual {
    sent: u64,
    hosts: u64,
    /// how many days back the record goes
    days: u64,
}

struct PastDay {
    number: u64,
    sent: u64,
    hosts: u64,
}

#[derive(Default)]
pub struct Baselines {
    /// the hour last judged
    judged: u64,
    /// the first day not yet in `past`, as days since 1970
    unread: u64,
    /// each app's days, a few bytes for each day it was active
    past: HashMap<AppId, Vec<PastDay>>,
}

/// whether `host` is on the internet, as an address or a name. a name without a
/// dot or under a local suffix is a device on this network.
/// shortcut: only the name is saved, so a public-looking one that leads to a
/// device here counts as internet; save the address too if that raises alerts
fn is_internet(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_public(&ip);
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.contains('.') && !LOCAL_SUFFIXES.iter().chain(&LOCAL_DOMAINS).any(|suffix| host.strip_suffix(suffix).is_some_and(|rest| rest.ends_with('.')))
}

fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(|error| error.into_inner())
}

/// the apps with internet traffic from `from` up to `to`, or none when the
/// saved traffic cannot be read
fn apps_between(store: &Store, from: u64, to: u64) -> Option<Vec<Day>> {
    store.fold_host_traffic(from, to, |days: &mut Vec<Day>, app, host, sent| {
        if !is_internet(host) {
            return;
        }
        if days.last().is_none_or(|day| day.app.0 != app) {
            days.push(Day { app: AppId(app.to_owned()), sent: 0, hosts: 0, top: (String::new(), 0) });
        }
        if let Some(day) = days.last_mut() {
            day.hosts += 1;
            day.sent = day.sent.saturating_add(sent);
            if sent > day.top.1 {
                day.top = (host.to_owned(), sent);
            }
        }
    })
}

impl Baselines {
    /// judge the day so far, once an hour. days not read yet are read first, one
    /// per call, so a long history never holds the store or the tick for long
    pub fn check(&mut self, now: u64, store: &Mutex<Store>, on: &Heuristics) -> Vec<AlertKind> {
        let hour = Granularity::Hour.bucket_start(now);
        if hour == self.judged || hour == 0 || !(on.upload_spike || on.destination_burst) {
            return Vec::new();
        }
        // at midnight the day that just ended is judged as a whole
        let today = (hour - 1) / DAY_MS;
        if today < self.unread {
            // the clock was ahead and has been put right, so read the days again
            *self = Self::default();
        }
        let oldest = today.saturating_sub(PAST_DAYS);
        self.unread = self.unread.max(oldest);
        let day = self.unread.min(today);
        let Some(apps) = apps_between(&lock(store), day * DAY_MS, hour.min((day + 1) * DAY_MS)) else {
            // tried again in an hour: with a day missing, usual would be too low
            self.judged = hour;
            return Vec::new();
        };
        // earlier days too: the PC may have gone to sleep before its last hours were judged
        let alerts = if day + LATE_DAYS >= today { self.judge(&apps, day, now, store, on) } else { Vec::new() };
        if day < today {
            for app in apps {
                self.past.entry(app.app).or_default().push(PastDay { number: day, sent: app.sent, hosts: app.hosts });
            }
            self.unread += 1;
        } else {
            self.judged = hour;
            self.past.retain(|_, days| {
                days.retain(|day| day.number >= oldest);
                !days.is_empty()
            });
        }
        alerts
    }

    /// the alerts that day `number` calls for and that were not raised before
    fn judge(&self, apps: &[Day], number: u64, now: u64, store: &Mutex<Store>, on: &Heuristics) -> Vec<AlertKind> {
        let unusual: Vec<_> = apps.iter().filter_map(|day| self.unusual(day, number, on)).collect();
        if unusual.is_empty() {
            return Vec::new();
        }
        let raised = lock(store).watch_alerts(&["upload_spike", "destination_burst"], now.saturating_sub(REPEAT_AFTER_MS));
        unusual
            .iter()
            .flat_map(|(day, usual, checks)| {
                let fresh = checks.iter().filter(|check| !already_told(&raised, &day.app, **check));
                fresh.map(|check| alert(day, usual, *check, changed_lately(&day.app)))
            })
            .collect()
    }

    /// what is usual for the app and the checks that `day` trips, if any
    fn unusual<'a>(&self, day: &'a Day, number: u64, on: &Heuristics) -> Option<(&'a Day, Usual, Vec<WatchReason>)> {
        let past = self.past.get(&day.app)?;
        let usual = Usual {
            sent: past.iter().map(|day| day.sent).max()?,
            hosts: past.iter().map(|day| day.hosts).max()?,
            days: number.saturating_sub(past.iter().map(|day| day.number).min()?),
        };
        if usual.days < MIN_AGE_DAYS || past.len() < MIN_ACTIVE_DAYS {
            return None;
        }
        let upload = on.upload_spike && day.sent >= UPLOAD_FLOOR_BYTES.max(usual.sent.saturating_mul(FACTOR));
        let burst = on.destination_burst && day.hosts >= HOSTS_FLOOR.max(usual.hosts.saturating_mul(FACTOR));
        let checks: Vec<WatchReason> = [(upload, WatchReason::UploadSpike), (burst, WatchReason::DestinationBurst)]
            .into_iter()
            .filter(|(tripped, check)| *tripped && !on.is_fine(&day.app, *check))
            .map(|(_, check)| check)
            .collect();
        // Windows and its service host carry traffic for everything else, and
        // an alert about them could not be acted on
        (!checks.is_empty() && off_limits(&day.app).is_none()).then_some((day, usual, checks))
    }
}

/// whether `raised` already has this alert
fn already_told(raised: &[Alert], app: &AppId, check: WatchReason) -> bool {
    raised.iter().any(|alert| matches!(&alert.kind, AlertKind::Watch { reason, app: Some(about), .. } if about == app && *reason == check))
}

fn changed_lately(app: &AppId) -> bool {
    std::fs::metadata(app.as_str())
        .and_then(|meta| meta.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age.as_millis() < u128::from(RECENT_CHANGE_MS)))
}

fn alert(day: &Day, usual: &Usual, check: WatchReason, changed: bool) -> AlertKind {
    let (app, days) = (day.app.file_name(), usual.days);
    let mut message = if check == WatchReason::UploadSpike {
        let mostly = if day.top.1 > day.sent / 2 { format!(", mostly to {}", day.top.0) } else { String::new() };
        let before = if usual.sent < 1_000_000 { "under 1 MB".to_string() } else { amount(usual.sent) };
        format!(
            "{app} sent {} to the internet within 24 hours{mostly}. On its busiest day in the {days} days before, it sent {before}. This may be your data being taken, or just a big upload, call or backup",
            amount(day.sent)
        )
    } else {
        format!(
            "{app} exchanged data with {} different internet hosts within 24 hours. On its busiest day in the {days} days before, it was {}. This may be malware scanning or relaying traffic, or just a new use of the app",
            day.hosts, usual.hosts
        )
    };
    if changed {
        message.push_str(". Its file changed in the past week, so an update may explain it; so may tampering");
    }
    AlertKind::Watch { reason: check, app: Some(day.app.clone()), message, detail: Some(Flagged::default()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iris_core::{ByteCounts, Fine, HostUsage};

    const HOUR_MS: u64 = 3_600_000;
    const MB: u64 = 1_000_000;
    const APP: &str = r"c:\apps\sync.exe";

    /// a PC whose saved traffic is written hour by hour, judged after each hour
    struct Pc {
        store: Mutex<Store>,
        baselines: Baselines,
        on: Heuristics,
        /// hours since the start; it begins well after 1970, so 45 days back exists
        hour: u64,
        raised: Vec<(u64, AlertKind)>,
    }

    impl Pc {
        fn new() -> Pc {
            Pc {
                store: Mutex::new(Store::open_in_memory().unwrap()),
                baselines: Baselines::default(),
                on: Heuristics::default(),
                hour: 0,
                raised: Vec::new(),
            }
        }

        /// save one hour's traffic as (app, host, sent)
        fn save(&mut self, rows: &[(&str, String, u64)]) {
            let at = 20_000 * DAY_MS + self.hour * HOUR_MS;
            self.hour += 1;
            {
                let mut store = self.store.lock().unwrap();
                let rows: Vec<HostUsage> = rows
                    .iter()
                    .map(|(app, host, sent)| HostUsage { app: AppId(app.to_string()), host: host.clone(), bytes: ByteCounts { sent: *sent, recv: 1 } })
                    .collect();
                store.record_host_usage(at, &rows);
                store.write_unwritten();
                if self.hour.is_multiple_of(24) {
                    store.prune_usage(at.saturating_sub(45 * DAY_MS));
                }
            }
        }

        /// save one hour's traffic, then judge it
        fn hour(&mut self, rows: &[(&str, String, u64)]) {
            self.save(rows);
            let now = 20_000 * DAY_MS + self.hour * HOUR_MS;
            // the days not read yet take a call each
            while self.baselines.judged != now {
                for kind in self.baselines.check(now, &self.store, &self.on) {
                    self.store.lock().unwrap().insert_alert(&kind, now);
                    self.raised.push((self.hour / 24, kind));
                }
            }
        }

        /// a day in which `app` sends `sent` in one hour, spread over `hosts`
        fn day(&mut self, app: &str, sent: u64, hosts: u64) {
            let rows: Vec<_> = (0..hosts).map(|n| (app, format!("h{n}.example.com"), sent / hosts)).collect();
            self.hour(&rows);
            for _ in 1..24 {
                self.hour(&[]);
            }
        }

        fn reasons(&self) -> Vec<WatchReason> {
            self.raised.iter().map(|(_, kind)| reason(kind)).collect()
        }

        fn message(&self) -> &str {
            let AlertKind::Watch { message, .. } = &self.raised.last().unwrap().1 else { panic!("not a watch alert") };
            message
        }
    }

    fn reason(kind: &AlertKind) -> WatchReason {
        let AlertKind::Watch { reason, .. } = kind else { panic!("unexpected {kind:?}") };
        *reason
    }

    /// 20 days of an app that sends 40 MB a day to three hosts
    fn settled() -> Pc {
        let mut pc = Pc::new();
        for _ in 0..20 {
            pc.day(APP, 40 * MB, 3);
        }
        assert!(pc.raised.is_empty());
        pc
    }

    #[test]
    fn a_day_far_above_the_busiest_one_alerts_once_and_says_what_was_usual() {
        let mut pc = settled();
        pc.hour(&[(APP, "files.example.net".into(), 2_100 * MB), (APP, "h1.example.com".into(), 30 * MB)]);
        assert_eq!(pc.reasons(), [WatchReason::UploadSpike]);
        assert_eq!(
            pc.message(),
            "sync.exe sent 2.1 GB to the internet within 24 hours, mostly to files.example.net. On its busiest day in the 20 days \
             before, it sent 40 MB. This may be your data being taken, or just a big upload, call or backup"
        );
        for _ in 0..30 {
            pc.day(APP, 3_000 * MB, 3);
        }
        assert_eq!(pc.raised.len(), 1, "it is the new usual, and stays so");
    }

    #[test]
    fn a_steady_trickle_adds_up_and_many_new_hosts_are_a_burst() {
        let mut pc = settled();
        for _ in 0..24 {
            pc.hour(&[(APP, "203.0.113.9".into(), 100 * MB)]);
        }
        assert_eq!(pc.reasons(), [WatchReason::UploadSpike]);

        let mut pc = settled();
        let peers: Vec<_> = (0..600).map(|n| (APP, format!("198.51.{}.{}", 100 + n / 250, n % 250), 10)).collect();
        pc.hour(&peers);
        assert_eq!(pc.reasons(), [WatchReason::DestinationBurst]);
        assert!(pc.message().starts_with("sync.exe exchanged data with 600 different internet hosts within 24 hours. On its busiest day in the 20 days before, it was 3."), "{}", pc.message());
    }

    #[test]
    fn an_app_is_not_judged_until_it_has_two_weeks_and_seven_active_days() {
        let mut pc = Pc::new();
        for _ in 0..13 {
            pc.day(APP, MB, 1);
        }
        pc.day(APP, 5_000 * MB, 1);
        assert!(pc.raised.is_empty(), "too new");

        let mut pc = Pc::new();
        for day in 0..42 {
            pc.day(APP, if day % 7 == 0 { MB } else { 0 }, u64::from(day % 7 == 0));
        }
        pc.day(APP, 5_000 * MB, 1);
        assert!(pc.raised.is_empty(), "six active days are too few");
    }

    #[test]
    fn neither_the_local_network_nor_windows_itself_counts() {
        let mut pc = settled();
        let system = r"c:\windows\system32\svchost.exe";
        for _ in 0..20 {
            pc.day(system, MB, 1);
        }
        let local = ["192.168.1.20", "100.64.0.9", "::ffff:10.0.0.5", "fd00::7", "nas", "nas.lan", "Backup.Home.Arpa.", "nas.fritz.box", "nas.example.ts.net"];
        let mut rows: Vec<_> = local.iter().map(|host| (APP, host.to_string(), 50_000 * MB)).collect();
        rows.push((system, "peer.example.com".into(), 50_000 * MB));
        pc.hour(&rows);
        assert!(pc.raised.is_empty(), "{:?}", pc.raised);
    }

    #[test]
    fn a_restart_neither_forgets_what_is_usual_nor_repeats_the_alert() {
        let mut pc = settled();
        pc.baselines = Baselines::default();
        pc.hour(&[(APP, "files.example.net".into(), 2_000 * MB)]);
        assert_eq!(pc.raised.len(), 1, "judged against the saved days");
        pc.baselines = Baselines::default();
        pc.hour(&[(APP, "files.example.net".into(), 90_000 * MB)]);
        assert_eq!(pc.raised.len(), 1);
    }

    #[test]
    fn an_upload_just_before_the_pc_sleeps_past_midnight_is_still_judged_once() {
        // overnight, and over a weekend
        for (restarted, asleep) in [(false, 30), (true, 30), (false, 78), (true, 78)] {
            let mut pc = settled();
            pc.save(&[(APP, "files.example.net".into(), 2_000 * MB)]);
            pc.hour += asleep;
            if restarted {
                pc.baselines = Baselines::default();
            }
            pc.hour(&[]);
            assert_eq!(pc.reasons(), [WatchReason::UploadSpike]);
            assert!(pc.message().contains("it sent 40 MB"), "{}", pc.message());
            pc.day(APP, 40 * MB, 3);
            assert_eq!(pc.raised.len(), 1);
        }
    }

    #[test]
    fn a_switch_or_a_fine_answer_keeps_an_upload_quiet_but_a_traffic_spike_does_not() {
        let upload = [(APP, "files.example.net".to_string(), 2_000 * MB)];
        let mut pc = settled();
        pc.on.upload_spike = false;
        pc.hour(&upload);
        assert!(pc.raised.is_empty());
        pc.on = Heuristics { fine: vec![Fine { app: AppId(APP.into()), check: WatchReason::UploadSpike }], ..Heuristics::default() };
        pc.hour(&upload);
        assert!(pc.raised.is_empty());

        let mut pc = settled();
        let spike = AlertKind::Watch { reason: WatchReason::TrafficSpike, app: Some(AppId(APP.into())), message: "m".into(), detail: None };
        pc.store.lock().unwrap().insert_alert(&spike, 20_000 * DAY_MS + pc.hour * HOUR_MS);
        pc.hour(&upload);
        assert_eq!(pc.raised.len(), 1, "the spike may have been a download");
    }

    #[test]
    fn a_clock_set_far_ahead_and_put_right_does_not_stop_the_checks() {
        let mut pc = settled();
        let ahead = 20_000 * DAY_MS + (pc.hour + 60 * 24) * HOUR_MS;
        while pc.baselines.judged != ahead {
            assert!(pc.baselines.check(ahead, &pc.store, &pc.on).is_empty());
        }
        pc.hour(&[(APP, "files.example.net".into(), 2_000 * MB)]);
        assert_eq!(pc.reasons(), [WatchReason::UploadSpike]);
    }

    #[test]
    fn a_recent_change_of_the_file_is_offered_as_a_cause() {
        let day = Day { app: AppId(APP.into()), sent: 2_000 * MB, hosts: 1, top: (String::new(), 0) };
        let usual = Usual { sent: 1_000, hosts: 1, days: 30 };
        let text = |changed| {
            let AlertKind::Watch { message, .. } = alert(&day, &usual, WatchReason::UploadSpike, changed) else { unreachable!() };
            message
        };
        assert!(text(false).contains("it sent under 1 MB") && !text(false).contains("Its file changed"));
        assert!(text(true).ends_with("Its file changed in the past week, so an update may explain it; so may tampering"));
    }

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self) -> f64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }

        fn chance(&mut self, p: f64) -> bool {
            self.roll() < p
        }

        fn between(&mut self, low: u64, high: u64) -> u64 {
            low + (self.roll() * (high - low) as f64) as u64
        }

        /// a size around `median` MB with a long tail: one in 40 is over 7 times it
        fn size(&mut self, median: f64) -> u64 {
            let normal = (0..12).map(|_| self.roll()).sum::<f64>() - 6.0;
            (median * MB as f64 * normal.exp()) as u64
        }
    }

    /// `count` hosts of `app` out of a pool, the low numbers far more often
    fn some_hosts(dice: &mut Dice, app: &'static str, count: u64, pool: f64, sent: u64) -> Vec<(&'static str, String, u64)> {
        let host = |dice: &mut Dice| format!("h{}.{}.example.com", (pool * dice.roll().powi(3)) as u64, app.len());
        (0..count).map(|_| (app, host(dice), sent / count.max(1))).collect()
    }

    /// one hour of an ordinary PC, in invented but plausible amounts. `day`
    /// counts from 0, a Monday, and the PC is on from 8 to 23
    fn ordinary_hour(dice: &mut Dice, day: u64, hour: u64) -> Vec<(&'static str, String, u64)> {
        // the laptop is off for two weeks, and there are no calls in the two after
        if !(8..23).contains(&hour) || (70..84).contains(&day) {
            return Vec::new();
        }
        let (workday, at_work) = (day % 7 < 5, day % 7 < 5 && (9..17).contains(&hour));
        let mut rows = Vec::new();
        if dice.chance(0.7) {
            // web pages, now and then photos, and a video upload every month or two
            let sent = dice.size(6.0) + if dice.chance(0.01) { dice.size(300.0) } else { 0 } + if dice.chance(0.002) { dice.size(3_000.0) } else { 0 };
            let hosts = dice.between(20, 180);
            rows.extend(some_hosts(dice, r"c:\apps\browser.exe", hosts, 20_000.0, sent));
        }
        // a cloud backup, with a big new folder every few weeks
        let sent = dice.size(12.0) + if dice.chance(0.003) { dice.size(8_000.0) } else { 0 };
        rows.extend(some_hosts(dice, r"c:\apps\cloud-backup.exe", 4, 12.0, sent));
        if at_work && !(84..98).contains(&day) && dice.chance(0.2) {
            let sent = dice.between(300, 1_200) * MB;
            rows.extend(some_hosts(dice, r"c:\apps\video-calls.exe", 6, 60.0, sent));
        } else if workday {
            rows.extend(some_hosts(dice, r"c:\apps\video-calls.exe", 2, 10.0, MB));
        }
        if dice.chance(0.3) {
            // chat, with the odd file or shared screen
            let sent = dice.size(2.0) + if dice.chance(0.02) { dice.size(400.0) } else { 0 };
            rows.extend(some_hosts(dice, r"c:\apps\chat.exe", 8, 80.0, sent));
        }
        if hour >= 18 && dice.chance(0.4) {
            // a game launcher; an update day pulls from many more servers
            let hosts = if day % 7 == 3 { 60 } else { 8 };
            rows.extend(some_hosts(dice, r"c:\apps\game-launcher.exe", hosts, 400.0, 4 * MB));
            let peers = dice.between(5, 90);
            rows.extend(some_hosts(dice, r"c:\apps\game.exe", peers, 50_000.0, 40 * MB));
        }
        if day % 7 == 1 && hour == 10 {
            rows.extend(some_hosts(dice, r"c:\apps\weekly-updater.exe", 2, 3.0, MB));
        }
        if at_work && dice.chance(0.5) {
            // developer tools: packages, sometimes a crawl or a big image pushed
            let hosts = if dice.chance(0.01) { dice.between(200, 900) } else { dice.between(1, 12) };
            rows.extend(some_hosts(dice, r"c:\apps\node.exe", hosts, 5_000.0, MB));
            let sent = dice.size(1.0) + if dice.chance(0.02) { dice.size(1_500.0) } else { 0 };
            rows.extend(some_hosts(dice, r"c:\apps\git.exe", 1, 3.0, sent));
        }
        if day % 40 < 6 {
            // a torrent client, used for a few days and then not for weeks
            let (peers, sent) = (dice.between(100, 900), dice.size(600.0));
            rows.extend(some_hosts(dice, r"c:\apps\torrent.exe", peers, 200_000.0, sent));
        }
        rows.extend(some_hosts(dice, r"c:\apps\mail.exe", 6, 600.0, 2 * MB));
        if day % 14 < 5 {
            // a VPN carries everything else, and its server moves between countries
            let sent = rows.iter().map(|row| row.2).sum();
            rows.push((r"c:\apps\vpn-client.exe", format!("exit{}.vpn.example.net", day % 9), sent));
        }
        rows
    }

    /// 200 half years of this gave an upload alert every 6 to 7 weeks, for the
    /// backup, git, the browser or chat, and a burst every 8 to 9 months, for node
    #[test]
    fn a_quarter_of_a_year_of_an_ordinary_pc_stays_nearly_silent() {
        let mut pc = Pc::new();
        let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
        for day in 0..13 * 7 {
            for hour in 0..23 {
                pc.save(&ordinary_hour(&mut dice, day, hour));
            }
            // judged once a day to keep the test short
            pc.hour(&ordinary_hour(&mut dice, day, 23));
        }
        assert!(pc.raised.len() <= 3, "{:#?}", pc.raised);
        for (_, kind) in &pc.raised {
            let AlertKind::Watch { app: Some(app), .. } = kind else { panic!("unexpected {kind:?}") };
            assert!(["cloud-backup.exe", "git.exe", "browser.exe", "chat.exe", "node.exe"].contains(&app.file_name()), "{kind:?}");
        }
    }
}
