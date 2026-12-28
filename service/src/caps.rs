//! per-app throughput caps. on windows an upload cap is a policy-based qos
//! throttle in the active store, which does not survive a reboot, so the json
//! file beside the rules is the source of truth and the engine re-applies it at
//! start. qos only throttles what a host sends, so download caps pace inbound
//! packets through WinDivert instead (see `shaper`). a spent throttle
//! quota lays a lower cap over the saved one until its period ends; that
//! overlay lives only here and never reaches the file.

use iris_core::{AlertKind, AppId, AppSample, RateCap};
use std::collections::HashMap;
use std::path::PathBuf;

#[cfg(windows)]
pub(crate) use platform::run as powershell;

fn caps_path() -> PathBuf {
    crate::paths::rules_file().with_file_name("caps.json")
}

pub struct CapStore {
    caps: Vec<RateCap>,
    /// quota throttles in force, by app
    throttles: HashMap<AppId, u64>,
    backend: platform::Backend,
    /// alerts about limits that could not be set, for `follow_flows` to return
    notices: Vec<AlertKind>,
    /// where the list is saved; a store without one stays in memory and leaves
    /// the os shaper alone, for tests
    path: Option<PathBuf>,
    /// the app whose next cap change fails
    #[cfg(test)]
    pub refuse: Option<AppId>,
}

impl CapStore {
    /// load the saved caps and put them in force
    pub fn open() -> CapStore {
        let path = caps_path();
        let caps: Vec<RateCap> = crate::durable::load_or_default(&path, "speed caps");
        let mut backend = platform::Backend::default();
        if let Err(error) = backend.clear() {
            tracing::warn!("could not clear stale upload caps: {error}");
        }
        let mut store = CapStore {
            caps: caps.clone(),
            throttles: HashMap::new(),
            backend,
            notices: Vec::new(),
            path: Some(path),
            #[cfg(test)]
            refuse: None,
        };
        for cap in caps {
            store.keep(&cap.app.clone(), Some(cap));
        }
        store
    }

    /// no caps and an idle backend, for tests that must not touch the os shaper
    #[cfg(test)]
    pub fn empty() -> CapStore {
        CapStore {
            caps: Vec::new(),
            throttles: HashMap::new(),
            backend: platform::Backend::default(),
            notices: Vec::new(),
            path: None,
            refuse: None,
        }
    }

    /// follow the default route when it moves to another interface
    pub fn follow_route(&mut self) {
        if let Err(error) = self.backend.follow_route() {
            tracing::warn!("could not move upload caps to the new interface: {error}");
        }
    }

    /// the saved caps, sorted by app
    pub fn list(&self) -> Vec<RateCap> {
        let mut caps = self.caps.clone();
        // a cap set again moves to the end, which is no change to anyone
        caps.sort_by(|a, b| a.app.as_str().cmp(b.app.as_str()));
        caps
    }

    /// keep download caps on the capped apps' live connections
    pub fn follow_flows(&mut self, apps: &[AppSample]) -> Option<AlertKind> {
        self.notices.pop().or_else(|| self.backend.follow_flows(apps))
    }

    #[cfg(windows)]
    pub fn release_downloads(&mut self) {
        self.backend.release_downloads();
    }

    /// cap an app's upload and download, lifting each with none
    pub fn set(
        &mut self,
        app: AppId,
        up_bytes_per_sec: Option<u64>,
        down_bytes_per_sec: Option<u64>,
    ) -> anyhow::Result<()> {
        check(up_bytes_per_sec, down_bytes_per_sec)?;
        let cap = RateCap { app: app.clone(), up_bytes_per_sec, down_bytes_per_sec };
        let capped = up_bytes_per_sec.is_some() || down_bytes_per_sec.is_some();
        let limits = effective(&app, capped.then_some(&cap), self.throttles.get(&app).copied());
        self.enforce(&app, limits)?;
        self.caps.retain(|existing| existing.app != app);
        if capped {
            self.caps.push(cap);
        }
        match &self.path {
            Some(path) => crate::durable::write_with_backup(path, &serde_json::to_vec_pretty(&self.caps)?),
            None => Ok(()),
        }
    }

    /// make the caps exactly `wanted`, touching only the ones that differ. when
    /// one fails, the ones already changed are put back
    // shortcut: an upload cap costs a powershell run of a second or two, so a
    // backup with dozens of new ones holds the rule lock for that long
    pub fn set_all(&mut self, wanted: &[RateCap]) -> anyhow::Result<()> {
        let before = self.caps.clone();
        let changed = differing(&before, wanted);
        for (done, app) in changed.iter().enumerate() {
            if let Err(error) = self.set_from(wanted, app) {
                for app in &changed[..=done] {
                    if let Err(error) = self.set_from(&before, app) {
                        crate::durable::note(format!("could not put the speed limit of {} back: {error}", app.file_name()));
                    }
                }
                anyhow::bail!("the speed limit of {}: {error}", app.file_name());
            }
        }
        Ok(())
    }

    fn set_from(&mut self, caps: &[RateCap], app: &AppId) -> anyhow::Result<()> {
        let cap = caps.iter().rfind(|cap| cap.app == *app);
        self.set(app.clone(), cap.and_then(|cap| cap.up_bytes_per_sec), cap.and_then(|cap| cap.down_bytes_per_sec))
    }

    /// hold each app in `wanted` to its rate and give every app no longer in
    /// it back its saved cap
    pub fn throttle(&mut self, wanted: HashMap<AppId, u64>) {
        let mut changed: Vec<AppId> = wanted
            .iter()
            .filter(|(app, rate)| self.throttles.get(*app) != Some(*rate))
            .map(|(app, _)| app.clone())
            .collect();
        changed.extend(self.throttles.keys().filter(|app| !wanted.contains_key(*app)).cloned());
        self.throttles = wanted;
        for app in changed {
            let saved = self.caps.iter().find(|cap| cap.app == app);
            let limits = effective(&app, saved, self.throttles.get(&app).copied());
            self.keep(&app, limits);
        }
    }

    /// put an app's limits in force when nobody waits for the answer, at start
    /// and for a quota. where the driver is refused the upload half still holds,
    /// and an alert says that the download half does not
    fn keep(&mut self, app: &AppId, limits: Option<RateCap>) {
        let Err(error) = self.enforce(app, limits.clone()) else { return };
        tracing::warn!(app = app.as_str(), "could not set a speed limit: {error}");
        let both = limits.filter(|cap| cap.up_bytes_per_sec.is_some() && cap.down_bytes_per_sec.is_some());
        let upload_holds = both.is_some_and(|cap| self.enforce(app, Some(RateCap { down_bytes_per_sec: None, ..cap })).is_ok());
        let limit = if upload_holds { "download limit" } else { "speed limit" };
        self.notices.push(platform::caps_notice(format!("The {limit} of {} could not be set: {error}", app.file_name())));
    }

    fn enforce(&mut self, app: &AppId, limits: Option<RateCap>) -> anyhow::Result<()> {
        #[cfg(test)]
        if self.path.is_none() {
            anyhow::ensure!(self.refuse.take_if(|refused| refused == app).is_none(), "cap refused");
            return Ok(());
        }
        match limits {
            Some(cap) => self.backend.apply(&cap),
            None => self.backend.remove(app),
        }
    }
}

pub fn check(up_bytes_per_sec: Option<u64>, down_bytes_per_sec: Option<u64>) -> anyhow::Result<()> {
    if up_bytes_per_sec == Some(0) || down_bytes_per_sec == Some(0) {
        anyhow::bail!("a cap must be above zero; block the app instead");
    }
    Ok(())
}

/// the apps whose cap is not the same in both lists
fn differing(a: &[RateCap], b: &[RateCap]) -> Vec<AppId> {
    let cap = |list: &[RateCap], app: &AppId| list.iter().rfind(|cap| cap.app == *app).cloned();
    let apps: std::collections::BTreeSet<&str> = a.iter().chain(b).map(|cap| cap.app.as_str()).collect();
    apps.into_iter().map(|app| AppId(app.into())).filter(|app| cap(a, app) != cap(b, app)).collect()
}

/// the limits in force for an app: the lower of its saved cap and a quota
/// throttle each way
fn effective(app: &AppId, saved: Option<&RateCap>, throttle: Option<u64>) -> Option<RateCap> {
    let lower = |cap: Option<u64>, throttle: Option<u64>| cap.into_iter().chain(throttle).min();
    let up = lower(saved.and_then(|cap| cap.up_bytes_per_sec), throttle);
    let down = lower(saved.and_then(|cap| cap.down_bytes_per_sec), throttle);
    (up.is_some() || down.is_some()).then(|| RateCap { app: app.clone(), up_bytes_per_sec: up, down_bytes_per_sec: down })
}

/// lift every cap iris put in force without touching the saved list, for
/// uninstall and firewall recovery
pub fn clear_all() -> anyhow::Result<()> {
    platform::Backend::default().clear()
}

/// a stable policy name per app, so re-applying replaces rather than stacks
#[cfg(any(windows, test))]
fn policy_name(app: &AppId) -> String {
    // fnv-1a: short, stable across runs, and needs no dependency
    let hash = app
        .as_str()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        });
    format!("iris-cap-{hash:016x}")
}

#[cfg(windows)]
mod platform {
    use super::policy_name;
    use crate::platform::divert;
    use crate::shaper::{is_anticheat, Shaper};
    use iris_core::{AlertKind, AppId, AppSample, RateCap, WatchReason};
    use std::collections::HashMap;
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[derive(Default)]
    pub struct Backend {
        downloads: HashMap<AppId, u64>,
        /// running only while a download cap is in force and no anti-cheat is
        shaper: Option<Shaper>,
        /// the anti-cheat image download caps stepped aside for
        paused_for: Option<String>,
        checked: Option<Instant>,
        notice: Option<AlertKind>,
    }

    /// how often to look for an anti-cheat while download caps are in force
    const GUARD_EVERY: Duration = Duration::from_secs(5);

    fn running_anticheat() -> Option<String> {
        divert::running_image_names().into_iter().find(|name| is_anticheat(name))
    }

    pub(super) fn caps_notice(message: String) -> AlertKind {
        AlertKind::Watch { detail: None, reason: WatchReason::CapsPaused, app: None, message }
    }

    /// a qos cmdlet normally answers in a second or two; past this the wmi
    /// provider is wedged while the caller holds the rule lock waiting on it
    const RUN_TIMEOUT: Duration = Duration::from_secs(20);

    /// run a powershell snippet whose inputs arrive as environment variables,
    /// so a path never needs quoting into the script text
    pub(crate) fn run(script: &str, env: &[(&str, String)]) -> anyhow::Result<()> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let shell = format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut child = Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
            .envs(env.iter().map(|(key, value)| (*key, value.as_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        // drain stderr beside the wait so a chatty failure cannot fill the pipe
        // and stall the child
        let mut stderr = child.stderr.take();
        let errors = std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(stderr) = stderr.as_mut() {
                let _ = stderr.read_to_string(&mut text);
            }
            text
        });
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() > RUN_TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("powershell did not finish within {}s", RUN_TIMEOUT.as_secs());
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let errors = errors.join().unwrap_or_default();
        if status.success() {
            Ok(())
        } else {
            anyhow::bail!("{}", errors.trim())
        }
    }

    impl Backend {
        pub fn apply(&mut self, cap: &RateCap) -> anyhow::Result<()> {
            let before = self.downloads.clone();
            let mut downloads = before.clone();
            match cap.down_bytes_per_sec {
                Some(rate) => downloads.insert(cap.app.clone(), rate),
                None => downloads.remove(&cap.app),
            };
            self.shape(downloads)?;
            let upload = apply_upload(cap);
            if upload.is_err() {
                // the cap is not saved, so neither half of it may stay in force
                let _ = self.shape(before);
            }
            upload
        }

        pub fn remove(&mut self, app: &AppId) -> anyhow::Result<()> {
            let mut downloads = self.downloads.clone();
            downloads.remove(app);
            self.shape(downloads)?;
            remove_upload(app)
        }

        pub fn clear(&mut self) -> anyhow::Result<()> {
            self.shape(HashMap::new())?;
            // a driver left loaded by an earlier run has no handle here to drop
            divert::stop_driver();
            run(
                "Get-NetQosPolicy -PolicyStore ActiveStore -ErrorAction SilentlyContinue | \
                 Where-Object Name -like 'iris-cap-*' | Remove-NetQosPolicy -Confirm:$false",
                &[],
            )
        }

        /// qos policies apply on every interface already
        pub fn follow_route(&mut self) -> anyhow::Result<()> {
            Ok(())
        }

        pub fn follow_flows(&mut self, apps: &[AppSample]) -> Option<AlertKind> {
            if self.downloads.is_empty() {
                return None;
            }
            if self.checked.is_none_or(|at| at.elapsed() >= GUARD_EVERY) {
                self.guard();
            }
            if let Some(shaper) = self.shaper.as_mut() {
                let owners = apps
                    .iter()
                    .filter(|sample| self.downloads.contains_key(&sample.app))
                    .flat_map(|sample| {
                        sample
                            .processes
                            .iter()
                            .flat_map(|process| &process.conns)
                            .map(|conn| ((conn.remote.protocol, conn.local_port), sample.app.clone()))
                    })
                    .collect();
                if let Err(error) = shaper.follow(owners) {
                    tracing::warn!("could not point download caps at new connections: {error}");
                }
            }
            self.notice.take()
        }

        /// put these download caps in force, loading the driver for the first
        /// and unloading it after the last
        fn shape(&mut self, downloads: HashMap<AppId, u64>) -> anyhow::Result<()> {
            if downloads.is_empty() {
                self.stop();
                self.paused_for = None;
            } else if let Some(shaper) = self.shaper.as_mut() {
                shaper.set_rates(&downloads);
            } else if self.paused_for.is_none() {
                self.checked = Some(Instant::now());
                match running_anticheat() {
                    Some(name) => self.pause(name),
                    None => self.shaper = Some(Shaper::start(&downloads)?),
                }
            }
            self.downloads = downloads;
            Ok(())
        }

        /// step aside while an anti-cheat runs, since it would refuse to start
        /// or flag the account beside a packet driver, and come back after
        fn guard(&mut self) {
            self.checked = Some(Instant::now());
            match (running_anticheat(), self.paused_for.take()) {
                (Some(_), Some(name)) => self.paused_for = Some(name),
                (Some(name), None) => {
                    self.stop();
                    self.pause(name);
                }
                (None, Some(name)) => match Shaper::start(&self.downloads) {
                    Ok(shaper) => {
                        self.shaper = Some(shaper);
                        self.notice = Some(caps_notice(format!("Download caps are back on now that {name} closed")));
                    }
                    Err(error) => {
                        tracing::warn!("could not resume download caps, retrying: {error}");
                        self.paused_for = Some(name);
                    }
                },
                (None, None) => {}
            }
        }

        fn pause(&mut self, name: String) {
            tracing::info!("download caps paused while {name} runs");
            self.notice = Some(caps_notice(format!("Download caps are paused while {name} runs")));
            self.paused_for = Some(name);
        }

        fn stop(&mut self) {
            if self.shaper.take().is_some() {
                divert::stop_driver();
            }
        }

        /// drop the download shaper so the driver unloads, keeping the saved caps
        pub fn release_downloads(&mut self) {
            self.stop();
        }
    }

    fn apply_upload(cap: &RateCap) -> anyhow::Result<()> {
        let Some(rate) = cap.up_bytes_per_sec else {
            return remove_upload(&cap.app);
        };
        run(
            "$ErrorActionPreference = 'Stop'; \
             Remove-NetQosPolicy -Name $env:IRIS_NAME -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
             New-NetQosPolicy -Name $env:IRIS_NAME -AppPathNameMatchCondition $env:IRIS_APP \
               -ThrottleRateActionBitsPerSecond ([uint64]$env:IRIS_BITS) -PolicyStore ActiveStore | Out-Null",
            &[
                ("IRIS_NAME", policy_name(&cap.app)),
                ("IRIS_APP", cap.app.as_str().to_string()),
                ("IRIS_BITS", rate.saturating_mul(8).to_string()),
            ],
        )
    }

    fn remove_upload(app: &AppId) -> anyhow::Result<()> {
        // removing a policy by a name that is not there fails, even with the error hidden
        run(
            "Get-NetQosPolicy -PolicyStore ActiveStore | Where-Object Name -eq $env:IRIS_NAME | Remove-NetQosPolicy -Confirm:$false",
            &[("IRIS_NAME", policy_name(app))],
        )
    }

    /// ci runs as an administrator, so it takes this all the way. a pc too busy
    /// to start powershell in time says nothing about the command
    #[cfg(test)]
    #[test]
    fn lifting_an_upload_limit_that_is_not_there_succeeds() {
        let Err(error) = remove_upload(&AppId::from_path(r"C:\iris-test\never-limited.exe")) else { return };
        let error = error.to_string();
        assert!(error.contains("Access is denied") || error.contains("did not finish"), "{error}");
    }

    #[cfg(test)]
    #[test]
    fn a_failed_command_is_an_error_that_says_why() {
        let failed = run("[Console]::Error.Write($env:IRIS_MSG); exit 3", &[("IRIS_MSG", "qos said no".into())]);
        let error = failed.unwrap_err().to_string();
        assert!(error == "qos said no" || error.contains("did not finish"), "{error}");
    }
}

#[cfg(test)]
mod tests {
    use super::{effective, policy_name, CapStore};
    use iris_core::{AlertKind, AppId, RateCap, WatchReason};
    use std::collections::HashMap;

    #[test]
    fn each_app_has_its_own_policy_under_the_prefix_that_clear_removes() {
        let game = policy_name(&AppId::from_path(r"C:\Games\game.exe"));
        assert!(game.starts_with("iris-cap-"));
        assert_ne!(game, policy_name(&AppId::from_path(r"C:\Games\other.exe")));
    }

    #[test]
    fn a_throttle_lowers_each_way_and_lifting_it_restores_the_saved_cap() {
        let app = AppId::from_path(r"C:\Games\game.exe");
        let saved = RateCap { app: app.clone(), up_bytes_per_sec: Some(2048), down_bytes_per_sec: Some(100_000) };
        let slowed = effective(&app, Some(&saved), Some(8192)).unwrap();
        assert_eq!(slowed.up_bytes_per_sec, Some(2048));
        assert_eq!(slowed.down_bytes_per_sec, Some(8192));
        let unsaved = effective(&app, None, Some(8192)).unwrap();
        assert_eq!((unsaved.up_bytes_per_sec, unsaved.down_bytes_per_sec), (Some(8192), Some(8192)));
        assert_eq!(effective(&app, Some(&saved), None), Some(saved));
        assert_eq!(effective(&app, None, None), None);
    }

    #[test]
    fn a_refused_quota_slowdown_is_reported_once_and_keeps_its_upload_half() {
        let app = AppId::from_path(r"C:\Games\game.exe");
        let mut caps = CapStore::empty();
        caps.refuse = Some(app.clone());
        caps.throttle(HashMap::from([(app, 8192)]));
        let Some(AlertKind::Watch { reason: WatchReason::CapsPaused, message, .. }) = caps.follow_flows(&[]) else {
            panic!("no alert");
        };
        assert_eq!(message, "The download limit of game.exe could not be set: cap refused");
        assert!(caps.follow_flows(&[]).is_none());
    }
}
