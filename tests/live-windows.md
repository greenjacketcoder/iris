# Windows release checks

Use an active Windows desktop with the matching Iris service installed.
The engine rejects clients from disconnected sessions. Run these read-only
checks from the repository root in PowerShell.

```powershell
cargo test --locked -p iris-ipc --features transport --test live_engine -- --ignored --nocapture
cargo test --locked -p iris-platform-win live_iris_sublayer -- --ignored
```

The first check connects three times, reads the firewall mode and checks
disk-backed history, retention bounds, diagnostics, the feed list and a
mixed batch of valid and invalid feed queries. It checks for a profile path
in the log without printing the log or history. The second needs Windows Filtering Platform
read access and checks the registered sublayer and provider. If Windows
returns error 5, use an administrator PowerShell for that check.

For a process with an embedded signature, set `IRIS_SIGNED_PID` to its PID.
The example uses Node when it is running.

```powershell
$env:IRIS_SIGNED_PID = (Get-Process node -ErrorAction Stop | Select-Object -First 1).Id
cargo test --locked -p iris-app --lib signed_process_publisher -- --ignored --nocapture
```

## DNS attribution

To test the checkout without replacing the installed service, run this
from an administrator PowerShell with Node on PATH. The test starts a
separate ETW session, runs a Node lookup of www.example.org and checks
the in-memory app and host pair after Node exits.

```powershell
cargo test --locked -p iris-platform-win live_short_lived_dns -- --ignored --nocapture
```

To test the installed service, use the following procedure.
Run in Windows PowerShell (`powershell.exe`) with Node on PATH. This sends
two public example-domain queries. Keep both processes alive while Iris
writes its one-minute DNS batch. The test checks the app and hostname pairs
in recent history. For a short-lived process comparison, repeat with the
Node timer removed and wait 75 seconds in PowerShell before running Cargo.
Allow a full write interval between trials because timestamps mark the batch.

```powershell
$env:IRIS_DNS_SINCE_MS = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
Write-Host "Trial start in Unix milliseconds: $env:IRIS_DNS_SINCE_MS"
try {
    [void][System.Net.Dns]::GetHostAddresses('www.example.com')
    node -e "require('dns').lookup('www.example.org', err => { if (err) throw err; setTimeout(() => {}, 75000) })"
    if ($LASTEXITCODE) { throw 'Node lookup failed' }
    cargo test --locked -p iris-ipc --features transport --test live_engine -- --ignored --nocapture
} finally {
    Remove-Item Env:IRIS_DNS_SINCE_MS
}
```

## History after restart

Record the value of `IRIS_DNS_SINCE_MS` from the successful pre-restart
trial. After restarting Windows, run the following in the active desktop
before repeating the lookups. Another lookup can move an aggregated row's
last-seen time beyond the end of the search window.

```powershell
$env:IRIS_DNS_SINCE_MS = Read-Host 'Pre-restart trial start in Unix milliseconds'
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$env:IRIS_DNS_BEFORE_MS = ([DateTimeOffset]$boot).ToUnixTimeMilliseconds()
try {
    cargo test --locked -p iris-ipc --features transport --test live_engine -- --ignored --nocapture
} finally {
    Remove-Item Env:IRIS_DNS_SINCE_MS, Env:IRIS_DNS_BEFORE_MS
}
```

## Enforcement and recovery

Use an isolated Windows VM. Confirm a disposable test app can connect to a
controlled non-loopback endpoint. Block just that app in Protect. Start a
fresh connection and verify it fails, Iris records the block, and a second
app still reaches the same endpoint. Restart Windows, repeat both checks,
then remove the rule and verify the first app can reconnect. Repeat after
an upgrade with saved rules and history.

## CPU and memory

Run once with the dashboard closed to the tray, then with Activity open
in list view and again with the map open. Repeat the same traffic in each
state. Record the build, window state and
workload. Sample for one minute after warm-up.

```powershell
$samples = Get-Counter '\Process(iris*)\% Processor Time', '\Process(iris*)\Working Set - Private', '\Process(iris*)\Working Set' -SampleInterval 2 -MaxSamples 31
$samples | Select-Object -Skip 1 | ForEach-Object CounterSamples | Group-Object Path | ForEach-Object {
    $stats = $_.Group | Measure-Object CookedValue -Average -Maximum
    $scale = if ($_.Name -match 'processor') { [Environment]::ProcessorCount } else { 1MB }
    '{0} avg {1:N3} peak {2:N3}' -f $_.Name, ($stats.Average / $scale), ($stats.Maximum / $scale)
}
```

CPU is a percentage of total logical CPU capacity. Memory is in MiB per
matching process. Working sets can include shared pages.
