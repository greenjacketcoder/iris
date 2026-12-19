# Windows release checks

Use an active Windows desktop with the matching Iris service installed.
The engine rejects clients from disconnected sessions. Run these read-only
checks from the repository root in PowerShell.

```powershell
cargo test --locked -p iris-ipc --features transport --test live_engine -- --ignored --nocapture
cargo test --locked -p iris-platform-win live_iris_sublayer -- --ignored
```

The first check reconnects three times, reads the firewall mode and checks
that history is backed by disk. The second needs Windows Filtering Platform
read access and checks the registered sublayer and provider. If Windows
returns error 5, use an administrator PowerShell for that check.

For a process with an embedded signature, set `IRIS_SIGNED_PID` to its PID.
The example uses Node when it is running.

```powershell
$env:IRIS_SIGNED_PID = (Get-Process node -ErrorAction Stop | Select-Object -First 1).Id
cargo test --locked -p iris-app --lib signed_process_publisher -- --ignored --nocapture
```

## Enforcement and recovery

Use an isolated Windows VM. Confirm a disposable test app can connect to a
controlled non-loopback endpoint. Block just that app in Protect. Start a
fresh connection and verify it fails, Iris records the block, and a second
app still reaches the same endpoint. Restart Windows, repeat both checks,
then remove the rule and verify the first app can reconnect. Repeat after
an upgrade with saved rules and history.

## CPU and memory

Run once with the desktop closed, then with Activity open and rankings
expanded under repeatable traffic. Record the build, window state and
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
