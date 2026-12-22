# Windows validation, 2026-12-21 to 2026-12-22

Iris Engine 0.6.1, Notify mode, Windows build 26300, active remote desktop.
The Rust workspace passed 370 tests with three opt-in checks skipped by
default. The frontend suite passed. Separate live checks confirmed three
engine connections, disk-backed history and the OpenJS Foundation publisher
for a running Node process. A later repeat from a disconnected desktop
returned Windows pipe error 232 while the service was running. All three
connections passed again after reconnecting the desktop on December 22.

| Issue | Evidence | Still open |
| --- | --- | --- |
| #32 | Earlier manual app block and unblock passed. Automatic startup, Notify mode and DNS history were verified after restart. The provider check returned Windows error 5 under a standard account. | Run the elevated provider check and verify enforcement across restart and upgrade in an isolated Windows VM. |
| #33 | The engine listed nine feeds and handled two valid inputs and one invalid input in a single lookup. Fixture tests covered exceptions and triage. | Verify controlled feed hits, blocking, exceptions, domain warnings, triage and export end to end. |
| #34 | The isolated trace and upgraded service both attributed the short-lived Node lookup correctly. | Assess detection false positives under normal traffic. |
| #35 | Automated tests covered notification suppression and network change handling. | Exercise DNS and proxy changes and time-sensitive prompts under Windows Do Not Disturb. |
| #36 | Live history order, DNS search, retention bounds, database statistics and a log sample without the current profile path passed. Fixtures covered pruning, pending decisions, redaction and CSV escaping and pagination. | Verify pruning and saved CSV and diagnostic files through the UI on a disposable profile. |
| #37 | Tray, Activity list and map measurements below. | Repeat all three states under the same controlled workload. |

## DNS observation

Follow the [DNS procedure](live-windows.md#dns-attribution). Windows
PowerShell resolved www.example.com and Node resolved www.example.org.
With Node alive for 75 seconds, both app and hostname pairs appeared in
history. With Node exiting immediately after resolution, the Node pair
was missing on two attempts, including one with a 75-second wait before
reading history. PowerShell still matched.

The installed build looks up the process image when handling the event.
The local change tracks process starts and stops on the DNS trace and
checks process creation time when using a live handle. The updated Rust
suite passed 372 tests, including PID reuse and creation-time checks.
On December 22, the elevated `live_short_lived_dns` test passed with the
updated backend. The isolated trace recorded the Node and www.example.org
pair in memory. After upgrading in place to the x64 build from `416d6ac`,
the installed desktop and engine hashes matched the release binaries.
PowerShell and Node completed their lookups and Node exited within 361 ms
of starting the trial. After 75 seconds, a time-filtered search of disk-backed
history returned both expected app and hostname pairs. All three engine
connections passed in Notify mode.

After the subsequent Windows restart, the automatic Iris Engine service
started about 21 seconds after boot. All three reconnects reported Notify
mode. Searching only the six minutes before boot returned both expected
app and hostname pairs. This verifies history persistence. A controlled
app block still needs its own enforcement test.

The final DNS review covered delayed events, PID reuse, missing image paths
and the live process fallback. The updated suite passed 373 standard Rust
tests. If Windows supplies neither process events nor a live process handle,
Iris can still miss the lookup.

## CPU and memory

Ordinary background traffic, 30 samples at two-second intervals after
discarding the initial counter reading. CPU is normalized to the machine.
These figures cover only the named processes. No separate WebView2 process
was found under Iris at the end of either Activity run. Across network
interfaces, traffic averaged 16.46 KiB/s during the list run and 12.60 KiB/s
during the map run. Traffic was not measured in the tray run.

| View | Process | CPU mean / peak | Private working set mean / peak |
| --- | --- | --- | --- |
| Tray | Engine | 0.061% / 0.195% | 6.169 / 6.359 MiB |
| Tray | Desktop | 0.003% / 0.098% | 2.001 / 2.281 MiB |
| List | Engine | 0.026% / 0.194% | 6.414 / 6.496 MiB |
| List | Desktop | 0.129% / 0.483% | 66.864 / 68.012 MiB |
| Map | Engine | 0.016% / 0.098% | 6.523 / 6.574 MiB |
| Map | Desktop | 0.170% / 0.455% | 95.205 / 104.355 MiB |

The desktop process averaged 28.341 MiB more private memory and 0.041
percentage points more CPU with the map visible. Traffic differed between
runs, so the difference cannot be attributed solely to the map.
