# Windows validation, 2026-12-21 to 2026-12-23

Iris Engine 0.6.1, Notify mode, Windows build 26300, active remote desktop.
The Rust workspace passed 370 tests with three opt-in checks skipped by
default. The frontend suite passed. Separate live checks confirmed three
engine connections, disk-backed history and the OpenJS Foundation publisher
for a running Node process. A later repeat from a disconnected desktop
returned Windows pipe error 232 while the service was running. All three
connections passed again after reconnecting the desktop on December 22.

| Issue | Evidence | Still open |
| --- | --- | --- |
| #32 | Closed. A block and a one-hour isolation survived a restart and an upgrade while other apps stayed online. The provider check passed as administrator. | None. |
| #33 | Closed. A controlled address and domain covered blocking, the block log, exceptions, a failed download, range export, the domain alert and isolating an app from its alert. | None. |
| #34 | The isolated trace and upgraded service both attributed the short-lived Node lookup correctly. | Moved to 0.7.0: assess detection false positives under normal traffic. |
| #35 | DNS and proxy changes raised alerts. With the main window open, a proxy change showed a card after 5.2 seconds with Do Not Disturb off and none in 11 seconds with it on. | Ask mode cards under Do Not Disturb, at the PC's own screen. |
| #36 | Live history order, DNS search, retention bounds and database statistics passed. An alert export held 235 rows with no formula cells. The diagnostics text held no user name, PC name, path or address. Shortening retention pruned a temporary database file and held after reopening it. | Copy for bug report on the installed build. |
| #37 | Tray, Activity list and map measurements below, and memory growth while switching tabs. | Repeat all three states under the same controlled workload. |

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

### Memory growth while switching tabs

On December 23 the desktop process held 491 MiB of private memory after 73
minutes of use. A fresh start settled at 60 MiB. Each visit to Alerts, which
draws up to 200 rows, then added about 29 MiB. Growth slowed near 700 MiB
after about 20 visits and reached 780 MiB after 30. Closing the window to the
tray brought it back to 25 MiB. The engine stayed at 8 MiB.

The same page in Chrome, with 200 sample alerts, stayed at 3 MiB of script
memory and 615 nodes through 20 visits, so the page does not hold on to old
rows. The interface framework reclaims discarded page objects only after about
three million allocations. Version 0.5.0 uses the same framework revision.
