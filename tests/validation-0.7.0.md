# Windows validation, 2026-12-23

Iris 0.7.0 built from `90b7ade`, installed over 0.6.1 on Windows build 26300.
The Rust workspace passed 444 tests, with four opt-in checks skipped by
default. The frontend suite passed 255 tests. Clippy and the TypeScript check
were clean. The installed app and engine matched the build's SHA-256 values.

| Issue | Evidence | Still open |
| --- | --- | --- |
| #34 | Ordinary use only. | Watching for false alarms continues after this release. |
| #35 | An Allow and Block card appeared in Ask mode with Do Not Disturb on. | None. |
| #38 | Unit tests and simulated traffic only. | Alerts from real use. Each app needs about two weeks of history first. |
| #39 | Process details opened in the installed app. Script names have unit tests only. | A Node, Python or Java script name seen live. |
| #47 | Unit tests with ordinary and made-up host names. | Covered by #34. |
| #48 | Passed in Ask mode, below. | Windows 10, and Lockdown with this version. |
| #49 | Passed after a deliberate engine crash and from the banner, below. | None. |
| #54 | Globe opened and dragged in the installed app. | None. |
| #55 | Connections and Traffic opened in the installed app. | None. |
| #56 | Usage and disk writes measured, below. | None. |

## Ask mode

Iris was switched to Ask with an automatic switch back to Notify.

- Eight Iris filters were present: four tied to the DNS Client service and four
  to the DHCP Client service. `svchost.exe` had no Allow rule of its own.
- Windows looked up example.com and example.org.
- Another program using the DNS port was held.
- Renewing the network address finished with code 0.
- After the switch back, no Ask mode filters remained.

## Restore internet

The engine was crashed on purpose, then `--clear-firewall` was run while
Windows had a restart queued. The command finished with code 0. Iris refused
the queued restart and the engine was still stopped 40 seconds later. It
started again normally with its three crash recovery steps back in place.
Restore internet on the banner also passed with the engine stopped.

## CPU, memory and disk

The engine used 78 ms of CPU a minute in 0.6.1 on a quiet PC and 94 to 177 ms
in 0.7.0 while the PC was in use. Private working set was 3.6 MB in 0.6.1 and
3.8 to 4.4 MB in 0.7.0. The traffic differed, so neither is a direct comparison.
The desktop app's memory was not compared.

Disk writes were compared by storing the same simulated hour of traffic with
each version's storage code. 0.7.0 kept its connection log on.

| New connections a minute | 0.6.1 | 0.7.0 |
| --- | --- | --- |
| 5 | 8,020 writes, 17.0 MB | 4,470 writes, 9.5 MB |
| 20 | 20,360 writes, 44.8 MB | 11,710 writes, 26.4 MB |
