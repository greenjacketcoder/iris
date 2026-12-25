# Windows validation, 2026-12-24

Iris 0.7.1 built from `d78a6b3`, installed over 0.7.0 on Windows build 26300.
The commit after it only moves unit tests within a file. The Rust workspace
passed 470 tests, with four opt-in checks skipped by default. The frontend suite
passed 293 tests. Clippy and the TypeScript check were clean. The installed app
and engine matched the build's SHA-256 values.

| Issue | Evidence | Still open |
| --- | --- | --- |
| #34 | Ordinary use only. | Watching for false alarms continues after this release. |
| #40 | Passed against the Windows firewall, below. | Rules accepted from a plugin have unit tests only. |
| #60 | Lines drawn, turned and switched off in the Windows app against the 0.7.0 engine, at about 1.25% of one CPU core with lines and 1% without. Seen again in the installed 0.7.1 app. | None. |
| #64 | Memory levelled off in the installed app, with Activity open and while changing tabs, below. | Several hours have been simulated only. |

## Rules

A temporary program got its own rules for addresses reserved for documentation.
Without rules, nothing was blocked.

- A block rule stopped its network and left another one alone.
- The rule's note was saved.
- The block won over an allow rule inside it, and over one that overlapped it.
- An imported rule for another network profile kept that profile and did not
  apply.
- The block still worked after the engine restarted.
- Protect showed "Blocked 6 times" for the block rule, which matches the six
  blocked attempts, and "No effect" for the allow rule inside it.
- No test rules were left at the end.

## Memory

The window was open on Activity with ordinary traffic, sampled every 15 seconds.

| Time since the app started | Median private memory |
| --- | --- |
| 0 to 5 minutes | 76 MB |
| 5 to 10 minutes | 79 MB |
| 10 to 15 minutes | 83 MB |
| 15 to 20 minutes | 84 MB |
| 20 to 25 minutes | 85 MB |
| 25 to 32 minutes | 86 MB |

Over the last 15 minutes it grew by about 4 MB an hour. 0.7.0 grew by 0.2 to
0.45 MB a second and reached 732 MB after about 50 minutes. The app used 0.8% of
one CPU core. Readings stop at 32 minutes because Remote Desktop disconnected,
which stops the window from updating.

Then the tab was changed every 10 seconds for 12 minutes, eight rounds through
all nine tabs.

| Round | Median | Highest |
| --- | --- | --- |
| 1 | 119 MB | 133 MB |
| 2 | 129 MB | 142 MB |
| 4 | 133 MB | 144 MB |
| 6 | 134 MB | 144 MB |
| 8 | 135 MB | 143 MB |

The highest value stayed at 141 to 144 MB from the second round on. The median
still rose by about 0.5 MB a round at the end. The app used 2.6% of one CPU core.

Longer runs used the app's own interface on simulated traffic.

| Simulated run | 0.7.0 | 0.7.1 |
| --- | --- | --- |
| App list with many new addresses | 1,196 MB after 3.75 hours, still climbing | 95 MB after 5 hours |
| Globe, 1.5 hours | 1,185 MB peak | 100 MB peak |
| Changing tab every 10 seconds | 2,188 MB after 1.1 hours, still climbing | 220 MB peak over 1.3 hours |

An earlier build of the fix held about 91 MB for 24 simulated hours. A test in
the suite fails if a page that keeps updating grows by more than 40 MB.
