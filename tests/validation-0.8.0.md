# Windows validation, 2026-12-29

Three Iris 0.8.0 test builds and a release candidate, installed on Windows 11
build 26300. Unless a line says otherwise, the checks below ran in the third
test build, which had every pull request in the table except #91. Its app and
engine matched the build's SHA-256 values. The Rust workspace passed 340 tests,
with four opt-in checks skipped by default. The frontend suite passed 189 tests.
Clippy and the TypeScript check were clean.

Pull requests #75, #76, #78 and #79 are part of #34.

| Pull request | Evidence | Still open |
| --- | --- | --- |
| #75, check-in and spike alerts | Over a day and a restart, two apps whose check-in alerts had come back after every earlier restart raised none. A real 314 MB download raised a spike alert with the right size. | Traffic between programs on the same PC has automated tests only. |
| #76, new destination alerts | 19 hours of ordinary use, below. | A busy app that reaches one bad new site is no longer mentioned by this check. |
| #77, country data | Data dated December 2026 was in use in the installed app. | Countries stay estimates. |
| #78, site names | Passed in the installed app, below. | One app that uses two sites on one address shows the one it looked up last. An app that looks names up itself can still get another app's name. |
| #79, blocks after an update | A block followed an app through three updates, below. | App groups after an update have automated tests only. |
| #84, download limits | A download limit on its own held, below. | A new connection can run at full speed for its first seconds. |
| #85, Usage Summary | Checked in the installed app, below. | Nothing known. |
| #91, rules from plugins | Automated tests only: a rule with capitals in its path, and a rules file that names one app in two spellings. | Not tried with a real plugin. |

## Upgrade

On 2026-12-27 the second test build was installed over an earlier one. The
engine started. Rules, alerts and history stayed. The third was installed over
the second on 2026-12-28, and alerts and history stayed again.

## Site names

Two programs reached different sites on one shared address. The installed app
showed each with its own site name.

## Download limits

The download limit driver (WinDivert) loaded, and Microsoft Defender raised
nothing. Setting only a download limit failed in the second test build. Pull
request #84 fixes this.

| Check, with the fix | Result |
| --- | --- |
| A download limit of 500 KiB/s and no upload limit | Accepted, and shown in Activity |
| Download speed with the limit | About 483 KiB/s of content, second after second. Packet headers count towards the limit |
| Another program at the same time | Not slowed, at 15.5 MB/s |
| Download speed after lifting it | 31 MB/s, and the driver had unloaded |

## New destination alerts

19 hours of ordinary use, from the evening of 2026-12-27 to the next afternoon:

- Apps that already used 10 or more sites raised none. One of them, a browser,
  had raised three earlier that day, its daily maximum.
- Apps with few sites raised 11.
- One of those raised an alert for its tenth site and none for the four new ones
  after it.

## Blocks after an update

A sample app was blocked in its first version folder, then started from three
newer ones in turn.

| Version | Stopped after its first request by |
| --- | --- |
| 1.1 | 2.0 seconds |
| 1.2 | 0.9 seconds |
| 1.3 | 0.3 seconds |

- Each copy raised one alert that says so, and Protect listed every block.
- Version 1.1, started again, was stopped from its first try.
- Version 1.0 stayed blocked, and another program was not affected.
- With the rules removed, all four versions connected again.

## Usage Summary

- A day showed in about 0.3 seconds, a week and a month in about 1 second.
- Both themes and the smallest window size were checked.

## CPU and memory

One minute each, measured as in the [Windows test
instructions](live-windows.md). CPU is the share of the whole PC, and memory is
the private working set.

| Window | App CPU | App memory | Engine CPU | Engine memory |
| --- | --- | --- | --- | --- |
| Closed to the tray | 0.01% | 1.5 MB | 0.03% | 5 MB |
| Activity, list | 0.26% | 66 MB | 0.04% | 5 MB |
| Activity, map | 0.36% | 70 MB | 0.04% | 5 MB |

## Release candidate

Built from `0c9c37d` and installed on 2026-12-29 over the third test build. All
eight files matched the build's SHA-256 values. The engine started, and
settings, alerts and history stayed.

- A sample app was blocked and its next version started while Activity was open.
  The new version connected once and was stopped within a second. Activity then
  showed it as blocked, and Iris raised one alert.
- In the Usage Summary, a long site name broke after a dot. App names had a gap
  after each dot, as in `sample. exe`. The release fixes this, below.
- Five runs of a program that closed after 0.3 to 0.7 seconds showed their DNS
  lookups in history, but not their connections. A new program that closed this
  fast raised no first connection alert. Earlier versions work the same way
  (#93).

## Published build

Built by GitHub from `15b8d8f`, the `v0.8.0` tag. Both downloads matched
`SHA256SUMS.txt`, and Microsoft Defender found nothing in them.

- The portable app ran with the release candidate's engine. The Usage Summary
  showed app names without a gap, and a long site name still broke after a dot.
- The published installer was not run. The release candidate's was, and the same
  script built both.
