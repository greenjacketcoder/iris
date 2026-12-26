# Windows validation, 2026-12-25

Iris 0.7.2 test builds from `f356456` and `2677b71`, installed over 0.7.1 on
Windows build 26300. The Rust workspace passed 500 tests, with four opt-in
checks skipped by default. The frontend suite passed 323 tests. Clippy and the
TypeScript check were clean. The installed app and engine matched the build's
SHA-256 values.

| Issue | Evidence | Still open |
| --- | --- | --- |
| #34 | Ordinary use only. | Watching for false alarms continues after this release. |
| #41 | Past days, countries and download counts checked in the installed app, below. | IPv6 downloads were not measured. |
| #62 | Groups, backup and restore passed against the Windows firewall, below. | Failures forced partway through a restore have unit tests only. |

After the second test build, the upgrade of saved history changed once more:
traffic saved before 0.7.2 is no longer called local. It was checked with the
release installer on 2026-12-26, installed over the second test build. A past day
kept its totals and no longer showed 4.5 GiB as local. Some traffic moved between
countries: a site that answers from several is counted under the one seen most
recently.

## App groups

Two temporary programs were put in one group. Each tried to reach the internet
after every step.

- Making the group changed no rule.
- Block listed two rules to add. After confirming, both programs were blocked
  and another program was not.
- Allow listed both rules as changed from Block to Allow, and both programs got
  out.
- Open listed both rules to remove, and both programs got out.

## Settings backup

- A restore listed only the two rules that were missing, and both programs were
  blocked again afterwards.
- A second backup had the same content as the first in every section.
- Restoring a file without the group and its rules removed exactly those.
- A file with rules only, as older versions wrote, opened with the same preview.
- No test rules or groups were left at the end.

## Downloads by site and country

The first test build showed that Iris saved TCP downloads under this PC's own
address, as released versions do.

| Check | Before the fix | After the fix |
| --- | --- | --- |
| Files of 15.4 MB downloaded over TCP | 3 | 2 |
| Received from the site, in the connection log | 0 B | 29.4 MiB |
| Speed of the connection in Activity, at about 500 KB/s | not measured | 639 KiB/s, the same as the app's |

Countries then showed 174 MiB received from the United States for that day.

## Dates

The date fields were blank in the installed app. After the fix, a typed day
opened in Usage and Graph, a typed range filtered History, and a typed start
date showed in Alerts. A date History cannot use turned red.
