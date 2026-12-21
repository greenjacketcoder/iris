# Iris roadmap

The [milestones](https://github.com/greenjacketcoder/iris/milestones) track proposed versions.
Scope may change as testing uncovers issues. See the [changelog](CHANGELOG.md)
for implemented features and [Releases](https://github.com/greenjacketcoder/iris/releases)
for public downloads.

## 0.6.1 release validation

The Windows test build includes the process and usage improvements from
0.6.0 and the offline connection map. Upgrade, map interaction, app blocking,
unblocking and engine reconnect checks passed. The following checks remain
open in the [0.6.1 milestone](https://github.com/greenjacketcoder/iris/milestone/1).

| Check | What to verify |
| --- | --- |
| [Firewall recovery](https://github.com/greenjacketcoder/iris/issues/32) | A block survives a restart, other apps stay online and removing the rule restores access. |
| [Threat feeds](https://github.com/greenjacketcoder/iris/issues/33) | IP blocks, exceptions, domain warnings, triage, lookup and export work with controlled entries. |
| [DNS and detection](https://github.com/greenjacketcoder/iris/issues/34) | Lookups identify the correct app. Check suspicious traffic alerts for false positives. |
| [Notifications](https://github.com/greenjacketcoder/iris/issues/35) | DNS and proxy changes trigger the expected alerts. Do Not Disturb preserves time-sensitive decisions. |
| [History](https://github.com/greenjacketcoder/iris/issues/36) | Search, pruning, CSV export and diagnostics work on disposable data. |
| [Map performance](https://github.com/greenjacketcoder/iris/issues/37) | Compare CPU and memory with the window closed, the list visible and the map open under the same traffic. |

Use the [Windows test instructions](tests/live-windows.md) for repeatable checks.
Record the build, Windows version and results in each issue. Keep private
hostnames, paths and traffic logs out of public reports.

## Proposed follow-up work

| Milestone | Focus |
| --- | --- |
| [0.7.0](https://github.com/greenjacketcoder/iris/milestone/2) | [Local behavior alerts](https://github.com/greenjacketcoder/iris/issues/38) for unusual uploads, new countries and destination spikes. [Process context](https://github.com/greenjacketcoder/iris/issues/39) for shared runtimes, product versions and first-seen dates. |
| [0.7.1](https://github.com/greenjacketcoder/iris/milestone/3) | [Firewall management](https://github.com/greenjacketcoder/iris/issues/40) with rule notes, conflict detection, counters, app groups and settings migration. |
| [0.7.2](https://github.com/greenjacketcoder/iris/milestone/4) | [Geographic insights](https://github.com/greenjacketcoder/iris/issues/41) including historical playback, bandwidth heatmaps and daily summaries. |
| [0.8.0](https://github.com/greenjacketcoder/iris/milestone/5) | [Opt-in local network monitoring](https://github.com/greenjacketcoder/iris/issues/42) with consent and revocable access. |
| [0.9.0](https://github.com/greenjacketcoder/iris/milestone/6) | [Resolve the plugin sandbox limitation](https://github.com/greenjacketcoder/iris/issues/6) before expanding plugin support. |
| [1.0.0](https://github.com/greenjacketcoder/iris/milestone/7) | [Review security, recovery and performance](https://github.com/greenjacketcoder/iris/issues/43) across installation, upgrades and removal. |
