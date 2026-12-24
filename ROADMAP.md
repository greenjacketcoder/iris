# Iris roadmap

The [milestones](https://github.com/greenjacketcoder/iris/milestones) track proposed versions.
Scope may change as testing uncovers issues. See the [changelog](CHANGELOG.md)
for implemented features and [Releases](https://github.com/greenjacketcoder/iris/releases)
for public downloads.

## Testing

0.7.0 was tested on Windows before release. The
[test record](tests/validation-0.7.0.md) lists each check, its result and what
has not been seen live.

Use the [Windows test instructions](tests/live-windows.md) for repeatable checks.
Record the build, Windows version and results in each issue. Keep private
hostnames, paths and traffic logs out of public reports.

## Proposed follow-up work

| Milestone | Focus |
| --- | --- |
| [0.7.1](https://github.com/greenjacketcoder/iris/milestone/3) | [Connection lines on the globe](https://github.com/greenjacketcoder/iris/issues/60). [Fewer false alarms](https://github.com/greenjacketcoder/iris/issues/34), watched during ordinary use. [Rule notes, conflict warnings and block counts](https://github.com/greenjacketcoder/iris/issues/40). |
| [0.7.2](https://github.com/greenjacketcoder/iris/milestone/4) | [Geographic insights](https://github.com/greenjacketcoder/iris/issues/41) including historical playback, bandwidth heatmaps and daily summaries. [App groups and a backup of all settings](https://github.com/greenjacketcoder/iris/issues/62). |
| [0.8.0](https://github.com/greenjacketcoder/iris/milestone/5) | [Opt-in local network monitoring](https://github.com/greenjacketcoder/iris/issues/42) with consent and revocable access. |
| [0.9.0](https://github.com/greenjacketcoder/iris/milestone/6) | [Resolve the plugin sandbox limitation](https://github.com/greenjacketcoder/iris/issues/6) before expanding plugin support. |
| [1.0.0](https://github.com/greenjacketcoder/iris/milestone/7) | [Review security, recovery and performance](https://github.com/greenjacketcoder/iris/issues/43) across installation, upgrades and removal. |

## macOS version

A separate macOS app is in development, written from scratch rather than ported
from this repository. It will be unsigned, like the Windows build. It has no
release date yet, and this repository stays Windows-only.
