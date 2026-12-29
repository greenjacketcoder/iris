# Iris roadmap

The [milestones](https://github.com/greenjacketcoder/iris/milestones) track proposed versions.
Scope may change as testing uncovers issues. See the [changelog](CHANGELOG.md)
for implemented features and [Releases](https://github.com/greenjacketcoder/iris/releases)
for public downloads.

## Testing

0.8.0 was tested on Windows before release. The
[test record](tests/validation-0.8.0.md) lists each check, its result and what
has not been seen live.

Use the [Windows test instructions](tests/live-windows.md) for repeatable checks.
Record the build, Windows version and results in each issue. Keep private
hostnames, paths and traffic logs out of public reports.

## Proposed follow-up work

| Milestone | Focus |
| --- | --- |
| [0.9.0](https://github.com/greenjacketcoder/iris/milestone/6) | [Keep history private from other Windows accounts](https://github.com/greenjacketcoder/iris/issues/80), then [opt-in local network monitoring](https://github.com/greenjacketcoder/iris/issues/42) with consent and revocable access. [Check whether Iris stopped an app](https://github.com/greenjacketcoder/iris/issues/81). [Forget an app, a site or a day](https://github.com/greenjacketcoder/iris/issues/82). [Show who made a program on the Allow/Block card](https://github.com/greenjacketcoder/iris/issues/83). [Catch programs that close within a second](https://github.com/greenjacketcoder/iris/issues/93). [Resolve the plugin sandbox limitation](https://github.com/greenjacketcoder/iris/issues/6) before expanding plugin support. |
| [1.0.0](https://github.com/greenjacketcoder/iris/milestone/7) | [Review security, recovery and performance](https://github.com/greenjacketcoder/iris/issues/43) across installation, upgrades and removal. |

## macOS version

A separate macOS app is in development, written from scratch rather than ported
from this repository. It will be unsigned, like the Windows build. It has no
release date yet, and this repository stays Windows-only.
