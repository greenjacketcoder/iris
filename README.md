<p align="center">
  <img src="docs/banner.png" alt="iris" width="360">
</p>

A privacy-first firewall and network monitor for **Windows**. Iris watches
application network traffic and puts you in control of what is allowed to
connect: per-app allow and block rules, a live view of what every process is
talking to, and a running history of how much each one uses.

This is a Windows-only fork of [zeo/iris](https://github.com/zeo/iris). Linux
support has been removed so the code, the builds and the docs cover one
platform.

<p align="center">
  <img src="docs/activity.png" alt="Activity: live per-app traffic" width="820"><br>
  <img src="docs/graph.png" alt="Graph: bandwidth over time, per adapter" width="820">
</p>

## Privacy

Iris never phones home.

- **No telemetry.** No analytics, usage statistics, crash reports or
  identifiers are collected or sent anywhere.
- **No automatic network requests.** Out of the box, neither the engine nor
  the app contacts any server: no update checks, no license checks, no online
  lookups. The one exception is a switch you turn on yourself (see below).
- **Everything stays on your machine.** Traffic history, alerts, DNS lookups
  and rules live in a local SQLite database under `%ProgramData%\Iris`.
- **Lookups are local.** Country data comes from a database bundled with the
  engine. Host names come from the lookups Windows already made (read from the
  DNS client's event log); Iris sends no DNS queries of its own.

Iris opens a web page in your browser only when you click one of these:

| You click | What opens |
|---|---|
| Settings, Check for updates | this fork's latest release on GitHub |
| A connection's whois link | who.is, with that remote IP in the address |
| A connection's VirusTotal link | virustotal.com, with that host or IP |
| A link a plugin added to a connection | the link the plugin supplied |

**Threat-feed refresh (off by default).** If you turn on Settings, Threat
feeds, Refresh the lists daily, the engine downloads only these lists, about
once a day, with a plain HTTPS GET (no cookies, no identifiers, redirects
refused):

- `https://feodotracker.abuse.ch/downloads/ipblocklist.txt`
- `https://sslbl.abuse.ch/blacklist/sslipblacklist.txt`
- `https://rules.emergingthreats.net/blockrules/compromised-ips.txt`

Leave it off and import the same files by hand instead; Iris then makes no
network requests at all.

Plugins are the one way to give Iris-launched code network access. None is
installed by default, and a plugin can reach only the exact hosts you approve
in the Plugins tab (see [Plugins](#plugins)).

## How it works

A small privileged engine (a Windows service) does the real work with the
Windows Filtering Platform (WFP) and kernel network events (ETW), and an
unprivileged ceri UI drives it over a local, access-controlled named pipe.
Monitoring and rules keep running with the window closed. A rule change goes
through a separate admin-only channel with a UAC prompt. A desktop account can
be authorized once, under Settings, Rule changes. After that the engine takes
rule changes from that account in the active desktop session without a prompt.
A live connection prompt can decide only its own pending alert through the
active desktop session.

## What it does

- **Protect**: per-app allow and block rules, enforced by the Windows Filtering
  Platform, so a blocked app stays blocked whether or not the UI is open.
  Decisions made from a live connection prompt apply immediately. Other rule
  changes ask for elevation unless the account is authorized. Rules can be
  narrowed to a remote address or network, a port range, or TCP or UDP, and can
  last an hour, a day, or until restart. New apps are held until you answer
  (ask), let through and reported (allow and notify), or everything off the
  machine is blocked (lockdown).
- **Profiles**: rule sets and a firewall mode that switch with the network,
  recognized by the gateway's hardware address.
- **Limits**: per-app upload caps through Windows QoS policies, and download
  caps that pace the app's inbound packets through the bundled WinDivert
  driver. WinDivert loads only while a download cap exists and steps aside
  while a known game anti-cheat (Vanguard, Easy Anti-Cheat, BattlEye, FACEIT)
  runs.
- **Activity**: a live table of every app's up and down rate, open connections,
  and the remote endpoints it is talking to. Open a connection for its host name,
  network scope, country, and a one-click kill.
- **Graph**: a scrolling picture of bandwidth over time, total and per app, with
  live and historical ranges and a live split by adapter (Ethernet, Wi-Fi, VPN).
- **Usage**: rolling history of how much each app has sent and received, plus
  per-adapter totals and the hosts each app exchanged data with, downsampled as
  it ages so the store stays small, with CSV export and an optional data-plan
  cap warning. The tray icon can draw live throughput.
- **Alerts**: the first time a new program reaches the network, Iris flags it
  and shows a card at the bottom-right of the primary monitor. Settings chooses
  which kinds of info card appear. Watched addresses raise a flag the moment
  anything contacts them. Iris also flags a decided app whose file changed on
  disk (confirmed by SHA-256, so a touched but identical file stays quiet), a
  minute of traffic far above an app's usual, an established app reaching a new
  domain, and a gateway answering from a new hardware address. Prompts take
  input only on their own cards, wait out exclusive fullscreen, and can be
  paused from the tray.
- **Threat feeds**: block the abuse.ch Feodo Tracker, abuse.ch SSLBL and
  Emerging Threats compromised-IP lists for every app, in both directions.
  Import each list from a file you downloaded, or turn on the daily refresh.
  The lists are merged into a handful of large WFP filters, not one filter per
  address, and a blocked contact raises a Threat feed alert. Feed blocks
  outrank your allow rules; switch a feed off to undo a false positive.
- **DNS log**: which app looked up which host name, when, and how often, kept
  30 days and searchable from Alerts. Lookups are read from Windows' own DNS
  client events and written once a minute.
- **Search**: filter alerts, blocked connections and DNS lookups by text and
  date range.
- **Plugins**: optional extensions run out of process in a restricted sandbox,
  with capabilities limited to the powers you approve. A plugin can annotate endpoints, raise
  alerts, suggest firewall rules for your review, and show its own panel tab.
- **Settings**: throughput units, which info cards show, the tray graph, the
  firewall mode, network profiles, rule changes without a prompt, the data plan
  cap, launch at login, and one-click install or removal of the background
  engine.

Endpoint enrichment (network scope and the watchlist today, more via plugins)
is resolved in the engine and shown on the connection detail drawer.

Rules can be backed up to a JSON file and restored from one. A restore always
runs elevated, one prompt for the whole file, even on an authorized account. To
watch addresses, put one IP or CIDR per line (with `#` comments) in
`%ProgramData%\Iris\watchlist.txt`; matching endpoints get a danger badge and
an alert on first contact.

## Plugins

Iris extends through out-of-process plugins rather than code in the engine. A
plugin is a normal executable installed under `%ProgramData%\Iris\plugins\<id>\`
with a `plugin.json` manifest declaring what it wants: capabilities (observe
traffic, annotate endpoints, raise alerts, suggest rules, show a panel) and the
exact hosts it needs to reach. Nothing runs until the user reviews that
declaration in the Plugins tab and enables it. Approving or enabling a plugin
takes the same authority as a rule change: an elevation prompt, or none on an
authorized account. Turning a plugin off needs neither.

The sandbox is enforced by the service, not trusted to the plugin. Each child
runs under a restricted low-integrity token with every privilege stripped, and
its network access is pinned to the consented endpoints through the Filtering
Platform; an empty egress list means no network at all. A plugin cannot change
firewall rules. The strongest thing it can do is file a rule proposal, which
sits in Protect until the user accepts it through the same route as a manual
rule. Panels are declarative: a plugin returns data widgets and the UI renders
them with its own primitives, so no plugin code ever runs in the interface.

Plugin authors implement one trait from the `iris-plugin` crate and call
`run()`; the SDK handles the pipe, the handshake, and delivery.

## Layout

```
crates/iris-core          models, engine traits, aggregation
crates/iris-ipc           framed wire protocol shared by the service and UI
crates/iris-platform-win  Windows backend: ETW capture, WFP filters, connections
crates/iris-plugin        the SDK plugin authors build against
crates/iris-store         SQLite history, usage rollups, and alerts
service                   the privileged Windows service (iris-engine)
app                       the ceri + SolidJS desktop UI
```

## Installing

Download the latest release from this fork's
[Releases page](https://github.com/greenjacketcoder/iris/releases), or build
from source (below). Updates are manual: Settings, Check for updates opens the
Releases page.

## Building

Requires Windows 10 or 11, a recent stable Rust toolchain (MSVC), Node 22, and
pnpm 9.

```
cd app
pnpm install
pnpm build          # the pages the host compiles in
cargo build --release -p iris-service -p iris-app
```

A debug build loads the pages from the Vite dev server instead, so run
`pnpm dev` next to `cargo run -p iris-app` and page edits apply without a
rebuild.

**Develop in a VM.** Iris's WFP filters stay in place after the engine stops or
crashes, so a bad rule can cut off the network. To recover, run from an
elevated prompt:

```
iris-engine.exe --clear-firewall
```

## Contributing

Build steps, the checks to run, and how to send a change are in
[CONTRIBUTING.md](CONTRIBUTING.md). Security issues go through private reporting,
see [SECURITY.md](SECURITY.md).

## Credits

Iris was created by rot ([zeo/iris](https://github.com/zeo/iris)). This fork is
maintained by [greenjacketcoder](https://github.com/greenjacketcoder).

IP-to-country data is DB-IP's [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite),
licensed under CC-BY-4.0. WinDivert is used under the LGPLv3; see [NOTICE](NOTICE).

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option. Bundled third-party data and software are credited in
[NOTICE](NOTICE).
