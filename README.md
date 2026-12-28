<div align="center">

<img src="app/src-ceri/icons/icon.png" width="96" height="96" alt="Iris icon">

# Iris

**A privacy-first firewall and network monitor for Windows.**

Shows what every app on your PC is talking to, blocks what you don't allow,<br>
and keeps a history of how much each one uses. Nothing leaves your machine.

[![CI](https://github.com/greenjacketcoder/iris/actions/workflows/ci.yml/badge.svg)](https://github.com/greenjacketcoder/iris/actions/workflows/ci.yml)
![Windows 10/11](https://img.shields.io/badge/windows-10%20%7C%2011-1f6feb)
![No telemetry](https://img.shields.io/badge/telemetry-none-1f6feb)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

[Privacy](#privacy) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Issues](https://github.com/greenjacketcoder/iris/issues)

</div>

<p align="center">
  <img src="docs/protect.png" alt="Protect: every app with its internet switch and inbound and outbound rules" width="820"><br>
  <sub>Protect: every app, its internet switch, and its inbound and outbound rules</sub>
</p>

<p align="center">
  <img src="docs/protect-rules.png" alt="Rules panel for Firefox: a block rule with its note and count, and an allow rule marked as having no effect" width="820"><br>
  <sub>The shield button on a row lists the app's rules, with notes, how often each block rule has stopped something, and a warning when one rule overrides another</sub>
</p>

<p align="center">
  <img src="docs/app-groups.png" alt="App groups: a preview of the three rules that blocking the group Work would add or change" width="820"><br>
  <sub>App groups: block, allow or open several apps together. Iris lists every rule it would change before it does anything</sub>
</p>

<p align="center">
  <img src="docs/host-history.png" alt="Host history: every host Firefox has talked to, with first and last seen and data" width="820"><br>
  <sub>Host history, from the globe button on a Protect row: every host an app has talked to</sub>
</p>

<p align="center">
  <img src="docs/network-map.png" alt="Offline map highlighting countries by active connection count with a ranked list alongside" width="820"><br>
  <sub>Select a country to see which apps are connected there. The map works offline.</sub>
</p>

<p align="center">
  <img src="docs/globe-map.png" alt="Map as a globe with lines from the United States to each connected country, and Germany selected with its apps and hosts alongside" width="820"><br>
  <sub>Switch the map to a globe: lines run from your country to each connected one. Drag to turn it, zoom in, and select a country to see its apps and hosts.</sub>
</p>

<p align="center">
  <img src="docs/activity.png" alt="Activity showing a Node.js process: when it was first seen, its product, script, file signature, parent and destinations" width="820"><br>
  <sub>Expand a process to see what launched it, check its embedded signature and inspect its connections.</sub>
</p>

<p align="center">
  <img src="docs/graph.png" alt="Graph: download and upload over time, per adapter" width="820"><br>
  <sub>Graph: download and upload over time, per adapter</sub>
</p>

<p align="center">
  <img src="docs/graph-drill.png" alt="Graph drill-down: the apps, hosts and alerts behind a spike in the 24-hour view" width="820"><br>
  <sub>Click a spike to see the apps, hosts and alerts behind it</sub>
</p>

<p align="center">
  <img src="docs/usage.png" alt="Usage comparing downloads and uploads across two weeks, with totals per app" width="820"><br>
  <sub>Compare two weeks of recorded traffic and see which apps led downloads and uploads.</sub>
</p>

<p align="center">
  <img src="docs/usage-countries.png" alt="Usage by country for one past day, as a globe with lines from the United States and the apps and hosts behind its traffic" width="820"><br>
  <sub>Usage by country, for today, a past day, a week or a month. Select a country for its apps and hosts</sub>
</p>

<p align="center">
  <img src="docs/alerts.png" alt="Alerts: new apps, threat-feed hits, suspicious behaviour, DNS and proxy changes" width="820"><br>
  <sub>Alerts: new apps, threat-feed hits, suspicious behaviour, DNS and proxy changes</sub>
</p>

<p align="center">
  <img src="docs/alert-actions.png" alt="A threat-feed alert and a suspicious-behaviour alert with their action buttons" width="820"><br>
  <sub>Act on an alert: isolate or block the app, block the address, or mark it fine</sub>
</p>

<p align="center">
  <img src="docs/history.png" alt="History: a search for firefox across alerts, blocked connections, DNS lookups, connections and traffic" width="820"><br>
  <sub>History: search every stored alert, block and DNS lookup, and export alerts</sub>
</p>

<p align="center">
  <img src="docs/history-connections.png" alt="History: logged connections with app, host, address, port, country, data and times" width="820"><br>
  <sub>History, Connections: which addresses each app connected to, when, and how much data it moved</sub>
</p>

<p align="center">
  <img src="docs/threats.png" alt="Threats: look up an address and manage the threat feeds" width="820"><br>
  <sub>Threats: look up an address and switch the threat feeds</sub>
</p>

<p align="center">
  <img src="docs/settings.png" alt="Settings: info cards switched per kind of alert, and card snoozing" width="820"><br>
  <sub>Settings: a card switch for each kind of alert, and snooze</sub>
</p>

<p align="center">
  <img src="docs/settings-history.png" alt="Settings: history retention, database size, the connection log and diagnostics with a redacted engine log" width="820"><br>
  <sub>Settings: how long history is kept, and diagnostics for a bug report</sub>
</p>

<p align="center">
  <img src="docs/settings-backup.png" alt="Restoring a settings file: a warning that it turns on Ask mode, and a list of rules it would remove, add and change" width="820"><br>
  <sub>Restore a settings file: see what it would add, change and remove first</sub>
</p>

<p align="center">
  <img src="docs/notifications.png" alt="Notification cards: a threat-feed alert with action buttons above a card for three new apps" width="452"><br>
  <sub>Notification cards: urgent ones stay on top with their actions; new apps are grouped into one card</sub>
</p>

<p align="center">
  <img src="docs/protect-light.png" alt="Protect in the light theme" width="820"><br>
  <sub>The light theme</sub>
</p>

---

## Contents

- [Status](#status)
- [Quick start](#quick-start)
- [What you get](#what-you-get)
- [What works and what does not](#what-works-and-what-does-not)
- [Privacy](#privacy)
- [How it works](#how-it-works)
- [Plugins](#plugins)
- [Development](#development)
- [Requirements](#requirements)
- [Roadmap](#roadmap)
- [Credits and license](#credits-and-license)

## Status

What this version adds to the original Iris, or changes from it:

- **Windows only.** The Linux backend, systemd host and Linux CI jobs are gone.
- **No calls home.** The automatic updater that installed the original project's builds is
  removed; Check for updates opens this repository's Releases page.
- **Threat-feed blocklists** (abuse.ch Feodo Tracker, Spamhaus DROP, Emerging
  Threats, CINS Score, Botvrij.eu) with exceptions, a lookup and an export,
  **domain feeds** (URLhaus, OpenPhish, Botvrij.eu) that warn on lookups,
  **suspicious-behaviour alerts**, alert **triage**, a **DNS lookup log**,
  **search** across alerts, and **SHA-256 confirmation** before a "this app
  changed" alert.
- **Quieter notifications.** First-time apps are grouped into one card, Allow
  and Block cards appear only in Ask mode, suspicious and threat cards keep a
  slot, and opening Iris no longer repeats cards for alerts already seen.
- **Offline connection map**, process details with a signature check, busiest
  destinations, and usage compared with an earlier period.
- **New icon**: an aperture on a dark tile.

See the [0.7.2 test record](tests/validation-0.7.2.md) and the
[Windows test instructions](tests/live-windows.md).

## Quick start

**Requires Windows 10 or 11 on an x64 processor (Intel or AMD).**
32-bit Windows and Windows on ARM are unsupported.

Download the latest `Iris-Setup-<version>.exe` from the
[Releases page](https://github.com/greenjacketcoder/iris/releases), run it and
approve the administrator prompt. It installs the app and the background engine
together.

- **Updating**: run the newer setup. It stops the engine, replaces both parts
  and starts it again; your rules and history stay.
- **Uninstalling**: Settings, Apps, Iris. It removes the engine and every Iris
  firewall filter, and asks whether to keep your rules and history.
- **Already using the original Iris?**
  Uninstall it first. Both versions install into `C:\Program Files\Iris` and
  run a Windows service named `IrisEngine`, so whichever you install last
  replaces the other, and they can't run side by side.
- The setup is not code-signed, so Windows SmartScreen may say "Windows
  protected your PC". Only proceed if you trust the source. Compare the
  download's SHA-256 with `SHA256SUMS.txt` on the release page using
  `Get-FileHash .\Iris-Setup-<version>.exe`.
- Antivirus programs can wrongly flag a new unsigned installer. If yours does,
  check the file's SHA-256 against the release page as above. If it matches,
  report the warning in the
  [GitHub issues](https://github.com/greenjacketcoder/iris/issues).

If the engine is not running, the app offers to install it.

**It starts in Notify mode.** Every app keeps working and Iris reports each
new one, grouping apps that show up together into one card, so installing it
never cuts you off. If you want, allow or block those apps from Protect or from
their alert. Once your usual apps (your browser, your editor, Windows services)
have rules, switch Settings, firewall mode to **Ask**: in Ask mode any app
without an Allow is held until you answer its card, so switching on a fresh
install holds every app at first.

Ask mode lets Windows itself look up names (DNS, port 53) and renew this PC's
network address (DHCP), so you don't have to allow its service host
(`svchost.exe`) first. This covers only the two Windows services that do that
work, DNS Client and DHCP Client. Any other program using those ports is still
held, even one that starts its own copy of `svchost.exe`. So is everything else
the service host does, such as Windows Update, Remote Desktop and encrypted DNS
(DNS over HTTPS). A block rule you made for `svchost.exe` still wins, and
Lockdown still blocks it all. If you allow `svchost.exe` yourself, that applies
to every copy of it and everything it does. If Iris can't set this up, it raises
an alert and keeps trying, and DNS and DHCP stay held until it works.

Because Windows looks names up on behalf of apps, an app you blocked, or have
not answered yet, can still have names looked up through Windows. The lookup can
leave this PC even though the app's own connections do not.

**If the network does get cut off**, switch the mode back to Notify from the
tray menu. If the engine is not running, select **Restore internet** on the
banner or in Settings, Engine, and approve the Windows prompt. You can also do
the same from an administrator PowerShell:

```powershell
& "C:\Program Files\Iris\engine\iris-engine.exe" --clear-firewall
```

Both lift every Iris block and speed limit and stop the engine, so nothing is
blocked or recorded until it runs again. Your rules and mode are kept and apply
again after the next restart, or when you select **Install service** on the
banner or run `Start-Service IrisEngine` from an administrator PowerShell. If
the mode is Ask or Lockdown, blocking comes back then.

## What you get

- **Protect**: per-app allow and block rules, enforced by the Windows Filtering
  Platform, so a blocked app stays blocked whether or not the window is open.
  Rules can be narrowed to an address or network, a port range, or TCP or UDP,
  and can last an hour, a day, or until restart. New apps are let through and
  reported (**notify**, the default), held until you answer (**ask**), or
  everything off the machine is blocked (**lockdown**).
  The shield button on an app's row lists its rules. There you can add a note to
  say why a rule exists, and see how many times each block rule has stopped
  something and when it last did. When a block and an allow rule cover the same
  traffic, the block wins, but a rule for an address, port or protocol goes
  before one for the whole app. Iris marks a rule that loses to another and
  names the one that decides. Counting starts with 0.7.1. Turning Internet back
  on, or choosing Open, removes the rule, or pauses it if it has a note, so that
  blocking the app again brings back the note and the count.
- **App groups**: name a few apps in Protect, then block, allow or open them
  together. It does what the Internet switch does for one app, after a list of
  every rule it will touch, and changes all of them or none. An app added to a
  group later keeps its own rules until you choose for the group again.
- **Backup**: Settings saves every setting to one JSON file: rules with their
  notes, app groups, the firewall mode, network profiles, speed limits, the data plan and
  quotas, threat feed choices and the suspicious behaviour switches. Restoring
  shows what would change first, then puts all of it in force or none of it.
  Timed rules that are still running stay until they end, except a quota's block
  when the file changes that quota. Block counts, history,
  plugins, display choices and the downloaded threat lists are not in the file.
  Protect can still export and import only the rules.
- **Profiles**: rule sets and a firewall mode that switch with the network,
  recognized by the gateway's hardware address.
- **Limits**: per-app upload caps through Windows QoS, and download caps through
  the bundled WinDivert driver, which loads only while a download cap exists and
  steps aside while a known game anti-cheat runs.
- **Activity**: every app's live up and down rate, open connections and remote
  endpoints, with host name, network scope, country, and a one-click kill.
  Expand an app and then a process to see its path and session totals. Iris
  checks up to three levels of parent processes on demand. Windows may hide
  protected processes, and parents that have exited may be unavailable.
  The details also give the date Iris first saw the app, and the product name
  and version its file states, which any file can claim. For Node, Python and
  Java they name the script and its folder, such as `server.js in shop-api`,
  when the process was started with a script file. Iris reads that from the
  command line only while the details are open. It never shows the arguments,
  and does not store, log or export any of it.
  **Check file signature** asks Windows to verify the executable on disk and
  shows the publisher when available. This offline check covers embedded
  signatures on fixed drives. It skips catalog signatures and certificate
  revocation. A verified signature does not guarantee an app is safe.
  Expand **Top destinations and countries** to rank the current selection by
  active connections. Unknown countries are omitted. Locations are estimates
  from the local IP database.
  Choose **Map** to see active connections by country. Select a country
  on the map or in the list to inspect its apps and destinations. Choose
  **Globe** for a globe you can drag, zoom and turn with the arrow keys, or
  **Flat** for the whole world at once. Stronger color means more connections.
  The globe draws a line from your country to each connected one, thicker for
  more connections. Your country is the one set in Windows, not a location Iris
  looked up. **Lines from**, under the globe, changes it or turns the lines off.
  The app filter applies to every view. Connections
  that are not on the map sit under the countries: **This PC** is programs
  talking to each other, **Local network** is devices on your network or VPN,
  and **Unknown location** is internet addresses without a known country. All map data ships with Iris.
  This map shows connections open now. For past days, see **Countries** in Usage.
- **Graph**: bandwidth over time, total and per app, with a live split by
  adapter (Ethernet, Wi-Fi, VPN). Click a point, or focus the graph and press
  Enter, to see which apps were active then, the hosts they talked to and any
  alerts. Pick today, yesterday or any day of the last 45 days.
- **Usage**: how much each app sent and received, per adapter and per host,
  with CSV export and an optional data-plan warning. The summary shows which
  apps led uploads and downloads for the selected period. **Compare** shows
  today against yesterday through the same local time, or the last week
  against the previous week. Month compares the latest 15 days with the
  preceding 15 because Iris retains 45 days. Gaps in monitoring can affect
  comparisons. Pick any of the last 45 days, or step through them with **‹**
  and **›**. Choose **Countries** to see traffic by country, on the flat map or
  the globe: stronger color and thicker lines mean more data. Select a country
  for the apps and hosts behind it. Traffic inside this PC is not included.
  Countries are estimates from the local IP database. Traffic saved before 0.7.2
  has a country only where the connection log knows it; the rest shows as Unknown
  location. Each app's host history
  lists every host and address it has talked to, with first and last seen and
  total data; open it from Usage or Protect.
- **Alerts**: a new program reaching the network for the first time, a watched
  address being contacted, a decided app whose file changed on disk, a minute
  of traffic far above an app's usual, an established app reaching a new
  domain, and a gateway answering from a new hardware address. Apps seen for
  the first time together share one card; Allow and Block cards appear only in
  Ask mode; suspicious and threat-feed cards are never crowded out by others;
  each info card has an Open button that shows Alerts. An optional switch,
  off by default, skips the first-seen alert for apps that only talk to this
  PC (localhost) until they reach anything else.
- **Notification cards**: each kind of alert has its own card switch in
  Settings; a switched-off kind is still listed in Alerts. For the first day
  after installing, new apps go to Alerts without a card while Iris learns
  what you run (Settings can end this early). Cards can be snoozed for an hour,
  8 hours or until tomorrow morning from the tray or Settings, and the snooze
  survives a restart. Info cards also wait while Windows Do Not Disturb is on. Cards
  name the host an address was looked up as, from Iris's own DNS log, and
  follow the app's light or dark theme.
- **DNS server changes**: an alert when the DNS servers on a network adapter
  change, with the old and new servers. Malware changes them to send your
  lookups somewhere else.
- **Proxy changes**: an alert when the system proxy or your own proxy settings
  change, with the old and new values. A rogue proxy can read or redirect your
  traffic.
- **Threat feeds**: the abuse.ch, Emerging Threats, CINS Score and Botvrij.eu
  IP lists, blocked for every app in both directions and merged into a handful
  of firewall filters. A blocked contact raises a Threat feed alert. Domain
  lists (abuse.ch URLhaus, OpenPhish, Botvrij.eu) are checked against every
  DNS lookup and raise an alert on a listed host or its subdomains; they warn
  but do not block, since those hosts often share addresses with other sites.
  Exceptions (an address, network or domain) override every list, from
  the Threats tab or straight from an alert. The Threats tab holds the feeds,
  the lookup of an address or domain against every list, the exceptions and
  the export of the blocked ranges as CIDR lines, and marks a list Stale
  when it is more than 3 days old (7 for lists you import by hand). The
  lookup also checks up to 500 pasted lines at once (addresses, networks,
  domains, URLs) and MD5, SHA-1 or SHA-256 file hashes against hash lists you
  import (abuse.ch MalwareBazaar exports need a personal key, so there is no
  download for them). You can add up to 10 address or domain lists of your
  own by their https URL. Addresses you block from an alert are listed there
  too, with a Remove button.
- **Suspicious behaviour**: alerts, labelled Suspicious, when an app connects
  out to a port malware is known for (1337, 4444, 5555, 6667, 12345, 31337),
  checks in with one server like clockwork (six or more contacts 10 seconds to
  an hour apart, within 10%), or looks up DNS names with a part over 50
  characters, names that look randomly made up, or 60 different names under
  one domain in a minute. Two more compare an app with its own past, below.
  They are guesses and say so; each check has its own
  switch in the Threats tab, on by default. A DNS name or check-in alert is
  raised once per app and site while it is in your history, also after a
  restart. When Iris does not know the name behind an address, check-ins count
  per address. Each
  suspicious or threat-feed alert, and its card, can isolate the app for an hour, block it, block the
  address for every app (for a DNS alert, the addresses the name resolved
  to, since Iris filters by address), cut the live connection, or mark the
  app fine for that check. Known-bad ports and threat-feed hits can also
  isolate the app on their own, off by default; Windows, its service host and
  Iris itself are never isolated.
- **Unusual traffic**: two of the suspicious checks learn what is usual for each
  app from the traffic Iris already saves. One alerts when an app sends at least
  1 GB to the internet in a day (UTC) and at least five times what it sent on
  its busiest day in the past 6 weeks; the other when it exchanges data with at
  least 500 internet hosts, five times its busiest day. The alert gives
  both figures, and says when the app's file changed in the past week, since an
  update may explain it. Iris looks once an hour, so an alert can come up to an
  hour late, or later if the PC slept or was off; it looks back up to six days.
  It judges an app only after two weeks of history with at least
  seven active days, and raises each check at most once a week per app, also
  after a restart. These alerts can isolate or block the app, or mark it
  fine. Traffic on your own network, Windows itself and its service
  host are left out, but a device of yours that apps reach by a public-looking
  name, such as nas.example.com, counts as internet. An upload too small, too close to the app's own record, or
  made by a new app is not flagged, nor are connection attempts nobody answers.
- **Act on an alert**: first-connection, app-changed, traffic-spike and
  new-destination alerts can isolate the app for an hour or block it, straight
  from the Alerts tab. No alert offers to cut off Windows itself or its service
  host (`svchost.exe`), since that can take the whole network down.
- **Dismiss**: clears an alert and nothing else. It blocks nothing, and Iris
  can alert you about the same thing again, except for a suspicious DNS name or
  regular check-ins still in your history, or unusual traffic in the past week. Reading or acting on an alert also
  dismisses it. Filter by New or Dismissed, and Reopen one to make it new again.
- **DNS log**: which app looked up which host name, when, and how often.
- **Search**: filter alerts, blocked connections and DNS lookups by text and
  date range.
- **History**: one search across every stored alert, blocked connection, DNS
  lookup and connection, and the data each app exchanged with each host, by
  app, path, host or address, with a date range and Load more. Alerts and
  connections export to CSV. History is kept 90 days by default (traffic per
  host, 45), and the database is capped at 500 MB; change both limits in
  Settings, History.
- **Connection log**: the TCP connections each app makes outside this PC, with
  the host or address, port, direction, country, start and end time, and data.
  It is on by default; turn it off or clear it in Settings, History. Repeated
  connections to the same place share an entry until 10 minutes pass without
  one. After 500 new entries in an hour, an app's further connections are only
  counted. The log is kept to about a quarter of the database cap, and when the
  database is full its oldest entries go before any other history. Iris checks
  once a second, so very short connections can be missed. It follows up to 64
  connections per process, so for a process with more, the log's data and counts
  are partial. A connection is incoming when something on this PC listens on
  its port. If the listener closed before Iris saw it, the connection shows as
  outgoing.
- **Diagnostics**: Settings shows the database size, row counts and the end of
  the engine log, and copies them for a bug report with user names, profile
  paths and host names taken out. Nothing is sent anywhere.

To watch addresses, put one
IP or CIDR per line (with `#` comments) in `%ProgramData%\Iris\watchlist.txt`.

## What works and what does not

| Area | Status |
|---|---|
| Windows upgrades | Tested 0.5.0 → 0.6.0 → 0.6.1 → 0.7.0 with existing rules, settings and history, and 0.7.0 → 0.7.1 → 0.7.2 test builds with existing settings and history. The rules file format is the same in both |
| Offline map | Tested country selection, app filtering, switching views, both themes and resizing on Windows. Checked the revised projection at three window widths. The globe is tested in the installed app. |
| Memory use | The installed app levelled off at about 86 MB in half an hour with the window open on Activity, and stayed below 145 MB in 12 minutes of changing tabs. In simulated runs it held about 91 MB over 24 hours, and stayed under 230 MB over 8 hours of constant tab switching. |
| Firewall | Tested on Windows. Blocking and unblocking work, and a block survives a Windows restart and an upgrade while other apps stay online. |
| Rule notes, conflict warnings and block counts | Tested in the installed app against the Windows firewall, including after an engine restart. Notes on rules from a plugin are only unit-tested |
| Settings backup and app groups | Tested in the installed app against the Windows firewall: a group blocks, allows and opens its apps, and a restore brings back or removes the same rules and groups. Failures forced at each step are only unit-tested |
| Past days and traffic by country in Usage | Tested in the installed app: stepping to and typing a past day, the globe, and a download counted for the right site and country over IPv4. The upgrade of saved history is only unit-tested |
| DNS and DHCP in Ask mode | Tested on Windows 11: name lookup and address renewal work in Ask mode while another program on the DNS port is held. Not yet run on Windows 10 |
| Activity and Usage | Process details, signature checks, connection rankings and period comparisons tested on Windows. The new process details opened in the installed app; script names are only unit-tested |
| Threat feeds | Tested on Windows with a controlled address: blocking, exceptions, logging and range export work, and a failed download keeps the existing blocks. Entries touching private, Tailscale, loopback or multicast space are refused |
| Domain feeds | Tested on Windows with a controlled domain. Alert only, no blocking. URLhaus is import-only: abuse.ch exports need a personal Auth-Key since October 2026 |
| Suspicious behaviour | Runs on live traffic. The random-looking name check stays quiet about most hyphenated and abbreviated host names. It can still flag an ordinary one, or miss a made-up one |
| Unusual traffic | **Built, no alert seen in real use yet.** Each app needs about two weeks of history first. Tuned on simulated traffic, so real false alarms may differ |
| Alert triage, feed lookup, range export | Tested on Windows, including isolating an app from its alert |
| History search, retention, alert CSV, diagnostics | Search, alert CSV and diagnostics tested on Windows. Pruning is tested on a temporary database file |
| Connection log, traffic search | Tested in the installed app. Search limits and pruning are tested on temporary database files |
| DNS and proxy change alerts | Tested on Windows, including the proxy alert over Remote Desktop |
| Do Not Disturb | Tested on Windows: alert cards stay hidden while it is on. Ask mode's Allow and Block cards still show |
| Restore internet | Tested on Windows, including right after an engine crash |
| DNS log | Tested on Windows: lookups are matched to the app that asked, including one that exited at once |
| Updates | Manual only: Check for updates opens the Releases page |

### What Iris does not cover

- **Other people who use this PC.** Anyone signed in to this PC with their own
  Windows account can open Iris and see its history, including the sites every
  app contacted. Only an administrator, or the account an administrator
  approved, can change rules.
- **Linux (WSL) and virtual machines.** Their traffic may not follow your rules,
  Ask mode or Lockdown. This has not been tested.
- **Private DNS.** An app that looks names up itself, such as a browser with its
  own DNS over HTTPS, does not appear in the DNS log or the domain warnings for
  those lookups, and its connections may show only an address. Iris still sees
  and can block the connections.
- **Download limits.** These need the WinDivert driver. Windows and some security
  software can refuse to load it, and then the limit is not set. Upload limits
  do not need it.
- **Smart App Control.** On a PC where this Windows 11 setting is on, Windows may
  refuse to run the setup, because it is not code-signed.

## Privacy

Iris never phones home.

- **No telemetry.** No analytics, usage statistics, crash reports or
  identifiers are collected or sent anywhere.
- **No automatic network requests.** Out of the box, neither the engine nor the
  app contacts any server: no update checks, no license checks, no online
  lookups. The one exception is a switch you turn on yourself (below).
- **Everything stays on your machine.** Traffic history with its countries, the connection log,
  alerts, DNS lookups and each block rule's count live in a local SQLite database
  under `%ProgramData%\Iris`. Rules and their notes are in `rules.json`, and app
  groups in `groups.json`, in the same folder. You can turn the connection log
  off, or clear it, in Settings, History. Other people with a Windows account on
  this PC can see this history in Iris.
- **A settings backup is an ordinary file.** It lists your apps' paths, your
  network names, the hardware address of each profile's router and the full
  address of any threat list you added. Iris saves it only in Downloads. Keep it
  private.
- **Lookups are local.** Country data comes from a database bundled with the
  engine. Host names come only from the lookups Windows already made; Iris sends no
  DNS queries of its own, not even reverse lookups.

**Threat-feed refresh (off by default).** If you turn on Threats, Threat
feeds, Refresh the lists daily, the engine downloads only these lists, about
once a day, with a plain HTTPS GET (no cookies, no identifiers, redirects
refused):

- `https://feodotracker.abuse.ch/downloads/ipblocklist.txt`
- `https://www.spamhaus.org/drop/drop.txt`
- `https://rules.emergingthreats.net/blockrules/compromised-ips.txt`
- `https://cinsscore.com/list/ci-badguys.txt`
- `https://www.botvrij.eu/data/ioclist.ip-dst.raw`
- `https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt`
- `https://www.botvrij.eu/data/ioclist.domain.raw`

abuse.ch URLhaus and MalwareBazaar are never downloaded: they need a personal
key, so you import them by hand.

**Lists you add by URL.** A list you add yourself under Threats, Threat feeds,
Add a list by URL is contacted only while that same refresh switch is on, with
the same plain GET, and never otherwise. Adding one sends nothing.

Leave it off and import the same files by hand; Iris then makes no network
requests at all.

Iris opens a web page in your browser only when you click one of these:

| You click | What opens |
|---|---|
| Settings, Check for updates | this repository's latest release on GitHub |
| A connection's whois link | who.is, with that remote IP in the address |
| A connection's VirusTotal link | virustotal.com, with that host or IP |
| A link a plugin added to a connection | the link the plugin supplied |

## How it works

A small privileged engine (a Windows service) does the real work with the
Windows Filtering Platform (WFP) and kernel network events (ETW). An
unprivileged desktop app drives it over a local, access-controlled named pipe,
so monitoring and rules keep running with the window closed. Rule changes go
through a separate admin-only channel with a UAC prompt, unless you authorize
your account once under Settings, Rule changes.

```
crates/iris-core          models, engine traits, aggregation, feed parsing
crates/iris-ipc           wire protocol shared by the service and the app
crates/iris-platform-win  ETW capture, WFP filters, connections
crates/iris-plugin        the SDK plugin authors build against
crates/iris-store         SQLite history, usage rollups, alerts, DNS and connection logs
service                   the privileged Windows service (iris-engine)
app                       the ceri + SolidJS desktop app
```

## Plugins

Plugins are optional programs under `%ProgramData%\Iris\plugins\<id>\` with a
`plugin.json` manifest declaring what they want: observe traffic, annotate
endpoints, raise alerts, suggest rules, show a panel, and the exact hosts they
need to reach. None is installed by default, and nothing runs until you approve
it in the Plugins tab.

Each plugin runs under a restricted low-integrity token, and its network access
is pinned by the firewall to the hosts you approved (an empty list means no
network at all). A plugin cannot change rules; at most it files a suggestion
you accept yourself. Plugin authors implement one trait from the `iris-plugin`
crate and call `run()`.

## Development

```
cd app
pnpm install
pnpm build          # the pages the desktop app compiles in
cargo build --release -p iris-service -p iris-app
```

A debug build loads the pages from the Vite dev server: run `pnpm dev` next to
`cargo run -p iris-app` and page edits apply without a rebuild.

```
cargo test --locked                                  # all Rust tests
cargo clippy --locked --all-targets -- -D warnings   # lint
cd app && pnpm test && pnpm build                    # frontend tests and types
```

CI runs all of these on every push. Details in [CONTRIBUTING.md](CONTRIBUTING.md).

`installer\build.ps1` builds everything and writes the setup, a portable zip
and `SHA256SUMS.txt` to `dist\`; it needs Inno Setup 6
(`winget install JRSoftware.InnoSetup`), or pass `-StageOnly` to skip the setup.

## Requirements

- Windows 10 or 11, x64
- Use it from the PC's own screen or a Remote Desktop session: the engine
  accepts any active desktop session (see [SECURITY.md](SECURITY.md)).
- To build: the latest stable Rust (MSVC toolchain), Node 22, pnpm 9

## Roadmap

In development:

- **Iris 0.8.0 for Windows**: the next version. See the
  [0.8.0 milestone](https://github.com/greenjacketcoder/iris/milestone/5) for what is proposed.
- **macOS version**: a separate app, with no release date yet.

Later plans are in [ROADMAP.md](ROADMAP.md).

## Credits and license

**This app is built on the original [Iris by rot (zeo/iris)](https://github.com/zeo/iris).**
The engine, the firewall and the desktop app all started from its 0.3.0 code.
This Windows-only version is developed separately by
[greenjacketcoder](https://github.com/greenjacketcoder) and is not an official
zeo/iris release, so please report problems with it
[here](https://github.com/greenjacketcoder/iris/issues), not to the original project.

Licensed under [MIT](LICENSE). The original project was dual-licensed MIT or
Apache-2.0; this fork uses the MIT option. IP-to-country data is DB-IP's
[IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)
(CC-BY-4.0); WinDivert is used under the LGPLv3. See [NOTICE](NOTICE).
The bundled Rust crates, npm packages and fonts are listed with their licenses
in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), which also ships with the
program.
