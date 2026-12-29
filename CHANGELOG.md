# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-28

### Added
- Usage has a Summary view for the chosen day, week or month: a chart by hour or day, the busiest hour or day, the top site and country, new apps, and how many alerts Iris raised. An app that updates into a new folder counts as a new app there.

### Changed
- The IP-to-country data is from December 2026. It was from July. Traffic already saved keeps the country it had.
- A regular check-ins alert names the site the app contacts, when Iris knows it, and gives longer intervals in minutes.
- A traffic spike alert says how much the app usually moves in a busy minute, instead of how many times more this was.
- An app that already uses 10 or more sites, such as a browser, no longer raises a new destination alert for each new one. Apps that use only a few sites still do.

### Fixed
- A download limit can be set without an upload limit. Iris used to say "could not set the cap:" and leave the app unlimited.
- Iris raises an alert when it cannot set a saved speed limit at start, or the lower speed of a spent quota, for example because security software blocks the driver for download limits. The upload half now still holds. Before, only the engine log said so.
- A connection shows the site its own app looked up. When two apps used different sites on the same address, Iris gave both the name looked up last, so History, Usage and new destination alerts could name a site the app never asked for. When an app never asked Windows for a name, Iris still shows the newest one any app looked up.
- A block now stays on an app that moves to a new folder when it updates, such as `app-1.2` to `app-1.3`. The new version used to start with no rules, so it could connect again. Iris copies the block rules of the version before it when it first connects, adds it to the same app groups and tells you. Allow rules, paused blocks, the timed blocks Iris sets itself, quotas and speed limits are not copied. An app that already got out from under its block this way needs blocking once more.
- An app in Program Files that moves to a new version folder when it updates is no longer announced as a new app, unless a block stayed with another version. Ask mode still asks about it.
- Activity keeps up with blocks Iris adds or ends by itself, for an updated app or an automatic isolation. It used to show the change only after you opened Protect or the app's details.
- A rule you accept from a plugin works like one you make yourself, even when the plugin writes the app's path with capitals. Activity did not show such a block, and your own rule for the app was added next to it instead of replacing it. Where both were saved, Iris now keeps the newer one.
- Iris no longer repeats a regular check-ins alert each time the PC restarts or Iris updates, or for each address of the same site. An app gets one alert per site, or per address when Iris does not know its name, while that alert is in your history.
- A traffic spike alert no longer counts traffic that programs on this PC send each other over localhost. Traffic to your local network and the internet still counts.

## [0.7.2] - 2026-12-26

### Added
- App groups in Protect: give a few apps one name, then block, allow or open them together. Iris first lists every rule the choice touches, then changes all of them or none. Making, editing or deleting a group changes no rule.
- Settings can back up every setting to one file: rules, app groups, firewall mode, network profiles, speed limits, data plan and quotas, threat feed choices with their exceptions and blocked addresses, and the suspicious behaviour switches. Before, only rules could be saved. Timed rules and rules that belong to a network profile are included.
- Restoring a file first shows what it would add, change and remove, and warns when it changes the firewall mode. Nothing changes until you select Restore.
- Usage shows traffic by country. Choose Countries for a map or globe of how much data went to and came from each country in the chosen period, and select a country for its apps and hosts. It counts TCP and UDP traffic, but not traffic inside this PC. The map in Activity still shows the connections open now. Iris now saves a country with each app's hourly traffic, looked up on this PC. Traffic saved before this version has a country only where the connection log knows it. The rest, including most downloads and all local traffic, shows as Unknown location.
- Usage can show any of the last 45 days. Pick a day, or step back and forward one day at a time.

### Changed
- A restore puts everything in the file in force, or changes nothing. Importing rules used to stop halfway when Windows refused one, and leave the rules before it changed. Older rules files still work and show the same preview.
- A rule in a file for an app that is not on this PC no longer stops the import. It waits until the app is installed.

### Fixed
- Data an app downloads over TCP now counts for the site it came from. Iris used to save it under this PC's own address, so the connection log and an app's host history showed 0 B received for most sites, and a connection's speed in Activity left its downloads out. The totals per app and adapter were right. Downloads saved before this version stay under this PC's address.
- The date fields in Graph, History and Alerts show the date you type. They used to stay blank. They take a date as YYYY-MM-DD.

## [0.7.1] - 2026-12-24

### Added
- The globe draws a line from your country to each connected country, thicker for more connections. Choosing a country highlights its line. The lines start at the country set in Windows, and Lines from, under the globe, picks another one or turns them off. Nothing is looked up online.
- A rule can have a note that says why it exists. A new button on an app's row in Protect opens a panel with all of its rules, where you can add, change or clear a note and remove a rule. Notes are part of the rules backup. A rule you accept from a plugin gets the plugin's name and reason as its note.
- Iris warns when one rule overrides another. A rule with no effect, or one that is partly overridden, names the rule that decides its traffic, and the app's row in Protect shows a warning.
- Each block rule shows how many times it has stopped something and when it last did. Counting starts with this version, and the counts stay on this PC.

### Changed
- A block rule now always wins over an allow rule for the same traffic. Before, Windows could pick either. A rule for an address, port or protocol still goes before one for the whole app.
- Turning Internet back on for an app, or choosing Open, pauses a rule that has a note instead of removing it. Blocking the app again brings back the note and the count. Choosing Open on a paused rule removes it.
- Alerts and the map in Activity do less work on each live update.

### Fixed
- Memory no longer climbs by hundreds of megabytes while the window is open. It could pass 700 MB within an hour. In a simulated 24 hours on the app list it levelled off at about 91 MB.
- Iris no longer keeps the country and other details of every address seen since the window opened. It keeps about the newest 4,000, and asks the engine again when an older one returns.
- Graph no longer holds on to memory each time you step through it with the arrow keys, resize the window or change the theme. It also uses less CPU.
- Importing a rules backup keeps each rule's network profile. A rule meant for one network used to apply on every network after an import.

## [0.7.0] - 2026-12-23

### Added
- Restore internet, in Settings and on the banner shown when the engine is not running, stops the engine and lifts every Iris block and speed limit after you confirm and approve the Windows prompt. Your rules and mode are kept and apply again when the engine next starts.
- A process's details in Activity show when Iris first saw the app, and the product name and version its file states. Iris reads the file only when you open the details, and only from fixed drives.
- For Node, Python and Java, the details name the script and its folder, such as server.js in shop-api. The arguments are never shown, and nothing from the command line is stored, logged or exported.
- A connection log saves the TCP connections each app makes outside this PC: host or address, port, direction, country, start and end time, and data. It is on by default, stays on this PC, and follows the same retention as the rest of History. Older connections may be removed sooner, because the log uses at most about a quarter of the database size limit. Data and counts are partial for a process with more than 64 connections. Turn it off or clear it in Settings, History.
- History also searches the connection log and the data saved for each app and host, by app, path, host or address and by date. Connections export to CSV.
- Two more suspicious-behaviour checks compare each app with its own past: an app that sends far more to the internet in a day than on its busiest day in the past 6 weeks, and one that exchanges data with far more hosts. Each alert gives the amount seen and that busiest day, and says when the app's file changed in the past week, since an update may explain it. Iris learns an app for two weeks first, looks once an hour, and skips Windows itself and your own network, except a device apps reach by a public-looking name. They use the traffic Iris already saves, alert at most once a week per app and check, and have their own switches in Threats.
- The map can be shown as a globe. Choose Globe above the map, then drag to turn it, scroll or use + and − to zoom, and Reset to go back to your busiest country. The arrow keys, + and − and 0 do the same. Choosing a country in the list turns the globe to it. Iris remembers the choice, and Flat stays the default. The globe has no lines from your PC, because Iris does not look up where you are.

### Changed
- A connection is shown as incoming only when something on this PC listens on its port. Iris used to compare the two port numbers, which could get torrents, games and local tools wrong. The first-connection alerts use the same direction, and the suspicious port and beaconing checks, which look only at outgoing connections, now cover the ones that were mislabelled.
- A connection's speed in Activity no longer includes UDP traffic the app sends to the same address through the same port, as Remote Desktop does. The app's own totals are the same.
- Declining a Windows approval prompt now says so, and other failures to start the engine as administrator give the cause. Both used to show the same message.
- After `iris-engine --clear-firewall`, a crashed engine no longer comes back by itself seconds later and blocks again. It stays off until you start it or restart Windows, and then recovers from crashes as before. The command reports a failure if the engine did not stop.
- The engine saves each minute of usage and last-seen times together, so it writes to the disk less often. If the engine crashes, up to the last minute of app traffic can be missing, along with sites first contacted in that minute.
- If saving usage fails, the engine keeps the numbers and tries again for up to a minute instead of dropping them at once.
- The engine does less work for each network event it counts. The totals it records are the same.
- Copy address in a connection's details says whether the copy worked. You can also select the details to copy them yourself.
- The info card, tray graph and launch at login switches move only once Iris has saved the change. If it cannot, the reason shows beside the switch.
- Graph draws each update once instead of twice, and the charts no longer redraw over and over while the engine is down.

### Fixed
- The random-looking name check no longer flags most ordinary host names made of abbreviations and hyphens, such as backend-sync-prd. It judges each part of the name, so adding a word or a hyphen to a made-up name does not hide it.
- Restarting the engine no longer repeats a suspicious DNS name alert that is still in your history.
- The suspicious port and beaconing checks skip a device on your own network when Windows reports its IPv4 address in IPv6 form.
- Switching to Ask no longer cuts off name lookup and address renewal. While Ask is on, Windows' DNS Client and DHCP Client services can do both without an Allow. Everything else is still held, including encrypted DNS, other programs using those ports, and programs that start their own svchost.exe. Your own block rules still win, and Lockdown still blocks everything. If Iris cannot set this up, it raises an alert and keeps trying. An app you blocked can still have names looked up through Windows.
- The tray icon and its tooltip go back to normal when the engine disconnects, instead of showing the last speeds.
- The data plan shows how far over the cap you are, such as 125% used. It used to stop at 100%.
- If Iris cannot load usage history, Usage shows no totals instead of 0 B and offers a retry.
- Opening a connection's details moves the keyboard focus into them, and closing them moves it back to the connection or, if it has ended, to the search box.
- A plugin's open tab keeps the focus and its place when Iris reads the plugin list again. If the plugin goes away, Iris moves to Protect and stays there.
- An info card stays while the keyboard focus is on it. Moving the mouse over a card keeps it for another 15 seconds to read, and it closes once the mouse has left or been still that long. A new alert no longer cuts that short.
- Keep history for and Largest database size fill in when the engine starts while Settings is open. They used to stay empty until you opened Settings again. Change rules without asking says Not available until Iris has read it, instead of showing Off.
- Graph says when history is loading, missing or could not be loaded, with a retry, and reads out a window that has only one recorded point. All of these used to say Waiting for traffic.
- Activity says when the filters hide every app and offers to clear them, instead of saying No traffic yet. Screen readers hear which app an expand button belongs to and whether it is open.
- The 5m graph covers five minutes even after you spend time on other tabs, when Iris samples less often. It could stretch to 20 minutes, and clicking a point could open the wrong minute. Time when the Iris window was hidden is left blank, because the graph takes no samples then.

## [0.6.1] - 2026-12-23

This update includes the work tested in 0.6.0. The last public release was 0.5.0.

### Added
- Activity can show active connections on an offline world map. Select a country to inspect apps and destinations, or use the app filter to narrow the map.
- Check the embedded signature of a running process's executable on demand. Iris shows the publisher when Windows verifies the signature offline and supplies a name.
- Activity ranks the five busiest destinations and known countries by active connection count for the filtered apps.
- Compare recorded downloads and uploads with yesterday through the same time or the previous seven days. Month compares two 15-day periods within the 45-day history limit.
- Expand a process in Activity to see its executable path, session downloads and uploads, and up to three levels of parent processes when available.
- Usage shows the top downloader and uploader and each app's share of traffic in that direction for the selected period.
- First-connection, app-changed, traffic-spike and new-destination alerts can isolate the app for an hour or block it from the Alerts tab.

### Changed
- Dismiss replaces Resolve and Ignore, which did the same thing. It only clears the alert. The state filter is now New or Dismissed, alerts you already resolved or ignored show as Dismissed, and the CSV export uses the same words.
- Alerts and History rows line up: the app and the kind of alert lead each row, the detail and its buttons sit underneath, and the time and Dismiss keep to the right edge. History no longer names an app twice.
- Alerts no longer offer to isolate or block Windows itself or its service host (svchost.exe), because that can cut off the internet.

### Fixed
- DNS history can now identify apps that exit before Windows delivers their lookup events, however long they had been running.
- The map lists connections inside your PC and on your local network or VPN as This PC and Local network, below the countries, instead of as Unknown location.
- Countries no longer turn into Unknown location when Iris has been running for more than an hour, and a failed country lookup is tried again.
- Process details keep the parent processes and signature result when an app goes quiet, and refresh the parents in case Windows reused the process ID.
- The map's country list keeps keyboard focus when the ranking changes and when you open or leave a country.
- The map uses the Natural Earth I projection to reduce stretching at high latitudes and keeps its proportions when resized.
- Clearing an app filter no longer reopens a country whose connections disappeared.
- Activity closes expanded process details when the process row disappears, so a new process that reuses its ID starts collapsed.
- Over Remote Desktop, Iris now alerts when your proxy settings change, and you can turn on Change rules without asking. Both used to look only for a user at the PC's own screen.
- The installer explains that upgrades preserve the existing firewall mode and rules.
- If Iris cannot load an app's host history, Usage now offers a retry instead of reporting an empty history.
- Exporting blocked ranges saves iris-blocked-ranges.txt. It used to land in Downloads as iris-export.csv.
- The engine log records a refused connection once instead of every second while a Remote Desktop session is disconnected, so bug reports keep the useful lines.
- iris.exe and iris-engine.exe name their publisher and both copyright holders in their file properties. The engine had no details at all.
- The README says what to do if an antivirus program flags the installer.
- Setup shows the folder it will install to before it starts. The folder stays fixed because the engine only runs from Program Files, where other programs cannot replace it.

## [0.5.0] - 2026-12-19

First release of this Windows-only fork of [zeo/iris](https://github.com/zeo/iris).
Requires Windows 10 or 11 on an x64 processor. The installer is unsigned, so
Windows SmartScreen may display a warning. Version 0.3.0 and earlier entries
describe the original project.

### Removed
- Linux support: the platform crate, the systemd host, and the Linux CI and release jobs.
- The automatic update check and install, which ran the original project's installer against its release feed. Out of the box Iris makes no network requests; the only one is the threat-feed refresh, off unless you turn it on. Settings, Check for updates opens this repository's Releases page.
- The reverse DNS lookup in connection details. It sent a DNS query of its own for each connection you opened. The Host row now shows the name from Iris's own DNS log, or the address.

### Added
- THIRD_PARTY_NOTICES.md, installed beside LICENSE and NOTICE: the license texts of the Rust crates, npm packages and fonts built into Iris.
- A quiet first day: for 24 hours after a fresh install, new apps go to Alerts without a card, and one card says why. Settings can end it early.
- Snooze cards for 1 hour, 8 hours or until tomorrow morning, from the tray or Settings. A snooze survives a restart, the tray and Settings say when it ends, and alerts are still recorded meanwhile.
- Info cards wait while Windows Do Not Disturb (Focus Assist) is on. Windows is asked only when a card is about to show. Allow and Block cards in Ask mode still show, since a connection is waiting on them.
- A card switch for each kind of alert in Settings: first-seen apps, suspicious behaviour, threat-feed hits, DNS server changes, proxy changes, other watchers, quotas, download limits and plugins. A switched-off kind is still recorded in Alerts.
- Cards name the host an address was looked up as, from Iris's own DNS log, and fall back to the address. Nothing is looked up on the network.
- A DNS server change alert: Iris watches each connected adapter's DNS servers and says what they changed from and to. It waits for bursts (DHCP renewals, VPN connects) to settle, ignores adapters connecting or dropping, and stays quiet at start-up.
- A proxy change alert for the machine-wide WinHTTP proxy and the signed-in user's proxy (on or off, proxy server and setup script), with the old and new values.
- A Windows installer (Inno Setup): installs or updates the app and engine together, and uninstall removes every Iris firewall filter.
- Threat-feed blocklists: abuse.ch Feodo Tracker, Spamhaus DROP and Emerging Threats compromised IPs, blocked for every app in both directions through a few merged WFP filters. Lists are imported from a file; a daily refresh from the feeds' fixed URLs is available and off by default. Blocked contacts raise a Threat feed alert.
- A DNS log of which app looked up which host name, written once a minute, with its own view in Alerts.
- Text search and a date range for alerts, blocked connections and DNS lookups.
- A changed-on-disk alert is confirmed by SHA-256 before it fires, so a file whose timestamp moved but whose bytes did not stays quiet.
- CINS Score and Botvrij.eu IP lists as threat feeds.
- Threat-feed exceptions: an address, network or domain no list may block or flag, added in Settings or from a Threat feed alert. Privileged like other feed changes.
- Domain feeds (abuse.ch URLhaus, import only; OpenPhish; Botvrij.eu domains): each DNS lookup of a listed host or its subdomain raises one alert per host per run. They warn; nothing is blocked.
- Suspicious-behaviour alerts, each with its own Settings switch: outbound connections to known-bad ports, beaconing, very long DNS labels, random-looking DNS names, and DNS floods.
- A threat-feed lookup for an address or domain, an export of the blocked ranges as CIDR lines, and a Stale mark on old lists.
- Alert triage: new, resolved or ignored, with a filter in Alerts. Reading an alert resolves it.
- A Settings switch, off by default, that skips the first-seen alert for apps that only connect to this PC (localhost). Such an app is not counted as seen, so its first connection anywhere else still alerts. Turning it on shows a warning and needs the same elevation as turning a suspicious check off.
- An Open button on info cards that shows the Alerts tab.
- Bulk lookup in the Threats tab: up to 500 lines of addresses, networks, domains or URLs checked at once, each list read once for the batch, with a verdict per line.
- File-hash lookup (MD5, SHA-1, SHA-256) against hash lists you import, starting with abuse.ch MalwareBazaar, import-only since its exports need a personal key. A hash with no hash list loaded says so instead of reading as not listed.
- Custom threat lists: up to 10 address or domain lists added by their https URL, parsed and capped like the built-in feeds, downloaded only by the opt-in daily refresh, and privileged to add or remove.
- Response actions on suspicious and threat-feed alerts, in the Alerts row and on the card: Isolate app (1 hour, a timed block both ways that shows in Protect), Block app, Block this address (for every app; on a DNS alert, the addresses the name resolved to), Kill connection when the alert carries a live TCP connection, and This is fine. Rule changes take the usual rule path (grant, else one UAC prompt per rule); the result shows inline and resolves the alert.
- "This is fine": stops one check flagging one app, kept with the suspicious-behaviour switches, listed in Threats with a Remove button. Marking an app fine needs the same elevation as turning a check off.
- Optional automatic isolation, off by default, for known-bad ports and threat-feed hits only: the app is blocked both ways for an hour, and the alert says so with an Undo. Windows (System), svchost.exe and Iris's own programs are never isolated; their alert says why. Changing it needs elevation.
- Addresses blocked for every app, enforced with the threat-feed filters but not reported as feed hits, listed in Threats with a Remove button. Privileged.
- A History tab: one search across every stored alert, blocked connection and DNS lookup, by app name or path, host or address, with a log filter, a date range and Load more. The engine runs the search, so it reaches past the newest 500 alerts.
- Alert CSV export from History, with spreadsheet formulas defused.
- Settings, History: how long history is kept (90 days by default) and the largest the database may grow (500 MB by default). Changing them needs the same elevation as a rule change.
- Settings, Diagnostics: the database size and row counts and the end of the engine log, with a Copy for bug report button. The engine takes out user names, profile paths, host names and SIDs before the log leaves it.
- Graph drill-down: click a point on the graph, or focus it and press Enter, to open a side panel for that minute, hour or day. It lists the apps active then with data in and out, the hosts they talked to, and the alerts raised. Hosts are kept by the hour, so a minute shows its whole hour of hosts. Host names come from Iris's own DNS log; nothing is looked up online.
- A day picker on the graph: today, yesterday, or any day within the 45 days of usage history.
- Per-app host history: every host and address an app has talked to, with first seen, last seen and total data, sortable by each column. Open it from an app in Protect, Usage or the graph's side panel.

### Security
- Only the installed app (`Program Files\Iris\iris.exe`) can answer Allow/Block prompts, acknowledge, triage or forget alerts and apps, or cut connections. Before, any program running on the desktop could, including one approving its own prompt in Ask mode.
- Other users and plugins can no longer start a fake copy of the engine's pipe to talk to the app in its place, and the app checks that the pipe really belongs to the Iris engine service.
- A rule or feed range with a prefix wider than its address (such as `/200`) is refused. Before, it could wrap round and match every address.
- A custom feed URL on a local or private host (`localhost`, `.local`, `.lan` and similar) is refused, and a download whose host resolves to a loopback, private, link-local or carrier-grade NAT address is refused. Feed errors no longer quote what the server sent.

### Fixed
- Protect keeps the globe and remove buttons on the same line as the app name and no longer clips dropdown menus.
- The firewall is no longer open for a moment at each start: the old filters, the rules, the mode and the feed blocks are swapped in one step.
- A power cut can no longer wipe the firewall rules. Rules and settings are flushed to disk, the previous copy is kept as a backup, and a damaged file is restored from it with an alert. If the mode file is damaged with no backup, Iris uses Ask rather than Notify.
- When the rules file is damaged, the deny-all left by the last run is tracked, so switching to Notify really removes it.
- A threat-feed refresh that comes back empty no longer lifts that feed's blocks; it shows an error and the last list stays.
- One bad line no longer rejects a whole threat feed. It is skipped and counted; a list that is mostly bad is still refused.
- If the history settings cannot be read, pruning waits instead of using the 90-day default. Over the size cap, usage and DNS rows go before alerts and blocked connections.
- Accepting a plugin's rule proposal keeps it pending if the rule cannot be applied, so it can be tried again.
- A card answered elsewhere is recognised by a proper reply from the engine instead of its error text.
- Allow and Block on a card always act on the app that card shows. A new card arriving could shift the others, so a click could land on a different app.
- Clearing a History setting box no longer saves the minimum (which deleted history). An empty or unreadable value puts the saved one back.
- Esc closes only the topmost side panel, and does nothing while you type in a search or date box. The graph's side panel closes when you switch tabs, and picking another point updates it without moving focus.
- Allow on a threat-feed alert reads the address or host from the alert itself, not from its wording.
- A failed read now shows its error in the setting it belongs to, or in the log, instead of looking like an offline engine. Removing an app from Protect shows why when it fails.
- The card window refits once per change instead of once per card.
- The card window is sized to the cards it shows, measured by the page, rather than a full card's height per card. It refits when a card grows or shrinks in place, and the click-through region is reapplied after each resize (#14).
- Cards follow the app theme (System, Dark or Light), including changes made while a card is on screen.
- Opening Iris no longer re-raises cards for alerts already seen. Pending decisions come back only in Ask mode, and the startup summary counts only alerts newer than the last one announced.
- The app connects to the engine from a Remote Desktop session. The engine used to accept only the PC's own screen, so over Remote Desktop the app always showed the engine as offline.
- The proxy change alert keeps working after you sign out. The watcher used to stop for good when the signed-in user's registry hive unloaded. It now follows the next user who signs in, and lets go of the user's registry when they sign out so Windows can unload the profile.
- Diagnostics no longer come up blank when the log holds a non-Latin word, and an account name with a space in it is now fully hidden.
- A daily threat-feed refresh no longer delays timed rules, quotas or network profile switches. The downloads run on their own, and the feed filters are rebuilt once per refresh instead of once per feed.

### Changed
- Iris is now licensed under MIT only. The original project was dual-licensed MIT or Apache-2.0, and this fork takes the MIT option. Bundled WinDivert (LGPLv3) and DB-IP data (CC-BY-4.0) keep their own licenses.
- Spamhaus DROP replaces abuse.ch SSLBL as a built-in threat feed. abuse.ch retired SSLBL in January 2025 and it has had no entries since.
- Threat-feed alerts are now watch alerts that name the app, so their cards follow the Watch card switch instead of the Plugin one.
- README screenshots show the current interface.
- Alerts, blocked connections and DNS lookups are kept by age instead of by count: 90 days unless changed in Settings, pruned hourly in small batches. A connection decision still waiting for an answer is never pruned. When the database passes its size cap, the oldest history and usage go first. This replaces the old limits (1000 read, 1000 watch, 500 unread first-seen and 1000 plugin alerts; 30 days and 5000 rows for blocks and DNS lookups). Usage history still keeps 45 days.
- Flatter, quieter interface: no gradients, glows or grain; larger, more readable text; plain labels.
- Alerts and Usage show app names instead of file names; alert rows use plain line icons; threat feeds read "1,342 addresses · updated today 11:52"; the Plugins tab no longer claims plugins run today.
- A fresh install starts in Notify mode instead of Ask. Ask held every connection on the machine, DNS included, until each app was answered, which cut off the network on first start.
- The connection sampler locks the DNS map once per tick instead of once per socket.
- The data-cap poll pauses while the window is hidden.
- A minimised window gets no live updates; they resume when it shows again.
- History shows at most 1,000 rows, then asks for a narrower search.
- A smaller app: the unused web parts of the browser engine (WebGPU, audio and video, WebCodecs) are left out, and only the Latin fonts in one format are bundled.
- Notifications: Allow and Block cards appear only in Ask mode; in Notify and Lockdown a first connection is a plain notice that says it already happened. Apps seen for the first time within a few seconds share one card ("5 apps connected for the first time"), at most one new card a minute, updated in place while it shows. Suspicious and threat-feed cards rank above others, keep a slot, and carry a red mark; up to six cards queue. Cards name apps without the path or ".exe", fade out before they close, and have larger hit areas.
- New app icon: an aperture of six blades on a dark tile, with a 16-pixel variant for small sizes. The source SVGs sit beside the icons.
- The engine protocol is now version 27. Update the app and engine together.
- Dependencies updated to their latest releases: windows 0.62 to 0.101, rusqlite 0.41 to 0.44, maxminddb 0.32 to 0.34, TypeScript 5 to 7, ceri to its latest main. Held back: solid-js 2 and @solid-primitives/keyed 3 (Solid 2 rewrite), ureq 3.6 (ceri pins 3.4.0), serde 1.0.230 (ceri pins the yanked 1.0.229).
- Threat feeds, lookup, exceptions and suspicious-behaviour checks moved from Settings to their own Threats tab.
- The engine uses less CPU when idle and under load:
  - The changed-on-disk check hashes files in the background, at most once an hour per file, instead of on the sampling thread while holding the database.
  - The connection list reuses its buffer between samples.
  - The engine asks Windows only for the network and DNS events it reads.
  - Online apps no longer cost a database read every second.
  - The gateway is checked once, not twice.
  - Background threads are no longer created and destroyed every 10 seconds.
  - A download limit no longer reopens its packet filter each time the app opens a connection.
- History search is much faster when you search by app name, and it no longer holds up the engine while it runs.
- A clean start skips the full database check, which read the whole history. It still runs after a crash or power loss, and once a week.
- The database's write-ahead log is kept to 4 MB.

## [0.3.0] - 2026-12-17

### Changed
- The desktop host runs on ceri instead of Tauri: windows, tray, commands, events, dialogs and the single-instance check.
- The devtools port is served only by builds made with the devtools feature, so no local process can drive a shipped Iris.
- Linux: the engine sleeps until a packet, event or stop arrives instead of waking every second, filters socket tracepoints in the kernel, looks up only known TCP sockets, and reads service units only for listed apps.
- SQLite is built without its unused modules and up-front page cache, its cache is capped at 256 KB, and usage counts are written once a minute instead of every tick.
- The interface skips unchanged Activity, Graph, Protect and Alerts rows on each tick, pauses hidden panels and charts, and reuses chart bitmaps while resizing.
- The bundled country database stays out of the Windows heap, and the app runtime uses two worker threads.

### Fixed
- Live telemetry resumes right away after the system clock moves backward.
- Usage rows and CSV exports stay tied to the current selection.
- Protect refreshes on every reconnect and ignores superseded reads.
- A connection card drags by its header again, with its dismiss button still clickable.
- Stalled IPC readers are released when their session ends.

## [0.2.5] - 2026-11-20

### Fixed
- Offline setups offer the package they carry as an update when an older Iris is installed, instead of reporting the old version as current and installing the new one only through Repair.

## [0.2.4] - 2026-11-20

### Fixed
- The connection prompt options bar and action buttons have proper vertical spacing and aligned margins so the pills do not crowd the Allow and Block buttons.

## [0.2.3] - 2026-11-15

### Added
- A connection prompt can be answered for just the host it names, and for 1 hour or until the engine restarts. Other hosts and expired answers prompt again.
- Usage can block an app from one host in its history. A host name is blocked at each address it resolved to since the engine started, and the row shows it as blocked.
- On Windows the Alerts blocks filter lists connections Iris stopped, from block rules, lockdown, and ask mode, with the remote address, how many tries, and when it last happened. Repeated tries fold into one row; rows older than 30 days or past the newest 5000 are dropped.
- An app's data quota can slow the app instead of blocking it: once the quota is spent, upload and download are held to a set KB/s (or the app's own lower limit) until the period resets, then its own limits come back. Linux slows only uploads, and the download half pauses for an anti-cheat like any download limit.
- The Windows Firewall outbound warning has a Let Iris decide button that sets the default outbound action back to Allow on the blocking profiles, after one elevation prompt. A profile that group policy blocks is named instead, since a local change would not hold.

### Changed
- The wire protocol is now version 18. The setup updates the app and engine together.

### Fixed
- Clicking the tray icon opens a single main window and ignores mouse button press events so single and double clicks create only one window.

## [0.2.2] - 2026-11-12

### Added
- Settings choose which info cards show: first-seen apps, watcher alerts, data quotas, paused download limits, and plugin alerts, each on its own switch. Allow and Block prompts always show.

### Fixed
- One decision card per app and direction. Answering it settles every connection that app was waiting on, instead of leaving a stack of older cards for the same app.
- Prompts for an app that no longer exists on disk (an updated Store app moves to a new folder) or that are over a day old are settled by the engine. Answering one no longer fails with "resource not found".
- Cards no longer flicker or replay their entrance when the stack refreshes.
- An error on a card stays inside the card and the Allow and Block buttons stay reachable.
- Right-clicking the app or a card no longer opens the browser menu.
- The main window opens dark straight away instead of flashing white while the page loads.

### Changed
- Windows releases ship only the shared installer: the online and offline setups and the signed package. The NSIS setup, the MSI, and the updater's latest.json are gone. Copies installed with an NSIS or MSI setup from 0.1.6 on move to the shared installer at their next update check; older copies need the new setup installed by hand.
- The Linux release no longer publishes updater metadata; the .deb, .rpm, and AppImage stay.

## [0.2.1] - 2026-11-12

### Fixed
- The Linux online and offline setups and the Linux shared installer package build again. 0.2.0 shipped without them because the packer rejected an ELF installer.

## [0.2.0] - 2026-11-11

### Added
- Download speed limits per app on Windows, enforced through the bundled WinDivert 2.2.2 driver. The driver loads only while at least one download limit exists and unloads with the last one.
- Download limits pause while Easy Anti-Cheat, BattlEye, FACEIT, or Vanguard is running, and a card says so; they come back when the game exits. Upload limits stay on.
- Upload speed limits per app: Windows QoS policies on Windows, flow marks and an htb class on Linux.
- Data quotas per app, per day, week, or month. An app that spends its quota is blocked until the period resets, with a card. The monthly data plan alert moved into the engine, so it fires with the main window closed.
- Rules scoped to a remote host, port, or network, and rules that expire after a set time.
- A firewall mode switch (Ask, Notify, Lockdown) in Settings and the tray, and per-network-profile rules and modes.
- Traffic recorded per remote host, and a live throughput graph in the tray icon.
- Watcher alerts for a changed app binary, a traffic spike, a first-seen domain, and a changed gateway.
- Activity shows each connection's own download and upload rate, and edits an app's download limit, upload limit, and data quota in place.
- A warning when history is kept in memory only, and when Windows Firewall blocks outbound connections by default on any profile, which would override iris's allows.
- `iris-engine --clear-firewall` removes every iris filter and speed limit while keeping saved rules.

### Changed
- Connection cards live in a window that exists only while a card is showing, at the bottom-right of the primary monitor. With no card up, nothing of iris sits over the desktop or a game.
- Decision cards stay until answered. Info alerts show as cards in the same stack instead of Windows notifications.
- The main window is built when opened from the tray and destroyed on close, so an idle tray costs one webview less.
- Ask and Lockdown denials survive reboots and engine crashes; uninstall removes every iris filter, QoS policy, and the WinDivert driver.
- The engine log rolls over at 10 MB while the service runs.
- The wire protocol is now version 17. The setup updates the app and engine together.

### Fixed
- The Windows service answers the UI again: the sample loop supervisor no longer blocks startup.
- Firewall rules stay in force after an ungraceful engine exit, and failed filter deletes are reported instead of hanging the admin channel.
- Rule scopes, lifetimes, and profile modes are sent in a shape the engine can decode.
- A client that falls behind the alert stream gets the pending decisions resent.
- Ask-mode denials queue with a bound and publish in batches; enrichment runs on one worker with a bounded queue; the watcher's domain cache is bounded.
- QoS PowerShell calls time out, and rule-lock waits no longer stall request handling.
- The gateway probe runs before the store lock is taken.
- Store writes fsync less under WAL, and unanswered first-seen alerts are capped at the newest 500.

### Security
- Rust dependencies updated, including rusqlite 0.41 for the bundled SQLite WAL fix; frontend moved to Vite 8 and Vitest 5; CI actions pinned to current commits and built on Node 22.

## [0.1.14] - 2026-08-23

### Fixed
- Throughput sampling survives suspend/resume: rates no longer spike after a clock step, out-of-order ticks no longer stall the live view, and the sample loop no longer shares a reactor with request handling.
- A stalled byte-capture session is detected and restarted automatically; the interface shows a clear degraded state while capture is down and clears it when traffic resumes.
- Firewall rule changes keep working after a poisoned rule-store lock on the admin channel and in the desktop UI.
- The Linux engine restarts only after enforcement stays unhealthy, instead of tearing down on a single bad health sample.
- Elevated rule operations time out instead of hanging forever when the engine stops answering.
- The update check gives up after 30 seconds instead of waiting on a hung installer subprocess.
- Plugin panels back off to slow retries when a plugin stops responding, with a message that names the likely cause.
- The first live tick lands immediately after an engine reconnect, and the degraded-capture banner clears when the engine goes offline.

## [0.1.13] - 2026-08-17

### Fixed

- Network connection prompts stay topmost and visible without losing z-order or falling behind active applications.
- Connection alert publishing captures immediate baseline on startup without initial delay, and optimizes drop deduplication.
- Safe merging of incoming prompt decisions eliminates race conditions in the connection alert stack.
- Restore all pending prompt alerts across engine reconnects and restarts.

## 0.1.12 - 2026-08-12

### Fixed

- Network prompts appear without taking focus from the active application.

## 0.1.11 - 2026-08-12

### Fixed

- Pending network prompts return as soon as the desktop host reconnects to the engine.
- Windows network-event subscriptions close before their WFP engine handle.

## [0.1.10] - 2026-07-26

### Fixed

- Shared package signing resolves release artifacts from the repository root.

## [0.1.9] - 2026-07-26

### Fixed

- Shared installer packages use Iris's existing updater signer, including legacy keys that the standalone pack tool cannot open.

## [0.1.8] - 2026-07-26

### Fixed

- A connection prompt already answered by another Iris window now closes instead of showing a stale-decision error.

## [0.1.7] - 2026-07-26

### Fixed

- Sign the application executable before building shared installer packages.

## [0.1.6] - 2026-07-26

### Changed

- Updates now use the shared signed installer; this release carries the one-time bridge from the existing NSIS and MSI channels.
- Allow and Block answers from a live connection prompt now apply through the running engine on both platforms. Windows no longer opens a UAC dialog for that bounded decision.

### Fixed

- A saved Windows rule for an uninstalled application no longer leaves the service marked as running with no working engine. The rule stays enabled and is applied when the executable returns.
- The Windows service reports startup failures to the Service Control Manager, waits for the Base Filtering Engine at boot, reapplies protected state permissions, and reports service-start failures to the installer.

## [0.1.5] - 2026-07-18

### Added

- The Activity table sorts through real buttons that report the current sort to a screen reader, and its connection rows are focusable and open on Enter or Space, so sorting and the per-connection inspect and kill flow work without a mouse.
- The connection consent prompt is now announced as an alert dialog, and its waiting or failed firewall status is read aloud as it changes.
- Segmented filter and action toggles report their pressed state, and the app and activity search boxes have accessible names.

### Fixed

- The protect decision menu and the settings number fields show a visible focus ring again when reached by keyboard.
- Section micro-labels now meet the small-text contrast minimum in both themes.

## [0.1.4] - 2026-07-16

### Security

- Blocking a connection from a prompt on Windows now goes through the elevated channel; the unprivileged telemetry channel can no longer install a firewall filter on its own.
- Out-of-process plugins on Windows run inside a kill-on-close job object and with only the standard system environment, so a plugin cannot outlive the service or read variables it inherited.
- The unprivileged control channel no longer runs database or firewall work on the async reactor, closing a local denial-of-service path against the engine.

### Changed

- DNS response capture applies its port-53 filter in the kernel, so the engine wakes only for DNS traffic instead of every packet on the host.
- Less work per sampling tick in the connection monitor and tracker.

### Fixed

- The data-plan meter refreshes as soon as you set a cap or the engine connects instead of staying blank for a few minutes.
- Plugin panels no longer blank and redraw every few seconds when their data has not changed.
- Alert Allow and Block buttons act on their own row instead of disabling every pending decision at once.
- The Activity list keeps TCP and UDP connections that share addresses and ports on separate rows.
- The Known apps list and the Plugins tab show a "waiting for the engine" state while the service is unreachable instead of appearing empty.

## [0.1.3] - 2026-07-16

### Added

- Webview zoom hotkeys (Ctrl +/-/0 and Ctrl+scroll) so the interface can be scaled on small or high-density displays.

### Fixed

- Connections from apps that send the instant they open a socket (games, short-lived requests) are now attributed and prompted instead of being dropped with no prompt.
- The main window no longer clips its right edge on Linux displays that use fractional scaling.
- The connection prompt anchors to the monitor the main window is on and re-applies its position after the window maps.

## [0.1.2] - 2026-07-16

First public release.

### Added

- First public release of iris, a native firewall and network monitor for Windows and Linux.
- MIT and Apache-2.0 license files, a NOTICE for the bundled DB-IP data, and contributor, security, and code-of-conduct docs.

### Fixed

- Connection prompts and notifications now place correctly under fractional
  webview scaling on Windows and Linux, and no longer clip or stack past two
  cards.
- Duplicate connection notifications are suppressed.

## [0.1.1] - 2026-07-15

### Fixed

- AppImage runtime tooling and packaging fixes.

## [0.1.0]

Initial tagged build.

[Unreleased]: https://github.com/greenjacketcoder/iris/compare/v0.8.0...main
[0.8.0]: https://github.com/greenjacketcoder/iris/releases/tag/v0.8.0
[0.7.2]: https://github.com/greenjacketcoder/iris/releases/tag/v0.7.2
[0.7.1]: https://github.com/greenjacketcoder/iris/releases/tag/v0.7.1
[0.7.0]: https://github.com/greenjacketcoder/iris/releases/tag/v0.7.0
[0.6.1]: https://github.com/greenjacketcoder/iris/releases/tag/v0.6.1
[0.5.0]: https://github.com/greenjacketcoder/iris/releases/tag/v0.5.0
[0.3.0]: https://github.com/zeo/iris/compare/v0.2.5...v0.3.0
[0.2.5]: https://github.com/zeo/iris/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/zeo/iris/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/zeo/iris/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/zeo/iris/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/zeo/iris/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/zeo/iris/compare/v0.1.14...v0.2.0
[0.1.14]: https://github.com/zeo/iris/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/zeo/iris/compare/v0.1.10...v0.1.13
[0.1.10]: https://github.com/zeo/iris/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/zeo/iris/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/zeo/iris/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/zeo/iris/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/zeo/iris/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/zeo/iris/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/zeo/iris/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/zeo/iris/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/zeo/iris/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/zeo/iris/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/zeo/iris/releases/tag/v0.1.0
