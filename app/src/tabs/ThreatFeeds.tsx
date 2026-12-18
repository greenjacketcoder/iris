import { createSignal, For, onMount, Show } from "solid-js";
import { invoke } from "../lib/host";
import { Icon } from "../components/Icon";
import {
  addException,
  ageText,
  describeLookup,
  exportRanges,
  isStale,
  listFeeds,
  lookupFeeds,
  removeException,
  type Feed,
  type FeedState,
} from "../lib/feeds";

const noun = (feed: Feed) => (feed.kind === "domain" ? "domains" : "addresses");

const feedStatus = (feed: Feed) =>
  feed.updated_ms !== null
    ? `${feed.entries.toLocaleString()} ${noun(feed)}, updated ${new Date(feed.updated_ms).toLocaleString()}.`
    : feed.url
      ? `Not loaded. Download ${feed.url} and import it.`
      : "Not loaded. Its publisher needs a free account key to download it, so download it yourself and import it.";

// the Settings > Threat feeds group: the lists, their switches, the refresh
// switch, and the exceptions
export function ThreatFeeds() {
  const [feeds, setFeeds] = createSignal<FeedState>();
  const [feedMsg, setFeedMsg] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [entry, setEntry] = createSignal("");
  const [query, setQuery] = createSignal("");
  const [found, setFound] = createSignal("");
  const check = async () => {
    const value = query().trim();
    if (!value) return;
    try {
      setFound(describeLookup(value, await lookupFeeds(value), feeds()?.feeds ?? []));
    } catch (error) {
      setFound(String(error));
    }
  };
  const stale = (feed: Feed) => isStale(feed, feeds()?.auto_refresh ?? false, Date.now());
  const readFeeds = async () => {
    try {
      setFeeds(await listFeeds());
    } catch {
      /* engine offline */
    }
  };
  const changeFeeds = async (run: () => Promise<string>) => {
    if (busy()) return;
    setBusy(true);
    setFeedMsg("");
    try {
      setFeedMsg(await run());
    } catch (error) {
      setFeedMsg(String(error));
    }
    await readFeeds();
    setBusy(false);
  };
  const importFeed = (feed: Feed) =>
    changeFeeds(async () => {
      const count = await invoke<number | null>("feed_import", { id: feed.id });
      return count === null ? "" : `Loaded ${count.toLocaleString()} ${noun(feed)} into ${feed.name}.`;
    });
  const allow = () => {
    const value = entry().trim();
    if (!value) return;
    void changeFeeds(async () => {
      await addException(value);
      setEntry("");
      return `No feed will block or flag ${value} now.`;
    });
  };

  onMount(() => void readFeeds());

  return (
    <div class="set-group">
      <div class="set-section">Threat feeds</div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Block known-bad addresses</span>
          <span class="set-desc">
            Every app is blocked from reaching an address on an enabled list, in both directions, and the first
            block of each address raises an alert. Domain lists only warn: the first lookup of a listed host
            raises an alert, but nothing is blocked, since those hosts often share addresses with other sites.
          </span>
          <Show when={feedMsg()}><span class="set-desc">{feedMsg()}</span></Show>
        </div>
      </div>
      <For each={feeds()?.feeds ?? []}>
        {(feed) => (
          <div class="set-row sub">
            <div class="set-meta">
              <span class="set-name">
                {feed.name}
                <Show when={stale(feed)}> · Stale</Show>
              </span>
              <span class="set-desc">
                {feedStatus(feed)}
                <Show when={feed.updated_ms !== null}> ({ageText(feed.updated_ms!, Date.now())})</Show>
                <Show when={stale(feed)}> This list is old, so it may miss current threats; refresh or import it again.</Show>
              </span>
              <Show when={feed.error}><span class="set-desc">Last refresh failed, the previous list stays: {feed.error}</span></Show>
            </div>
            <button class="btn" disabled={busy()} onClick={() => void importFeed(feed)}>
              <Icon name="upload" /> Import
            </button>
            <button
              class="rocker"
              role="switch"
              aria-checked={feed.enabled}
              aria-label={`Block ${feed.name}`}
              disabled={busy()}
              onClick={() => void changeFeeds(() => invoke("feed_set_enabled", { id: feed.id, enabled: !feed.enabled }).then(() => ""))}
            >
              <span class="knob" />
            </button>
          </div>
        )}
      </For>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Refresh the lists daily</span>
          <span class="set-desc">
            Off by default. When on, Iris downloads only the feed addresses above that have one, about once a day,
            and sends nothing but that request.
          </span>
        </div>
        <button
          class="rocker"
          role="switch"
          aria-checked={feeds()?.auto_refresh ?? false}
          aria-label="Refresh the lists daily"
          disabled={busy() || !feeds()}
          onClick={() => void changeFeeds(() => invoke("feed_set_refresh", { enabled: !feeds()?.auto_refresh }).then(() => ""))}
        >
          <span class="knob" />
        </button>
      </div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Exceptions</span>
          <span class="set-desc">
            Addresses, networks, or domains no feed may block or flag. A domain covers its subdomains. Use this
            for a list entry you know is wrong.
          </span>
        </div>
        <label class="field">
          <input
            aria-label="Address or network to allow"
            placeholder="203.0.113.7, 203.0.113.0/24 or example.com"
            value={entry()}
            onInput={(event) => setEntry(event.currentTarget.value)}
            onKeyDown={(event) => event.key === "Enter" && allow()}
          />
        </label>
        <button class="btn" disabled={busy() || !entry().trim()} onClick={allow}>Allow</button>
      </div>
      <For each={feeds()?.exceptions ?? []}>
        {(exception) => (
          <div class="set-row sub">
            <div class="set-meta">
              <span class="set-name">{exception}</span>
            </div>
            <button
              class="btn"
              disabled={busy()}
              aria-label={`Remove the exception for ${exception}`}
              onClick={() => void changeFeeds(() => removeException(exception).then(() => ""))}
            >
              <Icon name="x" /> Remove
            </button>
          </div>
        )}
      </For>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Look up an address or domain</span>
          <span class="set-desc">Checks every loaded list, switched on or off, and the exceptions.</span>
          <Show when={found()}><span class="set-desc">{found()}</span></Show>
        </div>
        <label class="field">
          <input
            aria-label="Address or domain to look up"
            placeholder="198.51.100.7 or example.com"
            value={query()}
            onInput={(event) => setQuery(event.currentTarget.value)}
            onKeyDown={(event) => event.key === "Enter" && void check()}
          />
        </label>
        <button class="btn" disabled={!query().trim()} onClick={() => void check()}>
          <Icon name="search" /> Check
        </button>
      </div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Export blocked ranges</span>
          <span class="set-desc">Saves every address range the feeds block now, less the exceptions, as a text file.</span>
        </div>
        <button
          class="btn"
          disabled={busy()}
          onClick={() => void changeFeeds(async () => `Saved ${await exportRanges()}.`)}
        >
          <Icon name="download" /> Export
        </button>
      </div>
    </div>
  );
}
