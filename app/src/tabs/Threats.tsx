import { createEffect, createSignal, For, on, Show } from "solid-js";
import { invoke } from "../lib/host";
import { restores } from "../lib/backup";
import { engine } from "../lib/engine";
import { logUnlessOffline } from "../lib/errors";
import { Icon } from "../components/Icon";
import { Suspicious } from "./Suspicious";
import { unblockAddress } from "../lib/respond";
import {
  addCustomFeed,
  addException,
  ageText,
  batchEntries,
  describeLookup,
  exportRanges,
  isStale,
  listFeeds,
  lookupFeeds,
  lookupMany,
  lookupRows,
  removeCustomFeed,
  removeException,
  type LookupRow,
  type Feed,
  type FeedState,
} from "../lib/feeds";

const noun = (feed: Feed) => ({ ip: "addresses", domain: "domains", hash: "hashes" })[feed.kind];

// "today 11:52", "1 day ago", "5 days ago"
const updatedText = (ms: number) => {
  const age = ageText(ms, Date.now());
  return age === "today" ? `today ${new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}` : age;
};

const feedStatus = (feed: Feed) =>
  feed.updated_ms !== null
    ? `${feed.entries.toLocaleString()} ${noun(feed)} · updated ${updatedText(feed.updated_ms)}`
    : feed.url
      ? `Not loaded. Download ${feed.url} and import it.`
      : "Not loaded. Its publisher needs a free account key to download it, so download it yourself and import it.";

// which section the last feed change reports under
type Section = "feeds" | "exceptions" | "blocked" | "export";

const LIST_KINDS: { id: "ip" | "domain"; label: string }[] = [
  { id: "ip", label: "Addresses" },
  { id: "domain", label: "Domains" },
];

// the Threats tab: lookup, the lists and their switches, the refresh switch,
// the exceptions, the suspicious-behaviour checks, and the export
export function Threats() {
  const [feeds, setFeeds] = createSignal<FeedState>();
  const [feedMsg, setFeedMsg] = createSignal<{ at: Section; text: string }>();
  const msgFor = (at: Section) => (feedMsg()?.at === at ? feedMsg()?.text : "");
  const [busy, setBusy] = createSignal(false);
  const [entry, setEntry] = createSignal("");
  const [query, setQuery] = createSignal("");
  const [found, setFound] = createSignal("");
  const [many, setMany] = createSignal("");
  const [rows, setRows] = createSignal<LookupRow[]>([]);
  const [manyMsg, setManyMsg] = createSignal("");
  const [checking, setChecking] = createSignal(false);
  const [listUrl, setListUrl] = createSignal("");
  const [listKind, setListKind] = createSignal<"ip" | "domain">("ip");
  const checkMany = async () => {
    const entries = batchEntries(many());
    setRows([]);
    if (typeof entries === "string") {
      setManyMsg(entries);
      return;
    }
    if (entries.length === 0) return;
    setChecking(true);
    setManyMsg("");
    try {
      const next = lookupRows(entries, await lookupMany(entries), feeds()?.feeds ?? []);
      setRows(next);
      const listed = next.filter((row) => row.verdict === "listed").length;
      setManyMsg(`${listed} of ${next.length} ${next.length === 1 ? "entry is" : "entries are"} on a loaded list.`);
    } catch (error) {
      setManyMsg(String(error));
    }
    setChecking(false);
  };
  const addList = () => {
    const url = listUrl().trim();
    if (!url) return;
    void changeFeeds("feeds", async () => {
      await addCustomFeed(url, listKind());
      setListUrl("");
      return `Added ${url}. It loads when you import a copy, or at the next daily refresh if that is on.`;
    });
  };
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
    } catch (error) {
      logUnlessOffline("list_feeds", error);
    }
  };
  const changeFeeds = async (at: Section, run: () => Promise<string>) => {
    if (busy()) return;
    setBusy(true);
    setFeedMsg(undefined);
    try {
      setFeedMsg({ at, text: await run() });
    } catch (error) {
      setFeedMsg({ at, text: String(error) });
    }
    await readFeeds();
    setBusy(false);
  };
  const importFeed = (feed: Feed) =>
    changeFeeds("feeds", async () => {
      const count = await invoke<number | null>("feed_import", { id: feed.id, kind: feed.kind });
      return count === null ? "" : `Loaded ${count.toLocaleString()} ${noun(feed)} into ${feed.name}.`;
    });
  const allow = () => {
    const value = entry().trim();
    if (!value) return;
    void changeFeeds("exceptions", async () => {
      await addException(value);
      setEntry("");
      return `No feed will block or flag ${value} now.`;
    });
  };

  // now, after a settings file is restored, and when the engine comes back
  createEffect(on([restores, engine.online], () => void readFeeds()));

  return (
    <section>
      <div class="head">
        <div class="titles">
          <h2>Threats</h2>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Look up</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Look up an address or domain</span>
            <span class="set-desc">
              Checks every loaded list, switched on or off, and the exceptions. Takes an address, network, domain, URL,
              or an MD5, SHA-1 or SHA-256 file hash. Hashes are checked only against hash lists you import.
            </span>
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
            <span class="set-name">Check many at once</span>
            <span class="set-desc">
              Up to 500 lines of addresses, networks, domains, URLs or hashes. Blank lines and lines starting with #
              are skipped.
            </span>
            <Show when={manyMsg()}><span class="set-desc">{manyMsg()}</span></Show>
          </div>
          <button class="btn" disabled={checking() || !many().trim()} onClick={() => void checkMany()}>
            <Icon name="search" /> Check all
          </button>
        </div>
        <label class="field area">
          <textarea
            aria-label="Entries to look up, one per line"
            placeholder={"198.51.100.7\n203.0.113.0/24\nhttps://example.com/page"}
            rows={5}
            value={many()}
            onInput={(event) => setMany(event.currentTarget.value)}
          />
        </label>
        <Show when={rows().length > 0}>
          <table class="tbl lookup-results">
            <thead>
              <tr>
                <th>Entry</th>
                <th>Verdict</th>
                <th>Lists</th>
              </tr>
            </thead>
            <tbody>
              <For each={rows()}>
                {(row) => (
                  <tr>
                    <td>{row.entry}</td>
                    <td>{row.verdict}</td>
                    <td>{row.detail}</td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </Show>
      </div>

      <div class="set-group">
        <div class="set-section">Threat feeds</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Block known-bad addresses</span>
            <span class="set-desc">
              Every app is blocked from reaching an address on an enabled list, in both directions, and the first
              block of each address raises an alert. Domain lists only warn: the first lookup of a listed host
              raises an alert, but nothing is blocked, since those hosts often share addresses with other sites.
              Hash lists block nothing either; only the lookup above reads them.
            </span>
            <Show when={msgFor("feeds")}><span class="set-desc">{msgFor("feeds")}</span></Show>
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
                  <Show when={stale(feed)}>. This list is old, so it may miss current threats; refresh or import it again.</Show>
                </span>
                <Show when={feed.error}><span class="set-desc">Last refresh failed, the previous list stays: {feed.error}</span></Show>
              </div>
              <button class="btn" disabled={busy()} onClick={() => void importFeed(feed)}>
                <Icon name="upload" /> Import
              </button>
              <Show when={feed.custom}>
                <button
                  class="btn"
                  disabled={busy()}
                  aria-label={`Remove ${feed.name}`}
                  onClick={() => void changeFeeds("feeds", () => removeCustomFeed(feed.id).then(() => `Removed ${feed.name}.`))}
                >
                  <Icon name="x" /> Remove
                </button>
              </Show>
              <Show when={feed.kind !== "hash"}>
                <button
                  class="rocker"
                  role="switch"
                  aria-checked={feed.enabled}
                  aria-label={`Block ${feed.name}`}
                  disabled={busy()}
                  onClick={() => void changeFeeds("feeds", () => invoke("feed_set_enabled", { id: feed.id, enabled: !feed.enabled }).then(() => ""))}
                >
                  <span class="knob" />
                </button>
              </Show>
            </div>
          )}
        </For>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Add a list by URL</span>
            <span class="set-desc">
              The https address of a plain list of addresses or domains, up to 10 lists. Iris contacts it only while
              the daily refresh below is on; you can also import a downloaded copy.
            </span>
          </div>
          <div class="seg" role="group" aria-label="The list holds">
            <For each={LIST_KINDS}>
              {(option) => (
                <button classList={{ on: listKind() === option.id }} aria-pressed={listKind() === option.id} onClick={() => setListKind(option.id)}>
                  {option.label}
                </button>
              )}
            </For>
          </div>
          <label class="field">
            <input
              aria-label="List address"
              placeholder="https://example.com/list.txt"
              value={listUrl()}
              onInput={(event) => setListUrl(event.currentTarget.value)}
              onKeyDown={(event) => event.key === "Enter" && addList()}
            />
          </label>
          <button class="btn" disabled={busy() || !listUrl().trim()} onClick={addList}>Add</button>
        </div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Refresh the lists daily</span>
            <span class="set-desc">
              Off by default. When on, Iris downloads only the feed addresses above that have one, including lists
              you added by URL, about once a day, and sends nothing but that request.
            </span>
          </div>
          <button
            class="rocker"
            role="switch"
            aria-checked={feeds()?.auto_refresh ?? false}
            aria-label="Refresh the lists daily"
            disabled={busy() || !feeds()}
            onClick={() => void changeFeeds("feeds", () => invoke("feed_set_refresh", { enabled: !feeds()?.auto_refresh }).then(() => ""))}
          >
            <span class="knob" />
          </button>
        </div>
      </div>

      <div class="set-group">
        <div class="set-section">Exceptions</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Never block or flag</span>
            <span class="set-desc">
              Addresses, networks, or domains no feed may block or flag. A domain covers its subdomains. Use this
              for a list entry you know is wrong.
            </span>
            <Show when={msgFor("exceptions")}><span class="set-desc">{msgFor("exceptions")}</span></Show>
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
                onClick={() => void changeFeeds("exceptions", () => removeException(exception).then(() => ""))}
              >
                <Icon name="x" /> Remove
              </button>
            </div>
          )}
        </For>
      </div>

      <Show when={(feeds()?.blocked.length ?? 0) > 0}>
        <div class="set-group">
          <div class="set-section">Blocked addresses</div>
          <div class="set-row">
            <div class="set-meta">
              <span class="set-name">Blocked for every app</span>
              <span class="set-desc">Addresses you blocked from an alert. Every app is blocked from them, both ways.</span>
              <Show when={msgFor("blocked")}><span class="set-desc">{msgFor("blocked")}</span></Show>
            </div>
          </div>
          <For each={feeds()?.blocked ?? []}>
            {(entry) => (
              <div class="set-row sub">
                <div class="set-meta">
                  <span class="set-name">{entry}</span>
                </div>
                <button
                  class="btn"
                  disabled={busy()}
                  aria-label={`Unblock ${entry}`}
                  onClick={() => void changeFeeds("blocked", () => unblockAddress(entry).then(() => ""))}
                >
                  <Icon name="x" /> Remove
                </button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <Suspicious />

      <div class="set-group">
        <div class="set-section">Export</div>
        <div class="set-row">
          <div class="set-meta">
            <span class="set-name">Export blocked ranges</span>
            <span class="set-desc">Saves every address range the feeds block now, less the exceptions, as a text file.</span>
            <Show when={msgFor("export")}><span class="set-desc">{msgFor("export")}</span></Show>
          </div>
          <button
            class="btn"
            disabled={busy()}
            onClick={() => void changeFeeds("export", async () => `Saved ${await exportRanges()}.`)}
          >
            <Icon name="download" /> Export
          </button>
        </div>
      </div>
    </section>
  );
}
