import { createSignal, Show } from "solid-js";
import { RestorePreview } from "../components/RestorePreview";
import { openBackup, saveBackup, type BackupPreview } from "../lib/backup";
import { engineTask } from "../lib/engine";
import { revealItemInDir } from "../lib/host";

// Settings > Backup: everything the engine enforces, as a file and back
export function Backup() {
  const [busy, setBusy] = createSignal(false);
  const [msg, setMsg] = createSignal("");
  const [preview, setPreview] = createSignal<BackupPreview | null>(null);
  const waiting = () => busy() || !!engineTask() || !!preview();
  let trigger!: HTMLButtonElement;

  const save = async () => {
    setBusy(true);
    setMsg("");
    try {
      const path = await saveBackup();
      setMsg(`Saved to ${path}.`);
      // the file is safe by now and the line above says where
      await revealItemInDir(path).catch(() => {});
    } catch (error) {
      setMsg(String(error));
    }
    setBusy(false);
  };
  const open = async () => {
    setBusy(true);
    setMsg("");
    try {
      setPreview(await openBackup());
    } catch (error) {
      setMsg(String(error));
    }
    setBusy(false);
    if (!preview()) trigger.focus();
  };
  const close = (restored: boolean) => {
    setPreview(null);
    setMsg(restored ? "Settings restored." : "");
    trigger.focus();
  };

  return (
    <div class="set-group">
      <div class="set-section">Backup</div>
      <div class="set-row">
        <div class="set-meta">
          <span class="set-name">Settings file</span>
          <span class="set-desc">
            Holds your rules, app groups, firewall mode, network profiles, speed limits, data plan and quotas, threat feed
            choices and suspicious behaviour switches. History, display and notification choices, plugins and the downloaded
            threat lists are left out.
          </span>
          <span class="set-desc">
            The file names your apps and networks, and holds the full address of any threat list you added. Keep it
            private.
          </span>
        </div>
      </div>
      <div class="set-actions">
        <button class="btn" disabled={waiting()} onClick={() => void save()}>Back up settings</button>
        <button ref={trigger} class="btn" disabled={waiting()} onClick={() => void open()}>Restore from a file</button>
        <span class="set-msg" role="status">{msg()}</span>
      </div>
      <Show when={preview()} keyed>{(shown) => <RestorePreview preview={shown} close={close} />}</Show>
    </div>
  );
}
