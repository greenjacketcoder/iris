// what the host replies while no engine is connected (dispatch in ipc.rs)
const OFFLINE = new Set(["engine offline", "ipc not ready"]);
export const isOffline = (error: unknown): boolean => typeof error === "string" && OFFLINE.has(error);

// a background read: an offline engine is expected and stays quiet, anything
// else is a real failure and is logged with what was being read
export function logUnlessOffline(what: string, error: unknown): void {
  if (!isOffline(error)) console.error(`${what} failed:`, error);
}

// a read behind a view's own message line: offline stays quiet there too
export const shownUnlessOffline = (error: unknown): string => (isOffline(error) ? "" : String(error));
