import { openUrl } from "./host";

// iris makes no network requests of its own, so a manual check just opens the
// releases page in the browser
export async function checkNow(): Promise<string> {
  await openUrl("https://github.com/greenjacketcoder/iris/releases/latest");
  return "Opened the releases page in your browser.";
}
