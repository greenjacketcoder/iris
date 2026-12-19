import { onCleanup } from "solid-js";

// side panels that Esc closes. one press closes only the topmost: the open
// panel latest in the page, since panels share a spot and later ones paint on top
type Layer = { element: () => HTMLElement | undefined; close: () => void };
const layers = new Set<Layer>();

const typing = (target: EventTarget | null) =>
  target instanceof HTMLElement && (target.isContentEditable || target.matches("input, textarea, select"));

function topmost(): Layer | undefined {
  let top: Layer | undefined;
  for (const layer of layers) {
    const element = layer.element();
    if (!element?.isConnected) continue;
    const current = top?.element();
    if (!current || current.compareDocumentPosition(element) & Node.DOCUMENT_POSITION_FOLLOWING) top = layer;
  }
  return top;
}

function onKey(event: KeyboardEvent) {
  // Esc in a search box or date field belongs to that field
  if (event.key !== "Escape" || event.defaultPrevented || typing(event.target)) return;
  const top = topmost();
  if (!top) return;
  event.preventDefault();
  top.close();
}

/// close this panel on Esc while it is the topmost one; unregisters with its owner
export function closeOnEscape(element: () => HTMLElement | undefined, close: () => void) {
  const layer = { element, close };
  if (layers.size === 0) window.addEventListener("keydown", onKey);
  layers.add(layer);
  onCleanup(() => {
    layers.delete(layer);
    if (layers.size === 0) window.removeEventListener("keydown", onKey);
  });
}
