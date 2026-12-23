import { createEffect, createSignal, on, onMount } from "solid-js";
import { canvasFrames, skipQuietFrame, watchCanvasTheme } from "../lib/canvas";

// a sample the graph plots: sent/received bytes-per-second at a moment. the ring
// is filled by the live stream once the engine is running; until then the scope
// shows a baseline and says it is waiting.
export interface Sample {
  sent: number;
  recv: number;
}

// samples stop while the window is hidden. they come every four seconds at the
// slowest, so a longer wait than this is a gap and not a line
const GAP_MS = 10_000;

export function BandwidthGraph(props: {
  /** ring of recent samples, newest last; empty => idle */
  data?: () => Sample[];
  /** when a point was taken, to space points by time; without it they are spaced evenly */
  timeAt?: (index: number) => number | undefined;
  /** height in px */
  height?: number;
  /** open one point; given, the plot takes clicks and keyboard focus */
  onPick?: (index: number) => void;
  /** the screen-reader text for one point */
  describe?: (index: number) => string;
}) {
  let canvas!: HTMLCanvasElement;
  // the point the keyboard is on; arrows move it, Enter opens it
  const [cursor, setCursor] = createSignal<number>();
  let paintedCursor: number | undefined;
  const count = () => props.data?.().length ?? 0;
  const at = (index: number | undefined) =>
    index === undefined ? undefined : Math.max(0, Math.min(count() - 1, index));

  const time = (i: number) => props.timeAt?.(i) ?? i;
  const gapBefore = (i: number) => i > 0 && time(i) - time(i - 1) > GAP_MS;

  // how far along the plot a point sits, 0 to 1
  const fraction = (index: number) => {
    const from = time(0);
    return (time(index) - from) / (time(count() - 1) - from);
  };

  onMount(() => {
    const ctx = canvas.getContext("2d")!;
    const unchanged = skipQuietFrame(canvas);
    let paintedTheme: string | undefined;
    let paintedGap = false;
    const paint = (force: boolean) => {
      const dpr = window.devicePixelRatio || 1;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      const samples = props.data?.() ?? [];
      const point = at(cursor());
      // a quiet graph with a gap is not the flat line that is safe to keep
      const gap = samples.some((_, i) => gapBefore(i));
      if (unchanged(samples, w, h, dpr, force || point !== paintedCursor || gap || paintedGap)) return;
      paintedGap = gap;
      paintedCursor = point;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      paintedTheme = document.documentElement.dataset.theme;
      const style = getComputedStyle(canvas);
      const line = style.getPropertyValue("--line").trim() || "#262626";
      const steel = style.getPropertyValue("--steel").trim() || "#d6d6d6";

      ctx.strokeStyle = line;
      ctx.lineWidth = 1;
      const rows = 4;
      for (let i = 0; i <= rows; i++) {
        const y = Math.round((i / rows) * h) + 0.5;
        ctx.globalAlpha = i === rows ? 0.9 : 0.5;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(w, y);
        ctx.stroke();
      }
      ctx.globalAlpha = 0.25;
      const cols = 12;
      for (let i = 1; i < cols; i++) {
        const x = Math.round((i / cols) * w) + 0.5;
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, h);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;

      if (samples.length < 2) {
        const deep = style.getPropertyValue("--steel-deep").trim() || "#6f6f6f";
        const faint = style.getPropertyValue("--faint").trim() || "#8a8a8a";
        ctx.strokeStyle = deep;
        ctx.beginPath();
        ctx.moveTo(0, h - 0.5);
        ctx.lineTo(w, h - 0.5);
        ctx.stroke();

        ctx.fillStyle = faint;
        ctx.font = `12px "Hanken Grotesk", "Segoe UI", sans-serif`;
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText("Waiting for traffic", w / 2, h / 2);
        return;
      }

      const n = samples.length;
      let peak = 1;
      for (let i = 0; i < n; i++) {
        peak = Math.max(peak, samples[i].sent, samples[i].recv);
      }
      const x = (i: number) => fraction(i) * w;
      const y = (v: number) => h - (v / peak) * (h - 4) - 1;
      const plot = (value: (s: Sample) => number) =>
        samples.forEach((s, i) => (i && !gapBefore(i) ? ctx.lineTo(x(i), y(value(s))) : ctx.moveTo(x(i), y(value(s)))));

      ctx.beginPath();
      ctx.moveTo(0, h);
      samples.forEach((s, i) => {
        if (gapBefore(i)) {
          ctx.lineTo(x(i - 1), h);
          ctx.lineTo(x(i), h);
        }
        ctx.lineTo(x(i), y(s.recv));
      });
      ctx.lineTo(w, h);
      ctx.closePath();
      ctx.fillStyle = steel;
      ctx.globalAlpha = 0.16;
      ctx.fill();
      ctx.globalAlpha = 1;
      ctx.strokeStyle = steel;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      plot((s) => s.recv);
      ctx.stroke();

      // sent: a dashed line in the emphasis text color, so it never reads as received
      ctx.strokeStyle = style.getPropertyValue("--text-strong").trim() || "#f8f8f8";
      ctx.lineWidth = 1.5;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      plot((s) => s.sent);
      ctx.stroke();
      ctx.setLineDash([]);

      if (point !== undefined) {
        ctx.strokeStyle = steel;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(Math.round(x(point)) + 0.5, 0);
        ctx.lineTo(Math.round(x(point)) + 0.5, h);
        ctx.stroke();
      }
    };

    const request = canvasFrames(canvas, paint);
    watchCanvasTheme(() => paintedTheme, request);
    createEffect(() => {
      cursor();
      request();
    });
    // draw new samples in the frame that shows their numbers; waiting for the
    // next one would lay out and paint the page twice
    createEffect(on(() => props.data?.(), () => {
      if (!document.hidden) paint(false);
    }, { defer: true }));
  });

  const pickAt = (event: MouseEvent) => {
    const n = count();
    if (n < 2) return;
    const target = event.offsetX / (canvas.clientWidth || 1);
    let nearest = 0;
    for (let i = 1; i < n; i++) {
      if (Math.abs(fraction(i) - target) < Math.abs(fraction(nearest) - target)) nearest = i;
    }
    props.onPick?.(nearest);
  };
  const onKey = (event: KeyboardEvent) => {
    const n = count();
    if (n < 2) return;
    const current = at(cursor()) ?? n - 1;
    const step: Record<string, number> = { ArrowLeft: -1, ArrowRight: 1, PageUp: -10, PageDown: 10 };
    if (event.key in step) setCursor(at(current + step[event.key]));
    else if (event.key === "Home") setCursor(0);
    else if (event.key === "End") setCursor(n - 1);
    else if (event.key === "Enter" || event.key === " ") props.onPick?.(current);
    else return;
    event.preventDefault();
  };

  return (
    <div
      class="scope"
      classList={{ pickable: !!props.onPick && count() > 1 }}
      style={{ height: `${props.height ?? 300}px` }}
      tabindex={props.onPick ? 0 : undefined}
      role={props.onPick ? "slider" : undefined}
      aria-label={props.onPick ? "Bandwidth graph. Use the arrow keys to pick a moment and Enter to see it" : undefined}
      aria-valuemin={props.onPick ? 0 : undefined}
      aria-valuemax={props.onPick ? Math.max(0, count() - 1) : undefined}
      aria-valuenow={props.onPick ? at(cursor()) ?? Math.max(0, count() - 1) : undefined}
      aria-valuetext={props.onPick && count() > 1 ? props.describe?.(at(cursor()) ?? count() - 1) : undefined}
      onClick={props.onPick ? pickAt : undefined}
      onKeyDown={props.onPick ? onKey : undefined}
      onBlur={() => setCursor(undefined)}
    >
      <canvas ref={canvas} />
    </div>
  );
}
