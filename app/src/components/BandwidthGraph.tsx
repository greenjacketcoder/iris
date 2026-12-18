import { createEffect, onMount } from "solid-js";
import { canvasFrames, skipQuietFrame, watchCanvasTheme } from "../lib/canvas";

// a sample the graph plots: sent/received bytes-per-second at a moment. the ring
// is filled by the live stream once the engine is running; until then the scope
// shows a baseline and says it is waiting.
export interface Sample {
  sent: number;
  recv: number;
}

export function BandwidthGraph(props: {
  /** ring of recent samples, newest last; empty => idle */
  data?: () => Sample[];
  /** height in px */
  height?: number;
}) {
  let canvas!: HTMLCanvasElement;

  onMount(() => {
    const ctx = canvas.getContext("2d")!;
    const unchanged = skipQuietFrame(canvas);
    let paintedTheme: string | undefined;
    const request = canvasFrames(canvas, (force) => {
      const dpr = window.devicePixelRatio || 1;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      const samples = props.data?.() ?? [];
      if (unchanged(samples, w, h, dpr, force)) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      paintedTheme = document.documentElement.dataset.theme;
      const style = getComputedStyle(canvas);
      const line = style.getPropertyValue("--line").trim() || "#262626";
      const steel = style.getPropertyValue("--steel").trim() || "#d6d6d6";

      // grid: horizontal divisions + faint verticals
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
        // idle: a plain baseline and a short note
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

      // live: scale to the peak in view, plot received (filled) + sent (line)
      const n = samples.length;
      let peak = 1;
      for (let i = 0; i < n; i++) {
        peak = Math.max(peak, samples[i].sent, samples[i].recv);
      }
      const x = (i: number) => (i / (n - 1)) * w;
      const y = (v: number) => h - (v / peak) * (h - 4) - 1;

      // received: a flat steel area under a solid line
      ctx.beginPath();
      ctx.moveTo(0, h);
      samples.forEach((s, i) => ctx.lineTo(x(i), y(s.recv)));
      ctx.lineTo(w, h);
      ctx.closePath();
      ctx.fillStyle = steel;
      ctx.globalAlpha = 0.16;
      ctx.fill();
      ctx.globalAlpha = 1;
      ctx.strokeStyle = steel;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      samples.forEach((s, i) => (i ? ctx.lineTo(x(i), y(s.recv)) : ctx.moveTo(x(i), y(s.recv))));
      ctx.stroke();

      // sent: a dashed line in the emphasis text color, so it never reads as received
      ctx.strokeStyle = style.getPropertyValue("--text-strong").trim() || "#f8f8f8";
      ctx.lineWidth = 1.5;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      samples.forEach((s, i) => (i ? ctx.lineTo(x(i), y(s.sent)) : ctx.moveTo(x(i), y(s.sent))));
      ctx.stroke();
      ctx.setLineDash([]);
    });

    watchCanvasTheme(() => paintedTheme, request);
    createEffect(() => {
      props.data?.();
      request();
    });
  });

  return (
    <div class="scope" style={{ height: `${props.height ?? 300}px` }}>
      <canvas ref={canvas} />
    </div>
  );
}
