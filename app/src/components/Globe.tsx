import { createEffect, createMemo, on, onMount } from "solid-js";
import { canvasFrames, syncCanvasSize, watchCanvasTheme } from "../lib/canvas";
import { arc, center, LIFT, middle, ring, trace, traceArc, type Ring, type View } from "../lib/globe";
import outlines from "./globe.json";

const shapes = new Map(Object.entries(outlines.countries).map(([name, country]) => [name, country.map(ring)]));
const land = [...shapes.values()].flat();
const borders = outlines.borders.map(ring);
const START: View = { lon: 0, lat: 20, zoom: 1 };
const TURN = 10;
// seen from straight above their start, the lines have no curve
const ASIDE = 40;
const MAX_ZOOM = 4;
// a press that moves less than this is still a click
const DRAG_START = 4;
const DOT = 2.5;
// line widths in CSS pixels, for the fewest and the most connections
const THIN = 0.75;
const THICK = 2.5;

export default function Globe(props: {
  /** connected countries, the busiest first, with how strongly to colour each in percent */
  busy: [string, number][];
  /** the country the lines start from, if any; undefined until that is known */
  from: string | undefined;
  /** the country shown as chosen */
  focus: string;
  selected: string;
  onHover: (name: string) => void;
  onPick: (name: string) => void;
}) {
  let canvas!: HTMLCanvasElement;
  let request = () => {};
  let view: View = START;
  // new lists arrive with every tick; only a change in what they say is drawn
  const busy = createMemo(() => props.busy.filter(([name]) => shapes.has(name)), [], {
    equals: (a, b) => a.length === b.length && a.every(([name, weight], i) => name === b[i][0] && weight === b[i][1]),
  });

  const lines = createMemo(() => {
    const start = shapes.get(props.from ?? "");
    return start ? busy().filter(([name]) => name !== props.from).map(([name, weight]) =>
      ({ name, weight, points: arc(center(start), center(shapes.get(name)!)) })) : [];
  });

  const look = (next: Partial<View>) => {
    const { lon, lat, zoom } = { ...view, ...next };
    view = {
      lon: ((lon + 540) % 360 + 360) % 360 - 180,
      lat: Math.max(-90, Math.min(90, lat)),
      zoom: Math.max(1, Math.min(MAX_ZOOM, zoom)),
    };
    request();
  };
  const reset = () => {
    const [first] = busy();
    const { lon, lat } = first ? middle(shapes.get(first[0])!) : START;
    look({ lon: lon + (lines().length && first[0] === props.from ? ASIDE : 0), lat, zoom: 1 });
  };
  const zoomBy = (factor: number) => look({ zoom: view.zoom * factor });
  // everything is drawn in canvas pixels, `scale` of them to a CSS pixel
  let scale = 1;
  const radius = () => (Math.min(canvas.width, canvas.height) / 2 - 2 * scale) / (1 + LIFT) * view.zoom;
  const outline = (ctx: CanvasRenderingContext2D, shape: Ring[], open = false) => {
    ctx.beginPath();
    trace(ctx, shape, view, canvas.width / 2, canvas.height / 2, radius(), DOT * scale, open);
  };

  onMount(() => {
    const ctx = canvas.getContext("2d")!;
    let paintedTheme: string | undefined;
    const paint = () => {
      // Multiples of 4 stay whole at 125, 150 and 175 %, so the picture can be
      // copied to the screen as it is. Scaling it took most of each redraw.
      const box = canvas.parentElement!.getBoundingClientRect();
      const [left, top] = [box.left, box.top].map((edge) => Math.ceil(edge / 4) * 4 - edge);
      const [w, h] = [box.width - left, box.height - top].map((size) => Math.floor(size / 4) * 4);
      if (w <= 0 || h <= 0) return;
      Object.assign(canvas.style, { left: `${left}px`, top: `${top}px`, width: `${w}px`, height: `${h}px` });
      scale = window.devicePixelRatio || 1;
      // setting the size also clears the picture, and in the app's own engine
      // that costs far less than clearRect
      if (!syncCanvasSize(canvas, w, h, scale)) canvas.width = canvas.width;
      paintedTheme = document.documentElement.dataset.theme;
      const style = getComputedStyle(canvas);
      const [sea, landColor, connected, chosen, line] = ["--recess", "--line2", "--in", "--live", "--out"]
        .map((name) => style.getPropertyValue(name).trim());

      const fill = (color: string, alpha = 1) => {
        ctx.globalAlpha = alpha;
        ctx.fillStyle = color;
        ctx.fill();
        ctx.globalAlpha = 1;
      };
      outline(ctx, land);
      // The rim is a ring just outside the land, filled along with it. The inner
      // circle runs from a full turn back to 0: the app's own engine draws
      // nothing for 0 to a full turn counterclockwise, and the sea would fill in.
      const [x, y, rim] = [canvas.width / 2, canvas.height / 2, radius()];
      ctx.moveTo(x + rim + scale, y);
      ctx.arc(x, y, rim + scale, 0, Math.PI * 2);
      ctx.moveTo(x + rim, y);
      ctx.arc(x, y, rim, Math.PI * 2, 0, true);
      fill(landColor);
      for (const [name, weight] of busy()) {
        outline(ctx, shapes.get(name)!);
        fill(connected, weight / 100);
      }
      if (shapes.has(props.focus)) {
        outline(ctx, shapes.get(props.focus)!);
        fill(chosen);
      }
      outline(ctx, borders, true);
      ctx.strokeStyle = sea;
      ctx.lineWidth = 0.6 * scale;
      ctx.stroke();
      const draw = ({ name, weight, points }: { name: string; weight: number; points: number[] }) => {
        ctx.beginPath();
        traceArc(ctx, points, view, x, y, rim);
        ctx.strokeStyle = name === props.focus ? chosen : line;
        ctx.lineWidth = (THIN + (THICK - THIN) * weight / 100) * scale;
        ctx.stroke();
      };
      // the chosen one last, so it is on top
      lines().filter(({ name }) => name !== props.focus).forEach(draw);
      lines().filter(({ name }) => name === props.focus).forEach(draw);
    };
    request = canvasFrames(canvas, paint);
    watchCanvasTheme(() => paintedTheme, request);
    // start on the busiest country, once there is one
    let aimed = false;
    createEffect(() => {
      if (busy().length && !aimed && props.from !== undefined) {
        aimed = true;
        reset();
      }
      props.focus;
      lines();
      request();
    });
    createEffect(on(() => props.selected, (name) => {
      if (name !== picked && shapes.has(name)) look(middle(shapes.get(name)!));
      picked = "";
    }));
  });

  // chosen on the globe itself, so already in view
  let picked = "";
  let drag: { x: number; y: number; view: View } | undefined;
  let dragged = false;
  const under = (event: MouseEvent) => {
    const ctx = canvas.getContext("2d")!;
    return busy().findLast(([name]) => {
      outline(ctx, shapes.get(name)!);
      return ctx.isPointInPath(event.offsetX * scale, event.offsetY * scale);
    })?.[0] ?? "";
  };
  const onMove = (event: PointerEvent) => {
    if (!event.buttons) drag = undefined;
    if (!drag) {
      const name = under(event);
      canvas.style.cursor = name ? "pointer" : "";
      props.onHover(name);
      return;
    }
    const dx = event.clientX - drag.x;
    const dy = event.clientY - drag.y;
    if (!dragged && Math.hypot(dx, dy) < DRAG_START) return;
    dragged = true;
    canvas.style.cursor = "grabbing";
    const degrees = 180 / Math.PI / radius() * scale;
    look({ lon: drag.view.lon - dx * degrees, lat: drag.view.lat + dy * degrees });
  };
  const onWheel = (event: WheelEvent) => {
    const before = view.zoom;
    zoomBy(Math.exp(-event.deltaY / 600));
    // at either limit the wheel scrolls the page as usual
    if (view.zoom !== before) event.preventDefault();
  };
  const onKey = (event: KeyboardEvent) => {
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    const step = TURN / view.zoom;
    const actions: Record<string, () => void> = {
      ArrowLeft: () => look({ lon: view.lon - step }),
      ArrowRight: () => look({ lon: view.lon + step }),
      ArrowUp: () => look({ lat: view.lat + step }),
      ArrowDown: () => look({ lat: view.lat - step }),
      "+": () => zoomBy(1.25),
      "=": () => zoomBy(1.25),
      "-": () => zoomBy(0.8),
      "0": reset,
    };
    if (!Object.hasOwn(actions, event.key)) return;
    event.preventDefault();
    actions[event.key]();
  };

  return (
    <div class="globe">
      <div class="globe-view" tabindex="0" role="application" onKeyDown={onKey}
        aria-label="Globe. Arrow keys turn it, plus and minus zoom, 0 resets. The list has every connected country.">
        <canvas ref={canvas}
          onPointerDown={(event) => {
            if (event.button) return;
            canvas.setPointerCapture(event.pointerId);
            drag = { x: event.clientX, y: event.clientY, view };
            dragged = false;
          }}
          onPointerMove={onMove}
          onPointerUp={() => { drag = undefined; }}
          onPointerLeave={() => props.onHover("")}
          onClick={(event) => {
            const name = dragged ? "" : under(event);
            if (!name) return;
            picked = name;
            props.onPick(name);
          }}
          onWheel={onWheel} />
      </div>
      <div class="seg" role="group" aria-label="Globe controls">
        <button aria-label="Zoom out" onClick={() => zoomBy(0.8)}>−</button>
        <button aria-label="Zoom in" onClick={() => zoomBy(1.25)}>+</button>
        <button onClick={reset}>Reset</button>
      </div>
    </div>
  );
}
