// The half of the world that faces the viewer, seen from far away.

const RAD = Math.PI / 180;

// the place in the middle, in degrees, and how far zoomed in
export interface View { lon: number; lat: number; zoom: number }

export interface Ring {
  // x, y, z on the unit sphere, z towards the north pole. A plain array: the
  // app's own engine reads it several times faster than a typed one.
  points: number[];
  middle: number[];
  // sine of the angle from the middle to the furthest point
  reach: number;
}

type Path = Pick<CanvasRenderingContext2D, "moveTo" | "lineTo" | "closePath" | "arc">;

// One outline in tenths of a degree: where it starts, then each step from
// there. A place too small to outline is a single point.
export function ring(outline: number[]): Ring {
  const points: number[] = [];
  const middle = [0, 0, 0];
  let lon = 0, lat = 0;
  for (let i = 0; i < outline.length; i += 2) {
    lon += outline[i];
    lat += outline[i + 1];
    const out = Math.cos(lat / 10 * RAD);
    const x = out * Math.cos(lon / 10 * RAD);
    const y = out * Math.sin(lon / 10 * RAD);
    const z = Math.sin(lat / 10 * RAD);
    points.push(x, y, z);
    middle[0] += x;
    middle[1] += y;
    middle[2] += z;
  }
  const length = Math.hypot(middle[0], middle[1], middle[2]);
  for (let i = 0; i < 3; i++) middle[i] /= length;
  let near = 1;
  for (let i = 0; i < points.length; i += 3) {
    near = Math.min(near, middle[0] * points[i] + middle[1] * points[i + 1] + middle[2] * points[i + 2]);
  }
  return { points, middle, reach: Math.sqrt(Math.max(0, 1 - near * near)) };
}

// the middle of a country's largest piece
export const center = (shape: Ring[]) => shape.reduce((a, b) => (b.reach > a.reach ? b : a)).middle;

// the same in degrees, to turn the globe to
export function middle(shape: Ring[]) {
  const [x, y, z] = center(shape);
  return { lon: Math.atan2(y, x) / RAD, lat: Math.asin(z) / RAD };
}

// Add outlines to a path, with the globe's middle at x, y. A point behind the
// horizon moves out to the rim, so an outline that goes over it follows the
// rim until it comes back. That holds while every piece fits on one side of
// the globe, which the test checks. Borders are lines and stay `open`. `dot` is
// the radius of a place too small to outline. All sizes are in canvas pixels:
// the app's own engine fills in quarter rows, and an edge that is nearly level
// but not on one can leave a faint streak across the picture.
export function trace(path: Path, shape: Ring[], view: View, x: number, y: number, radius: number, dot: number, open = false) {
  const cosLon = Math.cos(view.lon * RAD), sinLon = Math.sin(view.lon * RAD);
  const cosLat = Math.cos(view.lat * RAD), sinLat = Math.sin(view.lat * RAD);
  for (let k = 0; k < shape.length; k++) {
    const { points, middle, reach } = shape[k];
    const middleOut = cosLon * middle[0] + sinLon * middle[1];
    if (cosLat * middleOut + sinLat * middle[2] <= -reach) continue;
    const middleX = x + radius * (cosLon * middle[1] - sinLon * middle[0]);
    const middleY = y - radius * (cosLat * middle[2] - sinLat * middleOut);
    // zoomed in, most of the world is outside the picture
    const spread = radius * reach * Math.SQRT2 + dot;
    if (middleX + spread < 0 || middleX - spread > 2 * x || middleY + spread < 0 || middleY - spread > 2 * y) continue;
    if (points.length === 3) {
      path.moveTo(middleX + dot, middleY);
      path.arc(middleX, middleY, dot, 0, Math.PI * 2);
      continue;
    }
    for (let i = 0; i < points.length; i += 3) {
      const px = points[i], py = points[i + 1], pz = points[i + 2];
      const out = cosLon * px + sinLon * py;
      let across = cosLon * py - sinLon * px;
      let up = cosLat * pz - sinLat * out;
      if (cosLat * out + sinLat * pz < 0) {
        const push = 1 / (Math.sqrt(across * across + up * up) || 1);
        across *= push;
        up *= push;
      }
      const row = Math.round((y - radius * up) * 4) / 4;
      if (i) path.lineTo(x + radius * across, row);
      else path.moveTo(x + radius * across, row);
    }
    if (!open) path.closePath();
  }
}

// how far a line to the other side of the world rises, in parts of the radius
export const LIFT = 0.12;
const STEPS = 48;

// The shortest way from one place to another as points in the air above it,
// higher the further it goes. Both ends are on the ground.
export function arc(from: number[], to: number[]): number[] {
  const angle = Math.acos(Math.max(-1, Math.min(1, from[0] * to[0] + from[1] * to[1] + from[2] * to[2])));
  const points: number[] = [];
  for (let i = 0; i <= STEPS; i++) {
    const part = i / STEPS;
    const height = (1 + LIFT * angle / Math.PI * Math.sin(part * Math.PI)) / Math.sin(angle);
    const a = Math.sin((1 - part) * angle) * height;
    const b = Math.sin(part * angle) * height;
    points.push(a * from[0] + b * to[0], a * from[1] + b * to[1], a * from[2] + b * to[2]);
  }
  return points;
}

// Add such a line to a path, leaving out what the globe is in front of.
export function traceArc(path: Path, points: number[], view: View, x: number, y: number, radius: number) {
  const cosLon = Math.cos(view.lon * RAD), sinLon = Math.sin(view.lon * RAD);
  const cosLat = Math.cos(view.lat * RAD), sinLat = Math.sin(view.lat * RAD);
  let drawing = false;
  for (let i = 0; i < points.length; i += 3) {
    const out = cosLon * points[i] + sinLon * points[i + 1];
    const across = cosLon * points[i + 1] - sinLon * points[i];
    const up = cosLat * points[i + 2] - sinLat * out;
    const seen = cosLat * out + sinLat * points[i + 2] >= 0 || across * across + up * up >= 1;
    if (seen) {
      const row = Math.round((y - radius * up) * 4) / 4;
      if (drawing) path.lineTo(x + radius * across, row);
      else path.moveTo(x + radius * across, row);
    }
    drawing = seen;
  }
}
