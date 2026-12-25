import { describe, expect, it } from "vitest";
import codes from "../components/countries.json";
import outlines from "../components/globe.json";
import world from "../components/world.json";
import { arc, center, LIFT, middle, ring, trace, traceArc, type Ring, type View } from "./globe";

const shapes = Object.fromEntries(Object.entries(outlines.countries).map(([name, country]) => [name, country.map(ring)]));
const borders = outlines.borders.map(ring);
const R = 1000;

// what a canvas would be asked to draw, with the globe's middle at 0, 0
function draw(shape: string | Ring[], view: View, open = false) {
  const lines: number[][][] = [];
  const path = {
    moveTo: (x: number, y: number) => void lines.push([[x, y]]),
    lineTo: (x: number, y: number) => void lines[lines.length - 1].push([x, y]),
    arc: (x: number, y: number) => void lines[lines.length - 1].push([x, y]),
    closePath() {},
  };
  trace(path, typeof shape === "string" ? shapes[shape] : shape, view, R, R, R, 2.5, open);
  return lines.map((line) => line.map(([x, y]) => [x - R, y - R]));
}
const at = (lon: number, lat: number): View => ({ lon, lat, zoom: 1 });
// filled the way a canvas fills by default, by how often the outlines wind around the spot
const covers = (lines: number[][][], x: number, y: number) => {
  let turns = 0;
  for (const line of lines) line.forEach(([ax, ay], i) => {
    const [bx, by] = line[(i + 1) % line.length];
    if (ay > y !== by > y && x < ax + (y - ay) / (by - ay) * (bx - ax)) turns += by > ay ? 1 : -1;
  });
  return turns !== 0;
};
const longest = (lines: number[][][]) => Math.max(...lines.flatMap((line) =>
  line.slice(1).map(([x, y], i) => Math.hypot(x - line[i][0], y - line[i][1]))));

it("has every country of the flat map, and Antarctica", () => {
  expect(Object.keys(outlines.countries).sort()).toEqual([...Object.keys(world), "Antarctica"].sort());
});

// one place inside each, from an atlas and not from the drawing
it.each([
  ["United States", -98, 39], ["Brazil", -47.9, -15.8], ["Germany", 10, 51], ["Lesotho", 28.2, -29.6],
  ["Australia", 134, -25], ["Russia", 105, 61], ["New Zealand", 171.5, -43.5], ["Antarctica", 0, -90],
  ["Greenland", -42, 72], ["Kenya", 37.9, 0.2], ["Fiji", 178, -17.8],
])("puts %s where it is", (name, lon, lat) => {
  expect(covers(draw(name, at(lon, lat)), 0, 0)).toBe(true);
});

it("leaves Lesotho out of South Africa", () => {
  expect(covers(draw("South Africa", at(28.2, -29.6)), 0, 0)).toBe(false);
  expect(covers(draw("South Africa", at(24, -29.6)), 0, 0)).toBe(true);
});

it("winds every country the same way, so places drawn over each other never cancel out", () => {
  for (const [name, [first]] of Object.entries(shapes)) {
    if (first.points.length === 3) continue;
    const [line] = draw([first], { ...middle([first]), zoom: 1 });
    const area = line.reduce((sum, [x, y], i) => {
      const [nextX, nextY] = line[(i + 1) % line.length];
      return sum + x * nextY - nextX * y;
    }, 0);
    // clockwise on a screen, as arc() draws the small ones
    expect(area, name).toBeGreaterThan(0);
  }
});

it("puts every country's points on the sphere, in pieces that fit on one side of it", () => {
  for (const [name, shape] of [...Object.entries(shapes), ["borders", borders] as const]) for (const { points, reach } of shape) {
    expect(reach, name).toBeLessThan(0.8);
    for (let i = 0; i < points.length; i += 3) {
      expect(Math.abs(Math.hypot(points[i], points[i + 1], points[i + 2]) - 1), name).toBeLessThan(1e-5);
    }
  }
});

it("turns to the largest piece of a country", () => {
  const france = middle(shapes.France);
  expect(france.lon).toBeGreaterThan(-3);
  expect(france.lon).toBeLessThan(6);
  expect(france.lat).toBeGreaterThan(44);
  for (const name of ["Brazil", "Australia", "Russia", "Antarctica"]) {
    expect(covers(draw(name, { ...middle(shapes[name]), zoom: 1 }), 0, 0), name).toBe(true);
  }
});

describe("the horizon", () => {
  it("keeps every country inside the rim from any side", () => {
    for (let lon = -180; lon < 180; lon += 60) for (const lat of [-90, -45, 0, 45, 90]) {
      for (const name of Object.keys(shapes)) for (const [x, y] of draw(name, at(lon, lat)).flat()) {
        if (Math.hypot(x, y) > R + 3) throw new Error(`${name} leaves the globe from ${lon}, ${lat}`);
      }
    }
  });

  it("draws nothing on the far side", () => {
    expect(draw("Australia", at(-45, 25))).toEqual([]);
    expect(draw("Antarctica", at(0, 90))).toEqual([]);
    expect(draw("Greenland", at(0, -90))).toEqual([]);
    expect(draw("Singapore", at(-76, 0))).toEqual([]);
  });

  it("follows the rim where a country goes over it", () => {
    const brazil = draw("Brazil", at(35, -10));
    const rim = brazil.flat().filter(([x, y]) => Math.abs(Math.hypot(x, y) - R) < 0.2);
    expect(rim.length).toBeGreaterThan(10);
    // seen edge-on it is a sliver against the left rim, never a chord across the globe
    expect(Math.max(...brazil.flat().map(([x]) => x))).toBeLessThan(-0.8 * R);
    expect(covers(brazil, 0, 0)).toBe(false);
    expect(longest(brazil)).toBeLessThan(80);
  });

  it("keeps a point on the rim and drops one just past it", () => {
    const { lon } = middle(shapes.Tuvalu);
    const seen = draw("Tuvalu", at(lon - 89.9, 0)).flat().pop()!;
    expect(Math.hypot(...seen)).toBeGreaterThan(R * 0.999);
    expect(Math.hypot(...seen)).toBeLessThanOrEqual(R);
    expect(draw("Tuvalu", at(lon - 90.1, 0))).toEqual([]);
  });

  it("puts every edge on a quarter row, which the app's own engine needs", () => {
    for (const [, y] of draw("Russia", at(40, 33)).flat()) expect(y * 4 % 1).toBeCloseTo(0, 9);
  });

  it("draws only what is in the picture", () => {
    const lines: number[] = [];
    const path = { moveTo: (x: number) => void lines.push(x), lineTo() {}, arc() {}, closePath() {} };
    // Germany fills the picture, Fiji is on the far side and Brazil far off to the left
    for (const name of ["Fiji", "Brazil", "South Africa"]) trace(path, shapes[name], at(10, 51), 200, 100, 4000, 2.5);
    expect(lines).toEqual([]);
    trace(path, shapes.Germany, at(10, 51), 200, 100, 4000, 2.5);
    expect(lines.length).toBeGreaterThan(0);
  });
});

it("covers the south pole and leaves the north pole open", () => {
  for (const [x, y] of [[3, 3], [-3, 3], [3, -3], [-3, -3]]) {
    expect(covers(draw("Antarctica", at(0, -90)), x, y)).toBe(true);
  }
  for (const name of Object.keys(shapes)) expect(covers(draw(name, at(0, 90)), 0, 0), name).toBe(false);
});

describe("the 180° line", () => {
  it("leaves no gap in Russia", () => {
    const russia = draw("Russia", at(180, 67.5));
    for (const x of [-20, -1, 1, 20]) expect(covers(russia, x, 0)).toBe(true);
  });

  it("is no border, and nor is a coast", () => {
    // Chukotka, Fiji and Antarctica are cut there, with no neighbours near
    for (const lat of [67.5, -16.8, -85]) {
      const near = draw(borders, at(180, lat), true).flat().filter(([x, y]) => Math.hypot(x, y) < 100);
      expect(near).toEqual([]);
    }
    expect(draw(borders, at(134, -25), true).flat().filter(([x, y]) => Math.hypot(x, y) < 200)).toEqual([]);
  });
});

it("draws the borders where two countries meet", () => {
  // the 49th parallel and the middle of Europe
  for (const [lon, lat] of [[-110, 49], [15, 49.5]]) {
    expect(draw(borders, at(lon, lat), true).flat().some(([x, y]) => Math.hypot(x, y) < 60)).toBe(true);
  }
});

describe("the lines between countries", () => {
  const from = (a: string, b: string) => arc(center(shapes[a]), center(shapes[b]));
  const heights = (points: number[]) =>
    Array.from({ length: points.length / 3 }, (_, i) => Math.hypot(...points.slice(i * 3, i * 3 + 3)));
  function drawn(points: number[], view: View) {
    const lines: number[][][] = [];
    const path = {
      moveTo: (x: number, y: number) => void lines.push([[x, y]]),
      lineTo: (x: number, y: number) => void lines[lines.length - 1].push([x, y]),
      arc() {}, closePath() {},
    };
    traceArc(path, points, view, 0, 0, R);
    return lines;
  }

  it("start and end on the ground, and rise more the further they go", () => {
    const near = heights(from("France", "Germany"));
    const far = heights(from("France", "New Zealand"));
    for (const line of [near, far]) {
      expect(line[0]).toBeCloseTo(1, 9);
      expect(line[line.length - 1]).toBeCloseTo(1, 9);
    }
    expect(Math.max(...far)).toBeGreaterThan(Math.max(...near));
    expect(Math.max(...far)).toBeLessThanOrEqual(1 + LIFT);
  });

  it("join the middles of both countries in one piece when both are in view", () => {
    const lines = drawn(from("France", "Germany"), { ...middle(shapes.France), zoom: 1 });
    expect(lines).toHaveLength(1);
    expect(Math.hypot(...lines[0][0])).toBeLessThan(1);
    const end = drawn(from("France", "Germany"), { ...middle(shapes.Germany), zoom: 1 })[0].pop()!;
    expect(Math.hypot(...end)).toBeLessThan(1);
  });

  it("are hidden where the globe is in front of them", () => {
    const { lon, lat } = middle(shapes.France);
    expect(drawn(from("France", "Germany"), { lon: lon + 180, lat: -lat, zoom: 1 })).toEqual([]);
    const over = drawn(from("France", "Australia"), { lon, lat, zoom: 1 }).flat();
    expect(over.length).toBeGreaterThan(10);
    // it ends at or outside the rim, never inside it
    expect(Math.hypot(...over[over.length - 1])).toBeGreaterThan(0.95 * R);
  });

  it("are finite between every pair of countries", () => {
    const names = Object.keys(shapes);
    for (const a of names) for (const b of names) {
      if (a !== b && !from(a, b).every(Number.isFinite)) throw new Error(`${a} to ${b}`);
    }
  });
});

it("knows a name on the map for every Windows country code", () => {
  for (const [code, name] of Object.entries(codes)) expect(shapes, code).toHaveProperty([name]);
  expect(codes).toMatchObject({ US: "United States", DE: "Germany", NL: "The Netherlands", TR: "Turkey" });
});
