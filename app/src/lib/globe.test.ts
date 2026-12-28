import { expect, it } from "vitest";
import codes from "../components/countries.json";
import outlines from "../components/globe.json";
import world from "../components/world.json";
import { arc, center, middle, ring, trace, traceArc, type Ring, type View } from "./globe";

const shapes = Object.fromEntries(Object.entries(outlines.countries).map(([name, country]) => [name, country.map(ring)]));
const borders = outlines.borders.map(ring);
const R = 1000;

function canvas() {
  const lines: number[][][] = [];
  const add = (x: number, y: number) => void lines[lines.length - 1].push([x, y]);
  return { lines, moveTo: (x: number, y: number) => void lines.push([[x, y]]), lineTo: add, arc: add, closePath() {} };
}
// what a canvas would be asked to draw, with the globe's middle at 0, 0
function draw(shape: string | Ring[], view: View, open = false) {
  const path = canvas();
  trace(path, typeof shape === "string" ? shapes[shape] : shape, view, R, R, R, 2.5, open);
  return path.lines.map((line) => line.map(([x, y]) => [x - R, y - R]));
}
const at = (lon: number, lat: number): View => ({ lon, lat, zoom: 1 });
// filled the way a canvas fills by default, by how often the outlines wind around the middle
const covers = (lines: number[][][]) => {
  let turns = 0;
  for (const line of lines) line.forEach(([ax, ay], i) => {
    const [bx, by] = line[(i + 1) % line.length];
    if (ay > 0 !== by > 0 && 0 < ax - ay / (by - ay) * (bx - ax)) turns += by > ay ? 1 : -1;
  });
  return turns !== 0;
};

it("has every country of the flat map, and Antarctica", () => {
  expect(Object.keys(shapes).sort()).toEqual([...Object.keys(world), "Antarctica"].sort());
  expect(Object.values(codes).filter((name) => !(name in shapes)), "named by a Windows country code").toEqual([]);
  // the drawing relies on every piece fitting on one side of the globe
  expect(Math.max(...[...Object.values(shapes).flat(), ...borders].map(({ reach }) => reach))).toBeLessThan(0.8);
});

it("puts countries where they are, and leaves Lesotho out of South Africa", () => {
  // one place inside each, from an atlas and not from the drawing
  for (const [name, lon, lat] of [
    ["United States", -98, 39], ["Germany", 10, 51], ["New Zealand", 171.5, -43.5], ["Antarctica", 0, -90],
    ["Lesotho", 28.2, -29.6], ["South Africa", 24, -29.6],
  ] as const) expect(covers(draw(name, at(lon, lat))), name).toBe(true);
  expect(covers(draw("South Africa", at(28.2, -29.6)))).toBe(false);
});

it("turns to the largest piece of a country", () => {
  // not to a spot in the Atlantic, halfway to French Guiana
  const france = middle(shapes.France);
  expect(france.lon).toBeGreaterThan(-3);
  expect(france.lon).toBeLessThan(6);
  expect(france.lat).toBeGreaterThan(44);
});

it("follows the rim where a country goes over it", () => {
  const brazil = draw("Brazil", at(35, -10));
  const rim = brazil.flat().filter(([x, y]) => Math.abs(Math.hypot(x, y) - R) < 0.2);
  expect(rim.length).toBeGreaterThan(10);
  // seen edge-on it is a sliver against the left rim, never a chord across the globe
  expect(Math.max(...brazil.flat().map(([x]) => x))).toBeLessThan(-0.8 * R);
  const steps = brazil.flatMap((line) => line.slice(1).map(([x, y], i) => Math.hypot(x - line[i][0], y - line[i][1])));
  expect(Math.max(...steps)).toBeLessThan(80);
});

it("puts every edge on a quarter row, which the app's own engine needs", () => {
  const rows = draw("Russia", at(40, 33)).flat().map(([, y]) => y * 4);
  expect(rows.length).toBeGreaterThan(0);
  expect(Math.max(...rows.map((row) => Math.abs(row - Math.round(row))))).toBeLessThan(1e-8);
});

it("draws only what is in the picture", () => {
  const path = canvas();
  // Germany fills the picture, Fiji is on the far side and Brazil far off to the left
  for (const name of ["Fiji", "Brazil", "South Africa"]) trace(path, shapes[name], at(10, 51), 200, 100, 4000, 2.5);
  expect(path.lines).toEqual([]);
  trace(path, shapes.Germany, at(10, 51), 200, 100, 4000, 2.5);
  expect(path.lines.length).toBeGreaterThan(0);
});

it("draws the borders where two countries meet", () => {
  // the 49th parallel
  expect(draw(borders, at(-110, 49), true).flat().some(([x, y]) => Math.hypot(x, y) < 60)).toBe(true);
});

it("joins two countries with one line, hidden where the globe is in front of it", () => {
  const drawn = (a: string, b: string, view: View) => {
    const path = canvas();
    traceArc(path, arc(center(shapes[a]), center(shapes[b])), view, 0, 0, R);
    return path.lines;
  };
  const { lon, lat } = middle(shapes.France);
  const seen = drawn("France", "Germany", at(lon, lat));
  expect(seen).toHaveLength(1);
  expect(Math.hypot(...seen[0][0])).toBeLessThan(1);
  expect(drawn("France", "Germany", at(lon + 180, -lat))).toEqual([]);
  // a line to the far side ends at or outside the rim, never inside it
  const over = drawn("France", "Australia", at(lon, lat)).flat();
  expect(over.length).toBeGreaterThan(10);
  expect(Math.hypot(...over[over.length - 1])).toBeGreaterThan(0.95 * R);
});
