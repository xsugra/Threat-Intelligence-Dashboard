// Builds tid/static/world.json from world-atlas (Natural Earth, public domain).
//   npm pack world-atlas && tar xzf world-atlas-*.tgz
//   node tools/build_world.mjs package/countries-110m.json > tid/static/world.json
// Projection: equirectangular, x = longitude * 0.8, y = -latitude. app.js uses the same one.
import { readFileSync } from "node:fs";

const topology = JSON.parse(readFileSync(process.argv[2], "utf8"));
const { scale, translate } = topology.transform;
const arcs = topology.arcs.map((arc) => {
  let x = 0, y = 0;
  return arc.map(([dx, dy]) => {
    x += dx; y += dy;
    return [(x * scale[0] + translate[0]) * 0.8, -(y * scale[1] + translate[1])];
  });
});
const ring = (indexes) => {
  const points = indexes.flatMap((i, n) => {
    const arc = i < 0 ? [...arcs[~i]].reverse() : arcs[i];
    return n ? arc.slice(1) : arc;
  });
  // Shapes that cross the date line are unrolled, then drawn once at each edge of the map.
  let shift = 0;
  const unrolled = points.map(([x, y], n) => {
    if (n) shift -= Math.round((x - points[n - 1][0]) / 288) * 288;
    return [x + shift, y];
  });
  const xs = unrolled.map(([x]) => x);
  const offsets = [0, ...(Math.max(...xs) > 144.1 ? [-288] : []), ...(Math.min(...xs) < -144.1 ? [288] : [])];
  return offsets.map((offset) =>
    "M" + unrolled.map(([x, y]) => `${+(x + offset).toFixed(1)} ${+y.toFixed(1)}`).join("L") + "Z").join("");
};
const path = topology.objects.countries.geometries
  .filter((g) => g.properties.name !== "Antarctica")
  .flatMap((g) => (g.type === "Polygon" ? [g.arcs] : g.arcs))
  .flatMap((polygon) => polygon.map(ring)).join("");
process.stdout.write(JSON.stringify({ path }) + "\n");
