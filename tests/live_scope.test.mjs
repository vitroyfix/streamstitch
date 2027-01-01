// The live oscilloscope's own arithmetic. Run: node --test tests/live_scope.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Older Node versions do not accept a browser module by its .js name.
const source = readFileSync(new URL("../web/live-scope.js", import.meta.url), "utf8");
const { groupFaults, outline, stepAt } = await import(`data:text/javascript,${encodeURIComponent(source)}`);

test("one jump on three tracks is one fault, named after the video", () => {
  const events = [
    [10.0, 1, 64021, -64000],
    [11.9, 2, 64040, -64000],
    [12.0, 0, 64020, -64000],
    [12.1, 0, 20, 0],
    [30.0, 0, -5000, 5020],
  ];
  const faults = groupFaults(events);
  assert.deepEqual(faults.map((f) => [f.at, f.step, f.correction]), [[12, 64020, -64000], [30, -5000, 5020]]);
  const twice = [[10, 0, 64020, -64000], [12, 0, 64020, -64000]];
  assert.equal(groupFaults(twice).length, 2, "two jumps on the same track are two faults");
});

test("the return after an outage is one mark, even if the tracks lost different amounts", () => {
  const faults = groupFaults([[40, 1, 11_900, -11_880, true], [40.1, 0, 12_900, -12_880, true]]);
  assert.deepEqual(faults.map((f) => [f.step, f.missed]), [[12_900, true]]);
});

test("a flat line keeps its ends, its spike and its gaps", () => {
  const flat = Array.from({ length: 50 }, (_, i) => [i / 50, 0, 20]);
  const events = [...flat, [1.0, 0, 64020], [1.02, 0, 20], [1.04, 0, 20], [1.06, 0, 20], [9.0, 0, 20], [1.0, 1, 99]];
  const points = outline(events, 0);
  assert.ok(points.length < 10);
  assert.deepEqual(points[0], [0, 20]);
  assert.ok(points.some(([at, step]) => at === 1.0 && step === 64020));
  assert.deepEqual(points.slice(-2), [[1.06, 20], [9.0, 20]]);
});

test("the step on screen is the last one that has started", () => {
  const events = [[1, 0, 20], [1.01, 1, 21], [2, 0, 40]];
  assert.equal(stepAt(events, 0, 1.5)[2], 20);
  assert.equal(stepAt(events, 0, 0.5), null);
});
