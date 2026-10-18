import assert from "node:assert/strict";
import { afterEach, beforeEach, mock, test } from "node:test";
import { coalesce } from "../src/lib/coalesce.ts";

beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"] }));
afterEach(() => mock.timers.reset());

test("a burst runs once, after it settles", () => {
  let runs = 0;
  const c = coalesce(() => runs++, 400, 1000);
  for (let i = 0; i < 10; i++) c.schedule();
  mock.timers.tick(399);
  assert.equal(runs, 0);
  mock.timers.tick(1);
  assert.equal(runs, 1);
  mock.timers.tick(5000);
  assert.equal(runs, 1);
});

test("a steady stream still runs every maxWait", () => {
  let runs = 0;
  const c = coalesce(() => runs++, 400, 1000);
  // A busy agent: an event every 100 ms for 5 seconds.
  for (let t = 0; t < 5000; t += 100) {
    c.schedule();
    mock.timers.tick(100);
  }
  assert.ok(runs >= 4, `ran ${runs} times in 5 s`);
});

test("cancel stops a pending run", () => {
  let runs = 0;
  const c = coalesce(() => runs++, 400, 1000);
  c.schedule();
  c.cancel();
  mock.timers.tick(2000);
  assert.equal(runs, 0);
});
