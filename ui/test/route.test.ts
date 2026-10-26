import assert from "node:assert/strict";
import { test } from "node:test";
import { parseRoute, sessionHash } from "../src/lib/route.ts";

test("the hash picks the view", () => {
  assert.deepEqual(parseRoute("#/alerts"), { view: "alerts" });
  assert.deepEqual(parseRoute("#/rules"), { view: "rules" });
  assert.deepEqual(parseRoute("#/session/abc-123"), { view: "session", id: "abc-123", tab: "map" });
});

test("anything else is home", () => {
  for (const hash of ["", "#", "#/", "#/nope", "#/session", "#/session/", "alerts"]) {
    assert.deepEqual(parseRoute(hash), { view: "home" }, JSON.stringify(hash));
  }
});

test("a session id stops at the next slash, and the part after it picks the tab", () => {
  assert.deepEqual(parseRoute("#/session/abc/extra"), { view: "session", id: "abc", tab: "map" });
  assert.deepEqual(parseRoute("#/session/abc/network"), { view: "session", id: "abc", tab: "network" });
  assert.deepEqual(parseRoute("#/session/abc/processes"), { view: "session", id: "abc", tab: "processes" });
  assert.deepEqual(parseRoute("#/session/abc/map"), { view: "session", id: "abc", tab: "map" });
});

test("sessionHash leaves the default tab out, and parses back to what it was given", () => {
  assert.equal(sessionHash("abc"), "#/session/abc");
  assert.equal(sessionHash("abc", "map"), "#/session/abc");
  assert.equal(sessionHash("abc", "network"), "#/session/abc/network");
  for (const tab of ["map", "network", "processes"] as const) {
    assert.deepEqual(parseRoute(sessionHash("abc", tab)), { view: "session", id: "abc", tab });
  }
});
