import assert from "node:assert/strict";
import { test } from "node:test";
import { parseRoute, seenHash, sessionHash, shownTab } from "../src/lib/route.ts";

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

test("the tab shown is the one in the address, unless the session has nothing for it", () => {
  // Both kinds of content: the address decides.
  for (const tab of ["map", "network", "processes"] as const) assert.equal(shownTab(tab, true, true), tab);
  // No connections were made, so there is no Network tab to be on.
  assert.equal(shownTab("network", true, false), "map");
  assert.equal(shownTab("network", false, false), "map");
  // Only connections: there is nothing to put in the folder map.
  assert.equal(shownTab("map", false, true), "network");
  // Processes is always there.
  assert.equal(shownTab("processes", false, false), "processes");
  assert.equal(shownTab("map", false, false), "map");
});

test("what AI has seen: the path is one encoded segment of the address", () => {
  assert.deepEqual(parseRoute("#/seen"), { view: "seen", path: null });
  assert.deepEqual(parseRoute("#/seen/"), { view: "seen", path: null });
  assert.deepEqual(parseRoute("#/seen/%2FUsers%2Fme"), { view: "seen", path: "/Users/me" });
  assert.equal(seenHash(), "#/seen");
  for (const path of ["/Users/me/Pictures", "C:/Users/me", "/Users/me/a b/c#d?e%f", "/tmp/日本語"]) {
    assert.deepEqual(parseRoute(seenHash(path)), { view: "seen", path }, path);
  }
  assert.deepEqual(parseRoute("#/seen/%E0%A4%A"), { view: "seen", path: null }, "a broken escape is no path");
});
