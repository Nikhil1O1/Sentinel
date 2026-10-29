import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, basename, bytes, count, duration, n, tildify, time, when } from "../src/lib/format.ts";

test("basename takes the last part of a path, with either slash", () => {
  assert.equal(basename("/Users/me/code/app.ts"), "app.ts");
  assert.equal(basename("C:\\Users\\me\\app.ts"), "app.ts");
  assert.equal(basename("/Users/me/code/"), "code");
  assert.equal(basename("app.ts"), "app.ts");
  assert.equal(basename("/"), "/", "nothing to take; keep what was given");
  assert.equal(basename(""), "");
});

test("tildify swaps the home folder for ~, but only at a folder boundary", () => {
  assert.equal(tildify("/Users/me/.ssh/id_rsa", "/Users/me"), "~/.ssh/id_rsa");
  assert.equal(tildify("/Users/me", "/Users/me"), "~");
  assert.equal(tildify("/Users/meow/x", "/Users/me"), "/Users/meow/x");
  // Windows homes match whatever the case, as the file system does.
  assert.equal(tildify("c:/users/ME/.ssh/id_rsa", "C:/Users/me"), "~/.ssh/id_rsa");
  assert.equal(tildify("/users/me/x", "/Users/me"), "/users/me/x");
  assert.equal(tildify("/etc/hosts", "/Users/me"), "/etc/hosts");
  assert.equal(tildify("/Users/me/x", null), "/Users/me/x");
  assert.equal(tildify("/Users/me/x", ""), "/Users/me/x");
});

test("ago rounds to the nearest unit and never goes negative", () => {
  const now = 1_700_000_000_000;
  const at = (seconds: number) => ago(now - seconds * 1000, now);
  assert.equal(at(0), "just now");
  assert.equal(at(44), "just now");
  assert.equal(at(45), "1 min ago");
  assert.equal(at(90), "2 min ago");
  assert.equal(at(59 * 60), "59 min ago");
  assert.equal(at(60 * 60), "1 h ago");
  assert.equal(at(23 * 3600), "23 h ago");
  assert.equal(at(-30), "just now", "a clock slightly ahead of the server");
});

test("ago gives a date once it is a day or more old", () => {
  const now = 1_700_000_000_000;
  const old = now - 3 * 24 * 3600 * 1000;
  assert.equal(ago(old, now), new Date(old).toLocaleDateString());
});

test("duration is seconds, then minutes, then hours", () => {
  assert.equal(duration(0, 0), "0s");
  assert.equal(duration(0, 59_000), "59s");
  assert.equal(duration(0, 60_000), "1m 0s");
  assert.equal(duration(0, 3_599_000), "59m 59s");
  assert.equal(duration(0, 3_600_000), "1h 0m");
  assert.equal(duration(0, 3_600_000 * 5 + 60_000 * 7), "5h 7m");
  assert.equal(duration(5_000, 1_000), "0s", "an end before the start");
});

test("n formats a count, and a missing one as 0", () => {
  assert.equal(n(undefined), "0");
  assert.equal(n(0), "0");
  assert.equal(n(1234567), (1234567).toLocaleString());
});

test("count pairs a number with its noun, singular only for exactly one", () => {
  assert.equal(count(0, "path"), "0 paths");
  assert.equal(count(1, "path"), "1 path");
  assert.equal(count(2, "path"), "2 paths");
  assert.equal(count(1, "process", "processes"), "1 process");
  assert.equal(count(3, "process", "processes"), "3 processes");
  assert.equal(count(1204, "file"), `${(1204).toLocaleString()} files`);
});

test("bytes reads like a file manager", () => {
  assert.equal(bytes(0), "0 B");
  assert.equal(bytes(512), "512 B");
  assert.equal(bytes(1024), "1.0 KB");
  assert.equal(bytes(1536), "1.5 KB");
  assert.equal(bytes(10 * 1024), "10 KB");
  assert.equal(bytes(5_400_000), "5.1 MB");
  assert.equal(bytes(3 * 1024 ** 3), "3.0 GB");
  assert.equal(bytes(2_000 * 1024 ** 4), "2.0 PB");
});

test("when gives the day only when it isn't today", () => {
  const now = new Date(2026, 9, 26, 15, 0, 0).getTime();
  const today = new Date(2026, 9, 26, 9, 5, 3).getTime();
  assert.equal(when(today, now), time(today));
  const earlier = new Date(2026, 9, 20, 9, 5, 3).getTime();
  assert.equal(when(earlier, now), `${new Date(earlier).toLocaleDateString([], { month: "short", day: "numeric" })}, ${time(earlier)}`);
  const lastYear = new Date(2025, 11, 31, 23, 59, 0).getTime();
  assert.match(when(lastYear, now), /2025/);
});
