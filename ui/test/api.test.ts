import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";
import { api, failureReason, FILE_KINDS, KINDS, NotFound, Unauthorized } from "../src/lib/api.ts";

type Call = { url: string; init?: RequestInit };

/** Answer every fetch with `status` and `body`, and note what was asked. */
function respond(status: number, body: unknown = null): Call[] {
  const calls: Call[] = [];
  mock.method(globalThis, "fetch", async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return new Response(status === 204 ? null : text, { status });
  });
  return calls;
}

afterEach(() => mock.restoreAll());

test("a successful request returns the parsed JSON and sends the cookie", async () => {
  const calls = respond(200, [{ id: "s1" }]);
  assert.deepEqual(await api.sessions(), [{ id: "s1" }]);
  assert.equal(calls[0].url, "/api/sessions");
  assert.equal(calls[0].init?.credentials, "same-origin");
});

test("each call asks for its own address", async () => {
  const calls = respond(200, {});
  await api.status();
  await api.session("abc");
  await api.alerts();
  await api.rules();
  await api.connections();
  assert.deepEqual(
    calls.map((c) => c.url),
    ["/api/status", "/api/sessions/abc", "/api/alerts", "/api/rules", "/api/connections"],
  );
});

test("401 means the login has lapsed", async () => {
  respond(401);
  await assert.rejects(api.status(), Unauthorized);
});

test("404 means the thing is gone", async () => {
  respond(404);
  await assert.rejects(api.session("gone"), NotFound);
});

test("any other failure carries the status and the server's words", async () => {
  respond(500, "boom");
  await assert.rejects(api.alerts(), (e: Error) => {
    assert.ok(!(e instanceof Unauthorized) && !(e instanceof NotFound));
    assert.equal(e.message, "500 boom");
    return true;
  });
});

test("answering a held connection posts the verdict", async () => {
  const calls = respond(204);
  await api.answerConnection(7, "allow");
  await api.answerConnection(8, "deny");
  assert.deepEqual(
    calls.map((c) => [c.url, c.init?.method]),
    [
      ["/api/connections/7/allow", "POST"],
      ["/api/connections/8/deny", "POST"],
    ],
  );
});

test("a refused answer throws what the server said", async () => {
  respond(403, "requests from a watched AI session can't allow connections");
  await assert.rejects(api.answerConnection(1, "allow"), /watched AI session/);
});

test("resume and kill name the pause they mean", async () => {
  const calls = respond(204);
  await api.release("abc", "resume", 1234);
  await api.release("abc", "kill", 1234);
  assert.deepEqual(
    calls.map((c) => [c.url, c.init?.method]),
    [
      ["/api/sessions/abc/resume?paused_at=1234", "POST"],
      ["/api/sessions/abc/kill?paused_at=1234", "POST"],
    ],
  );
});

test("a release the server declines throws its reason", async () => {
  respond(409, "session is not paused");
  await assert.rejects(api.release("abc", "resume", 1), /not paused/);
});

test("file kinds are every kind but connect", () => {
  assert.equal(KINDS.length, 8);
  assert.ok(KINDS.includes("connect"));
  assert.deepEqual(
    FILE_KINDS,
    KINDS.filter((k) => k !== "connect"),
  );
});

test("a refusal is told in the server's words, and only an unreachable Sentinel gets advice", async () => {
  respond(409, "that connection isn't waiting any more");
  const refused = await api.answerConnection(1, "allow").catch((e) => e);
  assert.equal(failureReason(refused), "that connection isn't waiting any more");
  // fetch rejects with a TypeError when it can't get an answer at all.
  const unreachable = failureReason(new TypeError("Failed to fetch"));
  assert.match(unreachable, /still running/);
  assert.equal(failureReason("odd"), "odd");
});
