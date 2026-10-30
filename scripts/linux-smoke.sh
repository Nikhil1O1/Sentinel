#!/bin/bash
# Linux smoke test for the fanotify watcher, run inside a privileged container:
#
#   docker run --rm --privileged -v "$PWD":/src:ro -v sentinel-cache:/cache \
#     -e CARGO_HOME=/cache/cargo rust:1 bash -c \
#     "apt-get -qq update && apt-get -qq install -y python3 curl procps && /src/scripts/linux-smoke.sh"
#
# A fake agent reads files, touches a block rule and a pause rule; the script
# resumes the agent each time it is frozen and checks what Sentinel recorded.
# Every check prints PASS or FAIL, and the exit status is the number of FAILs.
set -u
# Run from a copy: /src is unmounted below, and bash reads its script as it goes.
if [ "${SMOKE_COPY:-}" != 1 ]; then
  cp "$0" /tmp/linux-smoke.sh && SMOKE_COPY=1 exec bash /tmp/linux-smoke.sh "$@"
fi
cd /src
export CARGO_TARGET_DIR=/cache/target
FAILS=0
# check NAME COMMAND: passes if COMMAND (evaluated by the shell) succeeds.
check() {
  if eval "$2"; then echo "PASS: $1"; else echo "FAIL: $1"; FAILS=$((FAILS + 1)); fi
}
cargo build -q -p sentinel-cli 2>&1 | tail -5
check "sentinel builds" '[ -x "$CARGO_TARGET_DIR/debug/sentinel" ]'
# As root, so the fanotify tests that need privileges run too.
UNIT=$(timeout 900 cargo test -q -p sentinel-sensor -p sentinel-core 2>&1)
echo "$UNIT" | grep -E "test result|FAILED|panicked"
check "sensor and core unit tests pass" '! echo "$UNIT" | grep -qE "FAILED|panicked|error(\[|:)"'
install -m 755 "$CARGO_TARGET_DIR/debug/sentinel" /usr/local/bin/sentinel
B=/usr/local/bin/sentinel
# The watcher marks whole filesystems. /src, the cache and Docker's /etc files
# live on the runner's own disk, so every process on the runner would wait on
# this watcher too, and a stuck one would take the runner (and the log) down.
cd /
for m in /src /cache /etc/hosts /etc/hostname /etc/resolv.conf; do
  umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null || echo "could not unmount $m"
done
# If the watcher stops answering the kernel, every open on a watched disk
# waits, this script's included. The watchdog uses builtins only: after
# WATCHDOG seconds it records where each process is waiting and kills the
# watcher, which lets everything waiting on it go on.
WATCHDOG=240
exec 9<> <(:)
watchdog() {
  read -r -t "$WATCHDOG" -u 9 _
  echo "== watchdog: the watcher ($1) is still running after ${WATCHDOG}s"
  local t p
  for t in /proc/"$1"/task/*; do
    echo "-- thread ${t##*/} $(< "$t"/comm) wchan=$(< "$t"/wchan)"
    echo "$(< "$t"/stack)"
  done
  for p in /proc/[0-9]*; do
    [ -r "$p"/stat ] && echo "$(< "$p"/stat) wchan=$(< "$p"/wchan)"
  done 2>/dev/null
  kill -9 "$1"
}
mkdir -p /root/.config/sentinel /root/secret /srv/proj /srv/clients/acme
echo "top secret" > /root/secret/key
echo "hello" > /srv/proj/a.txt
echo "contract" > /srv/clients/acme/terms.md
cat > /root/.config/sentinel/config.toml <<'T'
[[agent]]
name = "Fake agent"
match = ["fake-agent"]

[[agent]]
name = "Threaded agent"
match = ["threaded-agent"]

[[protect]]
name = "Secrets"
paths = ["/root/secret/**"]
action = "block"

[[protect]]
name = "Clients"
paths = ["/srv/clients/**"]
action = "pause"
T
cp /bin/bash /usr/local/bin/fake-agent
# Already running when Sentinel starts, with threads, and exits on its own.
cp "$(readlink -f /usr/bin/python3)" /usr/local/bin/threaded-agent
threaded-agent -c "import threading,time; [threading.Thread(target=time.sleep,args=(4,)).start() for _ in range(4)]; time.sleep(4)" &
sleep 0.5
$B watch --port 7878 --data-dir /tmp/sentinel > /tmp/watch.log 2>&1 &
WATCH=$!
watchdog "$WATCH" &
DOG=$!
sleep 2
cat /tmp/watch.log
# Mounted after Sentinel started.
mkdir -p /mnt/late && mount -t tmpfs late /mnt/late && echo late > /mnt/late/f.txt
echo "== agent run"
fake-agent -c '( tail -f -n0 /srv/proj/a.txt & sleep 0.5; kill $! ); cat /mnt/late/f.txt; ls /srv/proj >/dev/null; cat /srv/proj/a.txt; cat /root/secret/key; echo "exit=$?"; echo new > /srv/proj/b.txt; cat /srv/clients/acme/terms.md; echo after-pause' > /tmp/agent.log 2>&1 &
AGENT=$!
sleep 2
echo "== outside agent (must not be blocked)"
OUTSIDE=$(cat /root/secret/key 2>&1)
check "a program outside any session can read the blocked file" '[ "$OUTSIDE" = "top secret" ]'
# Exchange the single-use login link for the session cookie.
LINK=$(grep -o 'http://127.0.0.1:7878/auth?token=[0-9a-f]*' /tmp/watch.log | head -1)
SECRET=$(curl -s -i "$LINK" | sed -n 's/.*sentinel_token=\([0-9a-f]*\).*/\1/p')
H="Cookie: sentinel_token=$SECRET"
check "the login link gave a session cookie" '[ -n "$SECRET" ]'
api() { curl -s -H "$H" "http://127.0.0.1:7878$1"; }
SID=$(api /api/sessions | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")
check "the newest session is found" '[ -n "$SID" ]'
PAUSED=$(api /api/sessions/$SID | python3 -c "import json,sys; print(bool(json.load(sys.stdin)['summary']['paused']))")
echo "== agent state:"; grep State /proc/$AGENT/status 2>/dev/null; for c in $(pgrep -P $AGENT); do grep State /proc/$c/status; done
check "the agent is paused at the client folder" '[ "$PAUSED" = True ]'
echo "== resuming until the agent finishes"
RESUMED=0
for _ in $(seq 1 30); do
  kill -0 $AGENT 2>/dev/null || break
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "$H" http://127.0.0.1:7878/api/sessions/$SID/resume)
  echo "resume: $CODE"
  [ "$CODE" = 204 ] && RESUMED=$((RESUMED + 1))
  sleep 1
done
cat /tmp/agent.log
check "a resume was accepted" '[ "$RESUMED" -ge 1 ]'
check "the agent finished once resumed" '! kill -0 $AGENT 2>/dev/null'
check "the agent got past the pause" 'grep -q after-pause /tmp/agent.log'
check "the block rule refused the agent the secret" 'grep -q "exit=1" /tmp/agent.log && ! grep -q "top secret" /tmp/agent.log'
echo "== checks"
python3 - "$SECRET" <<'PY'
import json, sys, time, urllib.request

cookie = sys.argv[1]
fails = 0


def get(path):
    req = urllib.request.Request("http://127.0.0.1:7878" + path, headers={"Cookie": "sentinel_token=" + cookie})
    return json.load(urllib.request.urlopen(req))


def check(name, ok):
    global fails
    print(("PASS: " if ok else "FAIL: ") + name)
    fails += 0 if ok else 1


check("the sensor is running", get("/api/status")["watching"] is True)
sessions = {s["agent"]: s for s in get("/api/sessions")}
check("the fake agent has a session", "Fake agent" in sessions)
check("the already-running threaded agent has a session", "Threaded agent" in sessions)
if "Fake agent" in sessions:
    d = get("/api/sessions/" + sessions["Fake agent"]["id"])
    paths = {p["path"]: p for p in d["paths"]}
    procs = d["processes"]
    check("a process in a subshell is attributed", any(p["command"][:1] == ["tail"] for p in procs))
    check("a file on a late mount is seen", "/mnt/late/f.txt" in paths)
    check("a plain read is recorded", paths.get("/srv/proj/a.txt", {}).get("counts", {}).get("read", 0) >= 1)
    # fanotify doesn't report creates yet (see fanotify.rs), so a new file shows as a write.
    check("a written file is recorded", paths.get("/srv/proj/b.txt", {}).get("counts", {}).get("write", 0) >= 1)
    check("the block rule is named and the access marked refused",
          paths.get("/root/secret/key", {}).get("protected") == "Secrets" and paths["/root/secret/key"].get("refused") is True)
    check("the pause rule is named", paths.get("/srv/clients/acme/terms.md", {}).get("protected") == "Clients")
if "Threaded agent" in sessions:
    # Exits without a file event are found by a sweep every 2 seconds.
    for _ in range(20):
        ended = {s["agent"]: s for s in get("/api/sessions")}["Threaded agent"]["ended_at"]
        if ended is not None:
            break
        time.sleep(0.5)
    check("the threaded agent ended on its own", ended is not None)
sys.exit(1 if fails else 0)
PY
[ $? -eq 0 ] || FAILS=$((FAILS + 1))
kill "$DOG" "$WATCH" 2>/dev/null; sleep 1; tail -3 /tmp/watch.log
echo "== $FAILS failed"
exit "$FAILS"
