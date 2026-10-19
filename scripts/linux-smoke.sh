#!/bin/bash
# Linux smoke test for the fanotify watcher, run inside a privileged container:
#
#   docker run --rm --privileged -v "$PWD":/src:ro -v sentinel-cache:/cache \
#     -e CARGO_HOME=/cache/cargo rust:1 bash -c \
#     "apt-get -qq update && apt-get -qq install -y python3 curl procps && /src/scripts/linux-smoke.sh"
#
# A fake agent reads files, touches a block rule and a pause rule; the script
# prints what Sentinel recorded and resumes the agent each time it is frozen.
set -u
cd /src
export CARGO_TARGET_DIR=/cache/target
cargo build -q -p sentinel-cli 2>&1 | tail -5
cargo test -q -p sentinel-sensor -p sentinel-core 2>&1 | grep -E "test result|FAILED|panicked"
B=$CARGO_TARGET_DIR/debug/sentinel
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
sleep 2
cat /tmp/watch.log
# Mounted after Sentinel started.
mkdir -p /mnt/late && mount -t tmpfs late /mnt/late && echo late > /mnt/late/f.txt
echo "== agent run"
fake-agent -c '( tail -f -n0 /srv/proj/a.txt & sleep 0.5; kill $! ); cat /mnt/late/f.txt; ls /srv/proj >/dev/null; cat /srv/proj/a.txt; cat /root/secret/key; echo "exit=$?"; echo new > /srv/proj/b.txt; cat /srv/clients/acme/terms.md; echo after-pause' &
AGENT=$!
sleep 2
echo "== outside agent (must not be blocked)"; cat /root/secret/key
# Exchange the single-use login link for the session cookie.
LINK=$(grep -o 'http://127.0.0.1:7878/auth?token=[0-9a-f]*' /tmp/watch.log | head -1)
SECRET=$(curl -s -i "$LINK" | sed -n 's/.*sentinel_token=\([0-9a-f]*\).*/\1/p')
H="Cookie: sentinel_token=$SECRET"
echo "== sessions"; curl -s -H "$H" http://127.0.0.1:7878/api/sessions | python3 -c "import json,sys; [print(s['agent'], s['paths'], s['totals'], 'alerts', s['alerts'], 'paused', bool(s['paused'])) for s in json.load(sys.stdin)]"
SID=$(curl -s -H "$H" http://127.0.0.1:7878/api/sessions | python3 -c "import json,sys; print(json.load(sys.stdin)[0]['id'])")
curl -s -H "$H" http://127.0.0.1:7878/api/sessions/$SID | python3 -c "
import json,sys; d=json.load(sys.stdin)
for p in d['paths']: print('  ', p['path'], p['counts'], p['protected'] or '')
print('procs', [(p['pid'], p['command']) for p in d['processes']])"
echo "== agent state:"; grep State /proc/$AGENT/status 2>/dev/null; for c in $(pgrep -P $AGENT); do grep State /proc/$c/status; done
echo "== resuming until the agent finishes"
for _ in $(seq 1 30); do
  kill -0 $AGENT 2>/dev/null || break
  curl -s -o /dev/null -w "resume: %{http_code}\n" -X POST -H "$H" http://127.0.0.1:7878/api/sessions/$SID/resume
  sleep 1
done
echo "== checks"
curl -s -H "$H" http://127.0.0.1:7878/api/sessions | python3 -c "
import json, sys, urllib.request
sessions = json.load(sys.stdin)
def detail(s):
    req = urllib.request.Request('http://127.0.0.1:7878/api/sessions/' + s['id'], headers={'Cookie': sys.argv[1]})
    return json.load(urllib.request.urlopen(req))
for s in sessions:
    d = detail(s)
    if s['agent'] == 'Fake agent':
        procs = d['processes']
        print('process in a subshell attributed:', any(p['command'][:1] == ['tail'] for p in procs), [p['command'] for p in procs])
        print('late mount seen:', any(p['path'] == '/mnt/late/f.txt' for p in d['paths']))
        print('processes without a command line (very short-lived ones, notify-only):', sum(1 for p in procs if not p['command']))
    if s['agent'] == 'Threaded agent':
        print('threaded agent: processes', len(d['processes']), 'ended', s['ended_at'] is not None)
" "${H#Cookie: }"
kill %1; sleep 1; tail -3 /tmp/watch.log
