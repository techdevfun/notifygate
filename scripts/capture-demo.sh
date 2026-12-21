#!/usr/bin/env bash
# Capture a real transcript from live CLI runs: a leaking spec, a
# probe against the local leak server, a probe against the fixed
# server, and a clean spec. Never hand-edit the output.
set -u
cd "$(dirname "$0")/.."
npm run build >/dev/null
out="demo/transcript.txt"
: > "$out"
export NG_OWNER_TOKEN=demo-owner-token
export NG_OTHER_TOKEN=demo-other-token
node examples/probe-server.mjs leak 8791 >/dev/null 2>&1 &
leak_pid=$!
node examples/probe-server.mjs fixed 8792 >/dev/null 2>&1 &
fixed_pid=$!
trap 'kill $leak_pid $fixed_pid 2>/dev/null' EXIT
sleep 1
run() {
  printf '$ node dist/cli.js' >> "$out"
  for arg in "$@"; do printf ' %s' "$arg" >> "$out"; done
  printf '\n' >> "$out"
  node dist/cli.js "$@" >> "$out" 2>&1
  echo "exit: $?" >> "$out"
  echo "" >> "$out"
}
echo "# notifygate 0.1.0 - who else receives your notifications?" >> "$out"
echo "# synthetic fixtures (examples/): fake tokens, local demo servers" >> "$out"
echo "" >> "$out"
run check examples/leak.spec.json
echo "# probe the local leak server: every subscriber gets the event" >> "$out"
run probe --url http://127.0.0.1:8791/events --topic chat-updates --owner-token-env NG_OWNER_TOKEN --other-token-env NG_OTHER_TOKEN --wait 2
echo "# probe the fixed server: only the owner token gets the event" >> "$out"
run probe --url http://127.0.0.1:8792/events --topic chat-updates --owner-token-env NG_OWNER_TOKEN --other-token-env NG_OTHER_TOKEN --wait 2
run check examples/clean.spec.json
wc -l "$out"
