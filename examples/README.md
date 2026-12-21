# Examples

Synthetic fixtures, safe to run:

- `leak.spec.json` - a per-user chat topic owned by the public,
  routing on the chat title, open to other accounts and signed-out
  clients. `notifygate check` exits 1.
- `clean.spec.json` - the same chat topic done right, plus a
  genuinely public stock-price topic that must stay CLEAR.
  Exits 0.
- `review.spec.json` - a public topic routing on a subject, with a
  stable device id in the payload. Exits 2.
- `probe-server.mjs` - a tiny local SSE server for trying
  `notifygate probe`: `leak` mode broadcasts to every subscriber,
  `fixed` mode only sends to the demo owner token.

```bash
node dist/cli.js check examples/leak.spec.json
node examples/probe-server.mjs fixed 8791 &
NG_OWNER_TOKEN=demo-owner-token NG_OTHER_TOKEN=demo-other-token \
  node dist/cli.js probe --url http://127.0.0.1:8791/events \
  --topic chat-updates --owner-token-env NG_OWNER_TOKEN \
  --other-token-env NG_OTHER_TOKEN --wait 2
```
