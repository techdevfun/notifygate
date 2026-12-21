# Contributing

Thanks for looking at notifygate. Small, focused changes win.

## Develop

```bash
npm ci
npm test
npm run lint
node scripts/preflight.js
```

Node 20 or newer. The runtime stays zero-dependency; please do
not add runtime dependencies. Tests must not call the network -
the probe tests run against a local SSE server fixture.

## Rules for changes

- A new rule needs unit tests for both firing and not firing,
  including a genuinely public topic staying CLEAR when relevant.
- Never print, log or echo probe tokens. Tokens come from
  environment variables and travel only in the Authorization
  header. A test asserts they never appear in output.
- The probe stays read-only: subscribe to one topic, bounded
  wait, never publish.
- Public content is plain ASCII English with hyphens, no em or
  en dashes. `scripts/preflight.js` enforces this.
- Keep the demo honest: `demo/transcript.txt` is captured from
  real CLI runs by `scripts/capture-demo.sh`, never hand-edited.

## Reporting a leak pattern

Open an issue with the topic shape (path template, visibility,
subscribers, payload fields) and what a non-owner received.
Redact real titles, ids and tokens before posting.
