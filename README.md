# notifygate

Your access control says who may open the record. Who may be
*notified* that it changed - and what does the notification itself
reveal? notifygate gates CI on that second question: it audits a
spec of your notification topics offline, and probes your live SSE
endpoint with three clients to prove only the owner receives events.

| Client subscribing to a per-user topic | Should receive | notifygate verdict if it does |
| --- | --- | --- |
| The owner | Yes | - |
| A different signed-in account | No | `LEAK`, exit 1 |
| Signed out, no token at all | No | `LEAK`, exit 1 |
| Nobody, owner included | Owner must | `REVIEW`, exit 2 (fix not proven) |

That last row is the one manual testing misses. Silence on the
attacker's client also matches a dead feed, so notifygate refuses
to call it fixed until the owner is proven to still receive events.

![notifygate demo](demo/notifygate-demo.gif)

Real transcript: [demo/transcript.txt](demo/transcript.txt).

## Why this exists

Teams test "who can open the record" and forget "who gets notified
it changed". A chat title, email subject or filename inside a topic
path or payload is a summary of the content, not harmless metadata.
When a per-user topic is owned by the public, the user id in the
path only routes events - it authorizes nobody - and anyone who
observes the path can subscribe to another person's updates,
titles included. This failure shape keeps recurring in production
notification feeds; notifygate turns the check into a repeatable
CI gate with a verdict, an exit code and SARIF output.

## Install from source

notifygate is not published to npm yet. Build it from this repo:

```bash
git clone https://github.com/techdevfun/notifygate.git
cd notifygate
npm ci
npm run build
node dist/cli.js --help
```

Node 20 or newer. Zero runtime dependencies.

## Use it as a GitHub Action

Commit a spec (start from `node dist/cli.js init`), then:

```yaml
- uses: techdevfun/notifygate@v0.1.0
  with:
    spec: notifygate.spec.json
    fail-on: review
    sarif: notifygate.sarif
```

Inputs: `spec`, `fail-on` (`leak`, `review` or `never`), `sarif`.
Output: `verdict` (`LEAK`, `REVIEW` or `CLEAR`). The step summary
gets a findings table.

## The spec

One JSON file declaring every topic: name, routing path, owner,
visibility (`public`, `private` or `per-user`), who may subscribe,
payload fields, whether subscribing requires auth, and proof the
owner receives events. See [examples/](examples/README.md) for a
leaking spec, a clean spec (including a genuinely public stock
topic that must not be flagged) and a review-only spec.

```bash
node dist/cli.js check notifygate.spec.json
node dist/cli.js check notifygate.spec.json --json
node dist/cli.js check notifygate.spec.json --sarif notifygate.sarif
node dist/cli.js diff notifygate.spec.json --baseline baseline.json
node dist/cli.js explain public-owner-per-user
node dist/cli.js playbook notifygate.spec.json
```

Rules include `public-owner-per-user`, `content-field-in-path`
(title, headline, subject, filename, document name, attachment
name, preview, summary, snippet, message, body, description,
caption, excerpt, heading, abstract, text, content; metadata
shapes such as `contentType`, `messageId`, `messageCount`,
`bodySize` and `titleCase` do not flag),
`content-field-in-payload-no-auth`,
`signed-out-subscribe-private`, `cross-account-subscribe-no-grant`,
`stable-pseudonymous-id`, `default-allow-new-topics`,
`missing-owner-proof`, `missing-owner`, `unknown-subscriber-kind`,
`unknown-placeholder-public-owner` and
`public-owner-private-topic`. Full list:
[docs/rules.md](docs/rules.md).

Exceptions go in `policy.allow` and only count with a non-blank
owner, an expiry date within two years and a non-blank rationale.
An expired or incomplete entry (whitespace-only owner or
rationale, an expiry more than two years out) suppresses nothing:
the original finding returns, plus a REVIEW for the stale entry.
Exceptions are meant to be re-decided, not to mute a finding
forever.

## Probe the live endpoint

The spec check is only as good as the spec. The probe subscribes
three clients - owner, other account, signed-out - to one topic on
your SSE endpoint at the same time and reports who received events:

```bash
export NG_OWNER_TOKEN=...   # a real account that owns the topic
export NG_OTHER_TOKEN=...   # a different real account
node dist/cli.js probe \
  --url https://your-app.example/events \
  --topic chat-updates \
  --owner-token-env NG_OWNER_TOKEN \
  --other-token-env NG_OTHER_TOKEN \
  --wait 10
```

Tokens are read from the named environment variables, sent only as
an `Authorization` header, and never printed. The probe subscribes
read-only to one topic for a bounded window; it never publishes.
`--topic` always wins: if the URL already carries a `topic` query
parameter (even duplicated), it is replaced with the `--topic`
value, other parameters are kept, and the topic printed in the
report is the topic actually probed.
Trigger a real event for the owner during the window, or the
verdict is REVIEW: the fix is not proven.

> Authorized use only: probe systems you own or are authorized to
> test. Subscribing to someone else's private topics without
> permission is unauthorized access, whatever tool you use.

Try it locally first with the bundled demo server (fake tokens):

```bash
node examples/probe-server.mjs leak 8791 &
NG_OWNER_TOKEN=demo-owner-token NG_OTHER_TOKEN=demo-other-token \
  node dist/cli.js probe --url http://127.0.0.1:8791/events \
  --topic chat-updates --owner-token-env NG_OWNER_TOKEN \
  --other-token-env NG_OTHER_TOKEN --wait 2
```

## Honest limits

- `check` audits your declaration, not your code. If the spec
  says `subscribers: ["owner"]` but the endpoint accepts everyone,
  only `probe` catches it - and only for the topic you probe.
- Probe v1 speaks SSE (`text/event-stream`, `data:` lines).
  WebSocket and vendor auth-endpoint probes (Pusher, Ably style)
  are roadmap, not shipped.
- REVIEW when the owner receives nothing can also mean the event
  had not happened yet. Raise `--wait` and trigger a real event
  before concluding anything.
- A genuinely public topic with no content fields is CLEAR by
  design. If your "public" topic carries private summaries, the
  spec must say so via payload fields and visibility.
- The vocabulary fails closed, but it is still a vocabulary.
  Per-user path shapes (`:id`, `:userId`, `{uid}`, `[userId]`,
  `<int:user_id>`, `{personId}`, `?userId={id}`, the literals
  `?uid=12345` and `?personId=123` and friends; known neutral
  params such as `:symbol`, `:room`, `:roomId`, `{region}` and
  `[symbol]` stay public, matched by base name with any `Id`
  suffix stripped, so `team`, `teamId` and `:teamId` classify
  the same while `userId` and `memberId` stay per-user),
  public-owner synonyms (`world`, `anonymous`, `guest`, `guests`,
  `everybody`, `anybody`, `global`, `open`, `public-access`,
  `the-public`, `general-public`, `logged-out`, `world-readable`,
  `unrestricted`, `broadcast`, `internet`, `none`, `visitor`,
  `unauthenticated` and friends, compared after trim, case and
  punctuation normalization, so ` Public. ` and `public access`
  count), subscriber synonyms (`all`, `any`, `*`, `everyone`,
  `other_user`, `authenticated_users`, `logged-in`) and content
  fields are matched by word token after camelCase splitting, so
  `chatTitle`, `notificationText`, `documentName` and
  `file_name` flag while `entitledPlan` does not, and metadata
  shapes (`contentType`, `content-length`, `messageId`,
  `messageCount`, `bodySize`, `titleCase`) do not flag because
  the content token is followed by a metadata token. A bare
  `name` token is deliberately not a content field, so
  `chatName` alone does not flag. An unknown subscriber kind or
  placeholder on a private or publicly owned topic is REVIEW,
  never CLEAR; an empty or placeholder owner (`nobody`, `null`,
  `tbd`, `n/a`, `unknown`, `unassigned`) on a private topic is
  REVIEW, and a public-synonym owner on a private topic is
  REVIEW while the same owner on a per-user topic is LEAK. Any
  other non-empty owner (including `system` and `service`) is
  taken as a named account declaration: the checker cannot
  verify that account exists or that the endpoint enforces it,
  which is what the probe is for. An empty topic list, a
  visibility outside `public`, `private`, `per-user`, a missing,
  blank or non-string `path` on any topic, a `subscribers` or
  `payloadFields` field of the wrong type, or a
  `defaultTopicAccess` outside `allow`/`deny` (after trim and
  case normalization, so `"allow "` still counts as allow) is a
  spec error. Names outside this vocabulary can still hide
  meaning the checker cannot see, which is what the probe and
  the REVIEW verdict are for.
- notifygate does not fix your endpoint, rotate exposed data, or
  replace a penetration test.

## Where the alternatives beat us

- Burp Suite and ZAP go far deeper: fuzzing, cross-site WebSocket
  hijacking, injection, message-level tampering. notifygate checks
  one failure shape, repeatably, in CI.
- Vendor docs (Pusher private channels, Ably token capabilities)
  are the authority for wiring their auth correctly. notifygate
  only verifies the result from the outside.
- OWASP cheat sheets cover more surface (gRPC, GraphQL
  subscriptions) than this tool ever will. Read them; then gate
  the notification slice with something that runs on every commit.
- `wscat` and `websocat` are better raw clients for exploring a
  socket by hand. They have no owner/other/anon verdict, which is
  the gap notifygate fills.

## Exit codes

| Verdict | Meaning | Exit |
| --- | --- | --- |
| `LEAK` | A non-owner can receive private events or content summaries | 1 |
| `REVIEW` | Risk or unproven fix; a human should decide | 2 |
| `CLEAR` | Spec matches declared access, or only the owner received events | 0 |

`--fail-on leak` lets REVIEW pass; `--fail-on never` reports
without failing. Default is `--fail-on review`.

## License

MIT. See [LICENSE](LICENSE).
