# notifygate rules

Run `notifygate explain <rule>` for the same text from the CLI.

| Rule | Severity | Fires when |
| --- | --- | --- |
| `public-owner-per-user` | LEAK | A per-user topic (declared, or a user placeholder in the path) has a public owner. The user id routes events; it authorizes nobody. |
| `content-field-in-path` | LEAK, or REVIEW on a public topic | The routing path contains a content field (title, headline, subject, filename, preview, summary, snippet, message, body), matched by word token after camelCase splitting. Every subscriber learns that content summary. |
| `content-field-in-payload-no-auth` | LEAK, or REVIEW on a public topic | The payload carries a content field while subscribing needs no auth. |
| `signed-out-subscribe-private` | LEAK | A signed-out or anonymous client can subscribe to a private or per-user topic. |
| `cross-account-subscribe-no-grant` | LEAK | Other accounts can subscribe with no share grant. Authentication is not authorization. |
| `stable-pseudonymous-id` | REVIEW | A stable device, install or pseudonymous id in path or payload lets observers link events over time. |
| `default-allow-new-topics` | REVIEW | New topics are allowed by default, so the next feature inherits public access. |
| `missing-owner-proof` | REVIEW | A private or per-user topic has no `proof.ownerReceives`. Silence for attackers also matches a dead feed. |
| `expired-allowlist` | REVIEW | An allowlist entry passed its expiry. The original finding applies again. |
| `invalid-allowlist` | REVIEW | An allowlist entry lacks an owner, a real-calendar YYYY-MM-DD expiry or a rationale. It suppresses nothing. |
| `missing-owner` | REVIEW | A private or per-user topic has an empty or missing owner. |
| `unknown-subscriber-kind` | REVIEW | A subscriber kind outside the known vocabulary (owner, signed-out group, cross-account group) appears on a private or per-user topic. Unrecognized kinds fail closed. |
| `unknown-placeholder-public-owner` | REVIEW | A path placeholder notifygate cannot classify appears on a publicly owned topic. A known neutral placeholder such as a stock `{symbol}` stays CLEAR. |
| `probe-non-owner-received` | LEAK | During `probe`, the other-account or signed-out client received an event. |
| `probe-owner-received-nothing` | REVIEW | During `probe`, the owner received nothing, so the fix is not proven. |

## Spec fields

- `topics[].name`, `path`, `owner`, `visibility`
  (`public`, `private` or `per-user`; anything else is a spec
  error, and an empty `topics` list is too), `subscribers`
  (`owner`, the signed-out group `signed-out`/`all`/`any`/`*`/
  `everyone`, the cross-account group `other-account`/
  `other_user`/`authenticated_users`/`logged-in`, or objects
  with `kind` and `grant`; unknown kinds on private topics are
  REVIEW), `payloadFields`, `authRequired`, `shareGrant`,
  `proof.ownerReceives`. Per-user path shapes include `:param`,
  `{uid}`, `{memberId}`, `{customerId}`, `{tenantId}` and person
  query keys such as `?userId={id}`.
- `defaultTopicAccess`: `deny` (recommended) or `allow`.
- `policy.allow[]`: `rule`, `topic`, `owner`, `expiry`
  (YYYY-MM-DD), `rationale`. All but `topic` are required for the
  entry to suppress anything.

A genuinely public topic - no per-user path, no content fields -
is CLEAR even when signed-out clients subscribe. Stock prices are
not a leak; chat titles are.
