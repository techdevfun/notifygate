import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSpec } from "../dist/spec.js";
import { checkSpec, explainRule, RULES } from "../dist/rules.js";
import { redact } from "../dist/probe.js";

function spec(topics, extra = {}) {
  return parseSpec(
    JSON.stringify({ version: 1, topics, policy: { allow: [] }, ...extra }),
  );
}

function cleanTopic(overrides = {}) {
  return {
    name: "chat-updates",
    path: "users/{userId}/chats/{conversationId}",
    owner: "account",
    visibility: "per-user",
    subscribers: ["owner"],
    payloadFields: ["conversationId", "kind"],
    authRequired: true,
    proof: { ownerReceives: true },
    ...overrides,
  };
}

function rulesOf(result) {
  return result.findings.map((f) => f.rule);
}

test("clean per-user topic plus public stock topic is CLEAR", () => {
  const result = checkSpec(
    spec([
      cleanTopic(),
      {
        name: "stock-prices",
        path: "markets/{symbol}/ticks",
        owner: "public",
        visibility: "public",
        subscribers: ["signed-out", "owner"],
        payloadFields: ["symbol", "price", "timestamp"],
        authRequired: false,
        proof: { ownerReceives: true },
      },
    ]),
  );
  assert.equal(result.verdict, "CLEAR");
  assert.deepEqual(result.findings, []);
});

test("public owner on per-user topic is LEAK", () => {
  const result = checkSpec(spec([cleanTopic({ owner: "public" })]));
  assert.equal(result.verdict, "LEAK");
  assert.ok(rulesOf(result).includes("public-owner-per-user"));
});

test("user placeholder in path makes a public-labeled topic per-user", () => {
  const result = checkSpec(
    spec([
      cleanTopic({
        visibility: "public",
        owner: "public",
        subscribers: ["signed-out"],
      }),
    ]),
  );
  assert.equal(result.verdict, "LEAK");
  assert.ok(rulesOf(result).includes("public-owner-per-user"));
  assert.ok(rulesOf(result).includes("signed-out-subscribe-private"));
});

for (const field of ["title", "subject", "filename", "preview", "body"]) {
  test(`content field ${field} in private path is LEAK`, () => {
    const result = checkSpec(
      spec([cleanTopic({ path: `users/{userId}/items/{${field}}` })]),
    );
    const finding = result.findings.find(
      (f) => f.rule === "content-field-in-path",
    );
    assert.equal(finding.severity, "LEAK");
  });
}

test("camelCase chatTitle in path is caught", () => {
  const result = checkSpec(
    spec([cleanTopic({ path: "users/{userId}/chats/{chatTitle}" })]),
  );
  assert.ok(rulesOf(result).includes("content-field-in-path"));
});

test("content field in public path is REVIEW, not LEAK", () => {
  const result = checkSpec(
    spec([
      {
        name: "announcements",
        path: "news/{subject}",
        owner: "public",
        visibility: "public",
        subscribers: ["signed-out"],
        payloadFields: ["id"],
        authRequired: false,
        proof: { ownerReceives: true },
      },
    ]),
  );
  assert.equal(result.verdict, "REVIEW");
  assert.equal(result.findings[0].rule, "content-field-in-path");
});

test("content payload without auth on private topic is LEAK", () => {
  const result = checkSpec(
    spec([
      cleanTopic({
        payloadFields: ["conversationId", "title"],
        authRequired: false,
      }),
    ]),
  );
  const finding = result.findings.find(
    (f) => f.rule === "content-field-in-payload-no-auth",
  );
  assert.equal(finding.severity, "LEAK");
});

test("content payload with auth required is not flagged", () => {
  const result = checkSpec(
    spec([cleanTopic({ payloadFields: ["title"], authRequired: true })]),
  );
  assert.equal(result.verdict, "CLEAR");
});

test("signed-out subscriber on private topic is LEAK", () => {
  const result = checkSpec(
    spec([cleanTopic({ subscribers: ["owner", "signed-out"] })]),
  );
  assert.ok(rulesOf(result).includes("signed-out-subscribe-private"));
  assert.equal(result.verdict, "LEAK");
});

test("cross-account subscriber without grant is LEAK", () => {
  const result = checkSpec(
    spec([cleanTopic({ subscribers: ["owner", "other-account"] })]),
  );
  assert.ok(rulesOf(result).includes("cross-account-subscribe-no-grant"));
});

test("cross-account subscriber with a share grant is CLEAR", () => {
  const byTopic = checkSpec(
    spec([
      cleanTopic({
        subscribers: ["owner", "other-account"],
        shareGrant: true,
      }),
    ]),
  );
  assert.equal(byTopic.verdict, "CLEAR");
  const bySubscriber = checkSpec(
    spec([
      cleanTopic({
        subscribers: ["owner", { kind: "other-account", grant: true }],
      }),
    ]),
  );
  assert.equal(bySubscriber.verdict, "CLEAR");
});

test("stable pseudonymous id is REVIEW", () => {
  const result = checkSpec(
    spec([cleanTopic({ payloadFields: ["conversationId", "deviceId"] })]),
  );
  assert.equal(result.verdict, "REVIEW");
  assert.ok(rulesOf(result).includes("stable-pseudonymous-id"));
});

test("plain userId routing is not a stable-id finding", () => {
  const result = checkSpec(spec([cleanTopic()]));
  assert.ok(!rulesOf(result).includes("stable-pseudonymous-id"));
});

test("default-allow new topics is REVIEW", () => {
  const result = checkSpec(
    spec([cleanTopic()], { defaultTopicAccess: "allow" }),
  );
  assert.equal(result.verdict, "REVIEW");
  assert.ok(rulesOf(result).includes("default-allow-new-topics"));
});

test("missing owner proof on private topic is REVIEW", () => {
  const result = checkSpec(
    spec([cleanTopic({ proof: { ownerReceives: false } })]),
  );
  assert.equal(result.verdict, "REVIEW");
  assert.ok(rulesOf(result).includes("missing-owner-proof"));
});

test("valid allowlist suppresses the matching finding", () => {
  const parsed = parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [
          {
            rule: "stable-pseudonymous-id",
            topic: "chat-updates",
            owner: "platform-team",
            expiry: "2999-01-01",
            rationale: "fraud review needs linkability this quarter",
          },
        ],
      },
    }),
  );
  const result = checkSpec(parsed, "2026-12-21");
  assert.equal(result.verdict, "CLEAR");
  assert.equal(result.suppressed.length, 1);
});

test("expired allowlist returns REVIEW and the original finding", () => {
  const parsed = parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [
          {
            rule: "stable-pseudonymous-id",
            topic: "chat-updates",
            owner: "platform-team",
            expiry: "2020-01-01",
            rationale: "old exception",
          },
        ],
      },
    }),
  );
  const result = checkSpec(parsed, "2026-12-21");
  assert.equal(result.verdict, "REVIEW");
  assert.ok(rulesOf(result).includes("expired-allowlist"));
  assert.ok(rulesOf(result).includes("stable-pseudonymous-id"));
  assert.equal(result.suppressed.length, 0);
});

test("invalid allowlist suppresses nothing and is REVIEW", () => {
  const parsed = parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [{ rule: "stable-pseudonymous-id", topic: "chat-updates" }],
      },
    }),
  );
  const result = checkSpec(parsed, "2026-12-21");
  assert.ok(rulesOf(result).includes("invalid-allowlist"));
  assert.ok(rulesOf(result).includes("stable-pseudonymous-id"));
});

test("allowlist for a different topic does not suppress", () => {
  const parsed = parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [
          {
            rule: "stable-pseudonymous-id",
            topic: "other-topic",
            owner: "platform-team",
            expiry: "2999-01-01",
            rationale: "scoped elsewhere",
          },
        ],
      },
    }),
  );
  const result = checkSpec(parsed, "2026-12-21");
  assert.ok(rulesOf(result).includes("stable-pseudonymous-id"));
});

test("spec without topics array throws", () => {
  assert.throws(() => parseSpec("{}"), /topics/);
  assert.throws(() => parseSpec("not json"), /JSON/);
});

test("every rule has explain text", () => {
  for (const rule of RULES) {
    const info = explainRule(rule.id);
    assert.ok(info.why.length > 20, rule.id);
    assert.ok(info.fix.length > 10, rule.id);
  }
  assert.equal(explainRule("nope"), undefined);
});

test("redact removes every secret occurrence", () => {
  assert.equal(
    redact("a SECRET b SECRET", ["SECRET", ""]),
    "a [redacted] b [redacted]",
  );
});

// Gap-fill regression tests: fail-closed vocabulary. Every shape
// below used to CLEAR; none of them may CLEAR again.

for (const path of [
  "users/:id/notes",
  "users/:userId/notes",
  "notes?userId={id}",
  "notes?account={id}",
  "notes?memberId={id}",
  "notes?customer={id}",
  "notes?uid={id}",
  "users/{uid}/notes",
  "members/{memberId}/notes",
  "customers/{customerId}/notes",
  "tenants/{tenantId}/notes",
  "accounts/{accountId}/notes",
]) {
  test(`per-user path shape ${path} with public owner is LEAK`, () => {
    const result = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "public",
          subscribers: ["owner"],
          payloadFields: ["id"],
        }),
      ]),
    );
    assert.equal(result.verdict, "LEAK", path);
    assert.ok(rulesOf(result).includes("public-owner-per-user"), path);
  });
}

test("unknown placeholder with public owner is REVIEW, stock symbol CLEAR", () => {
  const unknown = checkSpec(
    spec([
      cleanTopic({
        path: "things/{id}/updates",
        visibility: "public",
        owner: "public",
        subscribers: ["owner"],
        payloadFields: ["id"],
      }),
    ]),
  );
  assert.equal(unknown.verdict, "REVIEW");
  assert.ok(rulesOf(unknown).includes("unknown-placeholder-public-owner"));
  const stock = checkSpec(
    spec([
      cleanTopic({
        path: "markets/{symbol}/ticks",
        visibility: "public",
        owner: "public",
        subscribers: ["signed-out"],
        payloadFields: ["symbol", "price"],
        authRequired: false,
      }),
    ]),
  );
  assert.equal(stock.verdict, "CLEAR");
});

for (const kind of ["all", "any", "*", "everyone"]) {
  test(`subscriber "${kind}" on per-user topic is signed-out LEAK`, () => {
    const result = checkSpec(
      spec([cleanTopic({ subscribers: ["owner", kind] })]),
    );
    assert.equal(result.verdict, "LEAK", kind);
    assert.ok(rulesOf(result).includes("signed-out-subscribe-private"), kind);
  });
}

for (const kind of [
  "other_user",
  "other_users",
  "authenticated_users",
  "logged-in",
]) {
  test(`subscriber "${kind}" on per-user topic is cross-account LEAK`, () => {
    const result = checkSpec(
      spec([cleanTopic({ subscribers: ["owner", kind] })]),
    );
    assert.equal(result.verdict, "LEAK", kind);
    assert.ok(
      rulesOf(result).includes("cross-account-subscribe-no-grant"),
      kind,
    );
  });
}

test("unknown subscriber kind on private topic is REVIEW, public CLEAR", () => {
  const priv = checkSpec(
    spec([cleanTopic({ subscribers: ["owner", "team-members"] })]),
  );
  assert.equal(priv.verdict, "REVIEW");
  assert.ok(rulesOf(priv).includes("unknown-subscriber-kind"));
  const empty = checkSpec(spec([cleanTopic({ subscribers: ["owner", ""] })]));
  assert.equal(empty.verdict, "REVIEW");
  assert.ok(rulesOf(empty).includes("unknown-subscriber-kind"));
  const pub = checkSpec(
    spec([
      cleanTopic({
        path: "markets/{symbol}/ticks",
        visibility: "public",
        owner: "public",
        subscribers: ["team-members"],
        payloadFields: ["symbol"],
        authRequired: false,
      }),
    ]),
  );
  assert.equal(pub.verdict, "CLEAR");
});

test("empty or missing owner on private/per-user topic is REVIEW", () => {
  for (const overrides of [
    { owner: "" },
    { owner: "   " },
    { owner: undefined },
    { owner: "", visibility: "private" },
    { owner: undefined, visibility: "private" },
  ]) {
    const result = checkSpec(spec([cleanTopic(overrides)]));
    assert.equal(result.verdict, "REVIEW", JSON.stringify(overrides));
    assert.ok(rulesOf(result).includes("missing-owner"));
  }
});

test("nonexistent calendar expiry suppresses nothing", () => {
  for (const expiry of ["2099-99-99", "2026-02-30", "2026-13-01"]) {
    const parsed = parseSpec(
      JSON.stringify({
        topics: [cleanTopic({ payloadFields: ["deviceId"] })],
        policy: {
          allow: [
            {
              rule: "stable-pseudonymous-id",
              topic: "chat-updates",
              owner: "platform-team",
              expiry,
              rationale: "reviewed exception",
            },
          ],
        },
      }),
    );
    const result = checkSpec(parsed, "2026-12-21");
    assert.equal(result.verdict, "REVIEW", expiry);
    assert.ok(rulesOf(result).includes("invalid-allowlist"), expiry);
    assert.ok(rulesOf(result).includes("stable-pseudonymous-id"), expiry);
    assert.equal(result.suppressed.length, 0, expiry);
  }
  const leap = parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [
          {
            rule: "stable-pseudonymous-id",
            topic: "chat-updates",
            owner: "platform-team",
            expiry: "2028-02-29",
            rationale: "leap day is a real date",
          },
        ],
      },
    }),
  );
  assert.equal(checkSpec(leap, "2026-12-21").verdict, "CLEAR");
});

test("empty topics and visibility typo are spec errors", () => {
  assert.throws(
    () => parseSpec(JSON.stringify({ topics: [] })),
    /at least one topic/,
  );
  assert.throws(
    () => spec([cleanTopic({ visibility: "peruser" })]),
    /visibility must be one of/,
  );
  assert.throws(
    () => spec([cleanTopic({ visibility: "publc" })]),
    /visibility must be one of/,
  );
  const ok = spec([cleanTopic({ visibility: " Per-User " })]);
  assert.equal(ok.topics[0].visibility, "per-user");
});

for (const field of ["headline", "summary", "snippet", "message"]) {
  test(`content field ${field} in no-auth payload is LEAK`, () => {
    const result = checkSpec(
      spec([
        cleanTopic({
          payloadFields: ["conversationId", field],
          authRequired: false,
        }),
      ]),
    );
    const finding = result.findings.find(
      (f) => f.rule === "content-field-in-payload-no-auth",
    );
    assert.equal(finding.severity, "LEAK", field);
  });
}

test("content matching is token-based both ways", () => {
  const entitled = checkSpec(
    spec([
      cleanTopic({
        payloadFields: ["entitledPlan"],
        authRequired: false,
      }),
    ]),
  );
  assert.equal(entitled.verdict, "CLEAR");
  for (const field of ["chatTitle", "file_name", "messageText", "subtitle"]) {
    const result = checkSpec(
      spec([cleanTopic({ payloadFields: [field], authRequired: false })]),
    );
    assert.ok(
      rulesOf(result).includes("content-field-in-payload-no-auth"),
      field,
    );
  }
});
