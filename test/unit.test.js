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
            expiry: "2028-12-21",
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
            expiry: "2028-12-21",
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

// Gap-fill round 2 regression tests: public-owner synonyms, neutral
// colon params, bracket/angle placeholders, spec type errors,
// allowlist whitespace and expiry cap, wider content vocabulary,
// and the round 2 council side cases. None may CLEAR again.

for (const owner of [
  "world",
  "anonymous",
  "guest",
  "guests",
  "everybody",
  "internet",
  "none",
  "public.",
  " Public! ",
  "WORLD",
  "visitor",
  "unauthenticated",
  "signed_out",
]) {
  test(`public-synonym owner "${owner}" on per-user topic is LEAK`, () => {
    const byPath = checkSpec(
      spec([
        cleanTopic({
          owner,
          visibility: "public",
          subscribers: ["owner"],
          payloadFields: ["id"],
        }),
      ]),
    );
    assert.equal(byPath.verdict, "LEAK", owner);
    assert.ok(rulesOf(byPath).includes("public-owner-per-user"), owner);
    const byVisibility = checkSpec(spec([cleanTopic({ owner })]));
    assert.equal(byVisibility.verdict, "LEAK", owner);
    assert.ok(rulesOf(byVisibility).includes("public-owner-per-user"), owner);
  });
}

test("public-synonym owner on private topic is REVIEW, named owner CLEAR", () => {
  const priv = checkSpec(
    spec([
      cleanTopic({
        path: "alerts/general",
        owner: "world",
        visibility: "private",
        subscribers: ["owner"],
        payloadFields: ["id"],
      }),
    ]),
  );
  assert.equal(priv.verdict, "REVIEW");
  assert.ok(rulesOf(priv).includes("public-owner-private-topic"));
  const named = checkSpec(spec([cleanTopic({ owner: "platform-team" })]));
  assert.equal(named.verdict, "CLEAR");
});

for (const path of [
  "markets/:symbol/ticks",
  "markets/:ticker/ticks",
  "rooms/:roomId/updates",
  "channels/:channelId/updates",
  "chats/:conversationId/updates",
]) {
  test(`neutral colon param ${path} with public owner is CLEAR`, () => {
    const result = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "public",
          subscribers: ["signed-out"],
          payloadFields: ["id", "timestamp"],
          authRequired: false,
        }),
      ]),
    );
    assert.equal(result.verdict, "CLEAR", path);
  });
}

for (const path of ["users/:id/notes", "users/:userId/notes"]) {
  test(`person colon param ${path} with public owner stays LEAK`, () => {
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

for (const path of [
  "users/[userId]/notes",
  "users/<userId>/notes",
  "users/<int:user_id>/notes",
  "members/[memberId]/notes",
  "notes?userId=[id]",
]) {
  test(`bracket/angle per-user path ${path} with public owner is LEAK`, () => {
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

test("unknown bracket/angle placeholder with public owner is REVIEW", () => {
  for (const path of ["things/[widgetId]/updates", "things/<widgetId>/x"]) {
    const result = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "world",
          subscribers: ["owner"],
          payloadFields: ["id"],
        }),
      ]),
    );
    assert.equal(result.verdict, "REVIEW", path);
    assert.ok(
      rulesOf(result).includes("unknown-placeholder-public-owner"),
      path,
    );
  }
  for (const path of [
    "markets/[symbol]/ticks",
    "markets/<symbol>/ticks",
    "rooms/[roomId]/updates",
  ]) {
    const result = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "public",
          subscribers: ["signed-out"],
          payloadFields: ["symbol", "price"],
          authRequired: false,
        }),
      ]),
    );
    assert.equal(result.verdict, "CLEAR", path);
  }
});

test("mistyped subscribers and payloadFields are spec errors", () => {
  assert.throws(
    () => spec([cleanTopic({ subscribers: "everyone" })]),
    /subscribers must be an array/,
  );
  assert.throws(
    () => spec([cleanTopic({ subscribers: null })]),
    /subscribers must be an array/,
  );
  assert.throws(
    () => spec([cleanTopic({ payloadFields: "title" })]),
    /payloadFields must be an array of strings/,
  );
  assert.throws(
    () => spec([cleanTopic({ payloadFields: ["id", 42] })]),
    /payloadFields\[1\] must be a string/,
  );
  assert.throws(
    () => spec([cleanTopic({ payloadFields: [null] })]),
    /payloadFields\[0\] must be a string/,
  );
  const ok = spec([cleanTopic({ subscribers: [], payloadFields: [] })]);
  assert.deepEqual(ok.topics[0].payloadFields, []);
});

function allowSpec(entry) {
  return parseSpec(
    JSON.stringify({
      topics: [cleanTopic({ payloadFields: ["deviceId"] })],
      policy: {
        allow: [
          {
            rule: "stable-pseudonymous-id",
            topic: "chat-updates",
            owner: "platform-team",
            expiry: "2027-06-01",
            rationale: "reviewed exception",
            ...entry,
          },
        ],
      },
    }),
  );
}

test("whitespace-only allowlist owner or rationale suppresses nothing", () => {
  for (const entry of [{ owner: " " }, { rationale: "  " }, { owner: "\t" }]) {
    const result = checkSpec(allowSpec(entry), "2026-12-21");
    assert.equal(result.verdict, "REVIEW", JSON.stringify(entry));
    assert.ok(rulesOf(result).includes("invalid-allowlist"));
    assert.ok(rulesOf(result).includes("stable-pseudonymous-id"));
    assert.equal(result.suppressed.length, 0);
  }
  const padded = checkSpec(
    allowSpec({ owner: " platform-team ", rationale: " reviewed " }),
    "2026-12-21",
  );
  assert.equal(padded.verdict, "CLEAR");
  assert.equal(padded.suppressed.length, 1);
});

test("allowlist expiry beyond two years is invalid, at the cap is valid", () => {
  for (const expiry of ["9999-12-31", "2028-12-22", "2099-01-01"]) {
    const result = checkSpec(allowSpec({ expiry }), "2026-12-21");
    assert.equal(result.verdict, "REVIEW", expiry);
    assert.ok(rulesOf(result).includes("invalid-allowlist"), expiry);
    assert.ok(rulesOf(result).includes("stable-pseudonymous-id"), expiry);
    assert.equal(result.suppressed.length, 0, expiry);
  }
  const atCap = checkSpec(allowSpec({ expiry: "2028-12-21" }), "2026-12-21");
  assert.equal(atCap.verdict, "CLEAR");
  assert.equal(atCap.suppressed.length, 1);
});

for (const field of [
  "description",
  "caption",
  "excerpt",
  "text",
  "content",
  "notificationText",
  "chatDescription",
]) {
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

test("wider content vocabulary keeps entitledPlan and stock CLEAR", () => {
  const entitled = checkSpec(
    spec([
      cleanTopic({ payloadFields: ["entitledPlan"], authRequired: false }),
    ]),
  );
  assert.equal(entitled.verdict, "CLEAR");
  const stock = checkSpec(
    spec([
      cleanTopic({
        path: "markets/:symbol/ticks",
        visibility: "public",
        owner: "public",
        subscribers: ["signed-out"],
        payloadFields: ["symbol", "price", "timestamp"],
        authRequired: false,
      }),
    ]),
  );
  assert.equal(stock.verdict, "CLEAR");
  // Bare name tokens are deliberately not content fields.
  const chatName = checkSpec(
    spec([cleanTopic({ payloadFields: ["chatName"], authRequired: false })]),
  );
  assert.equal(chatName.verdict, "CLEAR");
});

test("literal person query value with public owner is LEAK", () => {
  for (const path of [
    "notes?uid=12345",
    "notes?userId=abc",
    "notes?account=42",
    "users/12345/notes",
  ]) {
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
  }
  const named = checkSpec(
    spec([
      cleanTopic({
        path: "notes?uid=12345",
        visibility: "public",
        owner: "account",
        subscribers: ["owner"],
        payloadFields: ["id"],
      }),
    ]),
  );
  assert.equal(named.verdict, "CLEAR");
});

test("defaultTopicAccess is trimmed, cased and validated", () => {
  for (const value of ["allow ", " ALLOW", "Allow"]) {
    const result = checkSpec(
      spec([cleanTopic()], { defaultTopicAccess: value }),
    );
    assert.equal(result.verdict, "REVIEW", value);
    assert.ok(rulesOf(result).includes("default-allow-new-topics"), value);
  }
  const deny = checkSpec(
    spec([cleanTopic()], { defaultTopicAccess: " deny " }),
  );
  assert.equal(deny.verdict, "CLEAR");
  assert.throws(
    () => spec([cleanTopic()], { defaultTopicAccess: "allowed" }),
    /defaultTopicAccess must be/,
  );
  assert.throws(
    () => spec([cleanTopic()], { defaultTopicAccess: true }),
    /defaultTopicAccess must be/,
  );
});

test("trackingId is a stable-id REVIEW", () => {
  for (const field of ["trackingId", "tracking_id", "visitorId"]) {
    const result = checkSpec(
      spec([cleanTopic({ payloadFields: ["conversationId", field] })]),
    );
    assert.equal(result.verdict, "REVIEW", field);
    assert.ok(rulesOf(result).includes("stable-pseudonymous-id"), field);
  }
});

test("subscriber kinds normalize trim, case and trailing punctuation", () => {
  const signedOut = checkSpec(
    spec([cleanTopic({ subscribers: ["owner", " All. "] })]),
  );
  assert.equal(signedOut.verdict, "LEAK");
  assert.ok(rulesOf(signedOut).includes("signed-out-subscribe-private"));
  const cross = checkSpec(
    spec([cleanTopic({ subscribers: ["owner", "OTHER_USER "] })]),
  );
  assert.equal(cross.verdict, "LEAK");
  assert.ok(rulesOf(cross).includes("cross-account-subscribe-no-grant"));
});

// Gap-fill round 3 regression tests.

for (const owner of [
  "anybody",
  "global",
  "open",
  "public-access",
  "the-public",
  "general-public",
  "logged-out",
  "world-readable",
  "unrestricted",
  "broadcast",
  "any-one",
  "open-access",
  "publicaccess",
  "public access",
  "logged out",
  "Anybody.",
]) {
  test(`public owner synonym "${owner}" is LEAK per-user, REVIEW private`, () => {
    const perUser = checkSpec(spec([cleanTopic({ owner })]));
    assert.equal(perUser.verdict, "LEAK", owner);
    assert.ok(rulesOf(perUser).includes("public-owner-per-user"), owner);
    const priv = checkSpec(
      spec([
        cleanTopic({ owner, visibility: "private", path: "alerts/general" }),
      ]),
    );
    assert.equal(priv.verdict, "REVIEW", owner);
    assert.ok(rulesOf(priv).includes("public-owner-private-topic"), owner);
  });
}

test("system and service owners stay named accounts, CLEAR", () => {
  for (const owner of ["system", "service", "svc-notify"]) {
    const result = checkSpec(spec([cleanTopic({ owner })]));
    assert.equal(result.verdict, "CLEAR", owner);
  }
});

for (const owner of [
  "nobody",
  "null",
  "tbd",
  "n/a",
  "unknown",
  "unassigned",
  "N/A",
  "no-one",
]) {
  test(`placeholder owner "${owner}" is missing-owner REVIEW`, () => {
    const priv = checkSpec(
      spec([
        cleanTopic({ owner, visibility: "private", path: "alerts/general" }),
      ]),
    );
    assert.equal(priv.verdict, "REVIEW", owner);
    assert.ok(rulesOf(priv).includes("missing-owner"), owner);
    const perUser = checkSpec(spec([cleanTopic({ owner })]));
    assert.equal(perUser.verdict, "REVIEW", owner);
    assert.ok(rulesOf(perUser).includes("missing-owner"), owner);
    assert.ok(!rulesOf(perUser).includes("public-owner-per-user"), owner);
  });
}

for (const path of [
  "rooms/:room",
  "channels/:channel",
  "topics/:topic",
  "chats/:conversation",
  "markets/:symbolId",
  "markets/:tickerSymbol",
  "feeds/:feed",
  "feeds/:feedId",
  "teams/:team",
  "teams/:teamId",
  "orgs/:org",
  "orgs/:orgId",
  "projects/:project",
  "projects/:projectId",
  "status/:region",
  "status/:regionId",
  "rooms/{room}",
  "channels/{channelId}",
  "status/{region}",
  "teams/[teamId]/alerts",
]) {
  test(`neutral placeholder ${path} with public owner is CLEAR`, () => {
    const result = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "public",
          subscribers: ["signed-out"],
          payloadFields: ["id"],
          authRequired: false,
        }),
      ]),
    );
    assert.equal(result.verdict, "CLEAR", path);
  });
}

test("neutral base stripping does not swallow person placeholders", () => {
  for (const path of [
    "users/:id/notes",
    "users/:userId/notes",
    "users/{userId}/notes",
    "members/{memberId}/notes",
    "teams/{teamId}/users/{userId}",
  ]) {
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
  }
  const teamPrivate = checkSpec(
    spec([
      cleanTopic({ path: "teams/{teamId}/alerts", visibility: "private" }),
    ]),
  );
  assert.equal(teamPrivate.verdict, "CLEAR");
});

for (const field of [
  "contentType",
  "content-length",
  "contentLength",
  "messageId",
  "messageIds",
  "messageCount",
  "bodySize",
  "titleCase",
  "subjectId",
  "descriptionLength",
]) {
  test(`metadata field ${field} in no-auth payload does not flag`, () => {
    const result = checkSpec(
      spec([cleanTopic({ payloadFields: [field], authRequired: false })]),
    );
    assert.equal(result.verdict, "CLEAR", field);
  });
}

for (const field of [
  "heading",
  "documentName",
  "attachmentName",
  "notificationText",
  "chatDescription",
  "messageText",
  "contentTypeTitle",
]) {
  test(`content field ${field} in no-auth payload is LEAK`, () => {
    const result = checkSpec(
      spec([cleanTopic({ payloadFields: [field], authRequired: false })]),
    );
    assert.equal(result.verdict, "LEAK", field);
    assert.ok(
      rulesOf(result).includes("content-field-in-payload-no-auth"),
      field,
    );
  });
}

test("metadata exemption keeps entitledPlan and chatName CLEAR", () => {
  for (const field of ["entitledPlan", "chatName", "documentNameLength"]) {
    const result = checkSpec(
      spec([cleanTopic({ payloadFields: [field], authRequired: false })]),
    );
    assert.equal(result.verdict, "CLEAR", field);
  }
});

test("mistyped or missing path is a spec error on every visibility", () => {
  for (const overrides of [
    { path: 123 },
    { path: null },
    { path: ["users/{userId}"] },
    { path: undefined },
    { path: "" },
    { path: "   " },
    { path: 123, visibility: "public", owner: "public" },
    { path: undefined, visibility: "public", owner: "public" },
    { path: undefined, visibility: "private" },
  ]) {
    assert.throws(
      () => spec([cleanTopic(overrides)]),
      /path must be a non-empty string/,
      JSON.stringify(overrides),
    );
  }
});

for (const path of [
  "notes?person=123",
  "notes?personId=123",
  "notes?employee=123",
  "notes?employeeId=123",
  "notes?patient=123",
  "notes?patientId=123",
  "notes?recipient=123",
  "notes?recipientId=123",
  "notes/{personId}",
  "notes/{employeeId}",
  "notes/{patientId}",
  "notes/{recipientId}",
  "employees/12345/notes",
]) {
  test(`person shape ${path} with public owner is LEAK`, () => {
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
    const named = checkSpec(
      spec([
        cleanTopic({
          path,
          visibility: "public",
          owner: "account",
          subscribers: ["owner"],
          payloadFields: ["id"],
        }),
      ]),
    );
    assert.equal(named.verdict, "CLEAR", path);
  });
}
