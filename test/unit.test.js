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
