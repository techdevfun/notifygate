import type { AllowEntry, CheckResult, Finding, Spec, Topic } from "./spec.js";
import { verdictOf } from "./spec.js";

export interface RuleInfo {
  id: string;
  severity: string;
  title: string;
  why: string;
  fix: string;
}

export const RULES: RuleInfo[] = [
  {
    id: "public-owner-per-user",
    severity: "LEAK",
    title: "Per-user topic owned by the public",
    why: "A user id in the routing path is an address, not a permission boundary. If the owner of a per-user topic is public, anyone who can guess or observe the path can subscribe to another person's events.",
    fix: "Set the topic owner to the account that owns the data and require that account (or an explicit share grant) to subscribe.",
  },
  {
    id: "content-field-in-path",
    severity: "LEAK or REVIEW",
    title: "Content field inside the routing path",
    why: "A title, subject, filename, preview or body in the topic path is a summary of the content, not harmless metadata. Every subscriber learns it, including subscribers who should never see the record.",
    fix: "Route on opaque ids only. Keep titles and previews in the payload, behind the same authorization as the record itself.",
  },
  {
    id: "content-field-in-payload-no-auth",
    severity: "LEAK or REVIEW",
    title: "Content field in payload without auth",
    why: "If subscribing needs no authentication and the payload carries a title, subject, filename, preview or body, the notification feed becomes a public copy of private content summaries.",
    fix: "Require authentication to subscribe, authorize per topic, or strip content fields from the payload.",
  },
  {
    id: "signed-out-subscribe-private",
    severity: "LEAK",
    title: "Signed-out client can subscribe to a private topic",
    why: "A client with no cookie and no token receiving private events means the endpoint performs no authorization at all on that topic.",
    fix: "Reject unauthenticated subscriptions to private and per-user topics at the subscribe endpoint.",
  },
  {
    id: "cross-account-subscribe-no-grant",
    severity: "LEAK",
    title: "Other accounts can subscribe without a share grant",
    why: "Authentication alone is not authorization. Any signed-in account subscribing to another account's topic is the classic broken-access-control shape for notification feeds.",
    fix: "Authorize the subscribing account against the topic owner, or require an explicit share grant recorded in the spec.",
  },
  {
    id: "stable-pseudonymous-id",
    severity: "REVIEW",
    title: "Stable pseudonymous id in path or payload",
    why: "A stable device, install or pseudonymous id lets an observer link events across topics and over time, even when names and titles are removed.",
    fix: "Rotate ids per session or per topic, or document why linkability is acceptable with an allowlist entry that has an owner and an expiry.",
  },
  {
    id: "default-allow-new-topics",
    severity: "REVIEW",
    title: "New topics are allowed by default",
    why: "When a new topic inherits public access until someone remembers to lock it down, the next feature ships its leak on day one.",
    fix: "Default new topics to deny. Make public visibility an explicit, reviewed choice per topic.",
  },
  {
    id: "missing-owner-proof",
    severity: "REVIEW",
    title: "No proof the owner still receives events",
    why: "Silence on the attacker's client also matches a dead feed. A fix is only proven when the owner still receives the event while everyone else does not.",
    fix: "Record proof.ownerReceives after a probe run where only the owner client received an event.",
  },
  {
    id: "expired-allowlist",
    severity: "REVIEW",
    title: "Allowlist entry has expired",
    why: "An expired exception quietly becoming permanent is how a reviewed risk turns into an unreviewed one. The original finding returns until a human renews it.",
    fix: "Renew the entry with a fresh expiry and rationale, or fix the finding it was covering.",
  },
  {
    id: "invalid-allowlist",
    severity: "REVIEW",
    title: "Allowlist entry is missing owner, expiry or rationale",
    why: "An allowlist entry without an accountable owner, an expiry date and a reason is a permanent mute button for a security finding.",
    fix: "Give every allowlist entry a rule, an owner, an expiry date (YYYY-MM-DD) and a rationale.",
  },
];

const CONTENT_FIELDS = ["title", "subject", "filename", "preview", "body"];
const STABLE_ID_FIELDS = [
  "stableid",
  "pseudonymousid",
  "deviceid",
  "installid",
  "anonymousid",
  "fingerprint",
];
const PUBLIC_OWNERS = new Set(["public", "anyone", "everyone", "*", "all"]);
const SIGNED_OUT = new Set([
  "signed-out",
  "signedout",
  "anonymous",
  "anon",
  "public",
  "anyone",
  "unauthenticated",
]);
const CROSS_ACCOUNT = new Set([
  "other-account",
  "other-accounts",
  "cross-account",
  "any-authenticated",
  "any-signed-in",
  "authenticated",
  "other",
]);

function normalize(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function contentFieldsIn(text: string): string[] {
  const flat = normalize(text);
  return CONTENT_FIELDS.filter((field) => flat.includes(field));
}

function isPerUser(topic: Topic): boolean {
  if (topic.visibility === "per-user") return true;
  // A user placeholder in the path makes the topic per-user even when
  // the spec calls it public; the path shape wins over the label.
  return /\{(user|account|owner)[a-z]*\}/i.test(topic.path);
}

function isPrivateLike(topic: Topic): boolean {
  return topic.visibility !== "public" || isPerUser(topic);
}

function topicFindings(topic: Topic): Finding[] {
  const findings: Finding[] = [];
  const perUser = isPerUser(topic);
  const privateLike = isPrivateLike(topic);
  const add = (
    rule: string,
    severity: Finding["severity"],
    message: string,
    fix: string,
  ): void => {
    findings.push({ rule, severity, topic: topic.name, message, fix });
  };

  if (perUser && PUBLIC_OWNERS.has(topic.owner.trim().toLowerCase())) {
    add(
      "public-owner-per-user",
      "LEAK",
      `topic "${topic.name}" is per-user but its owner is "${topic.owner}"; the user id in the path routes events, it does not authorize subscribers`,
      "set the owner to the data-owning account and authorize subscribers against it",
    );
  }

  const pathFields = contentFieldsIn(topic.path);
  if (pathFields.length > 0) {
    add(
      "content-field-in-path",
      privateLike ? "LEAK" : "REVIEW",
      `topic "${topic.name}" routes on content field(s) ${pathFields.join(", ")} in path "${topic.path}"; every subscriber learns that summary`,
      "route on opaque ids only and keep content in an authorized payload",
    );
  }

  const payloadFields = topic.payloadFields.flatMap((field) =>
    contentFieldsIn(field),
  );
  if (payloadFields.length > 0 && !topic.authRequired) {
    add(
      "content-field-in-payload-no-auth",
      privateLike ? "LEAK" : "REVIEW",
      `topic "${topic.name}" sends content field(s) ${[...new Set(payloadFields)].join(", ")} in the payload while subscribing needs no auth`,
      "require auth to subscribe, authorize per topic, or strip content fields",
    );
  }

  for (const subscriber of topic.subscribers) {
    const kind = subscriber.kind.trim().toLowerCase();
    if (privateLike && SIGNED_OUT.has(kind)) {
      add(
        "signed-out-subscribe-private",
        "LEAK",
        `topic "${topic.name}" is ${topic.visibility} but "${subscriber.kind}" can subscribe; a client with no token receives these events`,
        "reject unauthenticated subscriptions to private and per-user topics",
      );
    }
    if (
      privateLike &&
      CROSS_ACCOUNT.has(kind) &&
      !subscriber.grant &&
      !topic.shareGrant
    ) {
      add(
        "cross-account-subscribe-no-grant",
        "LEAK",
        `topic "${topic.name}" lets "${subscriber.kind}" subscribe with no share grant; authentication is not authorization`,
        "authorize the subscribing account against the topic owner or record a share grant",
      );
    }
  }

  const stableHits = STABLE_ID_FIELDS.filter(
    (field) =>
      normalize(topic.path).includes(field) ||
      topic.payloadFields.some((f) => normalize(f).includes(field)),
  );
  if (topic.stablePseudonymousId || stableHits.length > 0) {
    add(
      "stable-pseudonymous-id",
      "REVIEW",
      `topic "${topic.name}" exposes a stable pseudonymous id${stableHits.length > 0 ? ` (${stableHits.join(", ")})` : ""}; observers can link events over time`,
      "rotate ids per session or per topic, or allowlist with owner and expiry",
    );
  }

  if (privateLike && !topic.ownerReceivesProof) {
    add(
      "missing-owner-proof",
      "REVIEW",
      `topic "${topic.name}" has no proof.ownerReceives; silence for attackers also matches a dead feed`,
      "probe the endpoint and record proof that only the owner receives events",
    );
  }

  return findings;
}

function allowState(
  entry: AllowEntry,
  today: string,
): "valid" | "expired" | "invalid" {
  if (!entry.rule || !entry.owner || !entry.expiry || !entry.rationale) {
    return "invalid";
  }
  if (!/^\d{4}-\d{2}-\d{2}$/.test(entry.expiry)) return "invalid";
  if (entry.expiry < today) return "expired";
  return "valid";
}

export function checkSpec(spec: Spec, today?: string): CheckResult {
  const day = today ?? new Date().toISOString().slice(0, 10);
  const raw: Finding[] = [];
  for (const topic of spec.topics) raw.push(...topicFindings(topic));
  if (spec.defaultTopicAccess === "allow") {
    raw.push({
      rule: "default-allow-new-topics",
      severity: "REVIEW",
      topic: "(spec)",
      message:
        "new topics are allowed by default; the next feature inherits public access until someone locks it down",
      fix: "default new topics to deny and make public visibility explicit",
    });
  }

  const findings: Finding[] = [];
  const suppressed: Finding[] = [];
  const validAllow: AllowEntry[] = [];
  for (const entry of spec.allow) {
    const state = allowState(entry, day);
    if (state === "valid") {
      validAllow.push(entry);
    } else if (state === "expired") {
      findings.push({
        rule: "expired-allowlist",
        severity: "REVIEW",
        topic: entry.topic || "(spec)",
        message: `allowlist entry for rule "${entry.rule}" expired on ${entry.expiry} (owner: ${entry.owner}); the original finding applies again`,
        fix: "renew with a fresh expiry and rationale, or fix the finding",
      });
    } else {
      findings.push({
        rule: "invalid-allowlist",
        severity: "REVIEW",
        topic: entry.topic || "(spec)",
        message: `allowlist entry for rule "${entry.rule || "(missing)"}" lacks an owner, a YYYY-MM-DD expiry or a rationale; it suppresses nothing`,
        fix: "give the entry a rule, owner, expiry and rationale",
      });
    }
  }

  for (const finding of raw) {
    const covered = validAllow.some(
      (entry) =>
        entry.rule === finding.rule &&
        (entry.topic === "" || entry.topic === finding.topic),
    );
    if (covered) suppressed.push(finding);
    else findings.push(finding);
  }

  // Dedupe identical rule+topic+message (a subscriber list can repeat).
  const seen = new Set<string>();
  const deduped = findings.filter((f) => {
    const key = `${f.rule}|${f.topic}|${f.message}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  return {
    verdict: verdictOf(deduped),
    findings: deduped,
    suppressed,
    topicCount: spec.topics.length,
  };
}

export function explainRule(id: string): RuleInfo | undefined {
  return RULES.find((rule) => rule.id === id);
}
