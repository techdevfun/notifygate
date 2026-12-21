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
    why: "A title, headline, subject, filename, document name, attachment name, preview, summary, snippet, message, body, description, caption, excerpt, heading, abstract, text or content field in the topic path is a summary of the content, not harmless metadata. Every subscriber learns it, including subscribers who should never see the record.",
    fix: "Route on opaque ids only. Keep titles and previews in the payload, behind the same authorization as the record itself.",
  },
  {
    id: "content-field-in-payload-no-auth",
    severity: "LEAK or REVIEW",
    title: "Content field in payload without auth",
    why: "If subscribing needs no authentication and the payload carries a title, headline, subject, filename, document name, attachment name, preview, summary, snippet, message, body, description, caption, excerpt, heading, abstract, text or content field, the notification feed becomes a public copy of private content summaries.",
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
    why: "An allowlist entry without an accountable owner, an expiry date and a reason is a permanent mute button for a security finding. Whitespace-only owner or rationale fields count as missing, and an expiry more than two years out is invalid: exceptions must be re-decided, not parked until 9999.",
    fix: "Give every allowlist entry a rule, a non-blank owner, a real YYYY-MM-DD expiry within two years, and a non-blank rationale.",
  },
  {
    id: "missing-owner",
    severity: "REVIEW",
    title: "Private topic has no owner",
    why: "A private or per-user topic with an empty, missing or placeholder owner (nobody, null, tbd, n/a, unknown, unassigned) declares no account to authorize subscribers against, so nobody can tell from the spec who these events belong to.",
    fix: "Name the account that owns the topic data in the owner field; nobody, null, tbd, n/a, unknown and unassigned count as missing.",
  },
  {
    id: "unknown-subscriber-kind",
    severity: "REVIEW",
    title: "Subscriber kind is not in the known vocabulary",
    why: "notifygate only clears subscriber kinds it understands (owner, the signed-out group and the cross-account group). An unrecognized kind on a private topic might mean everyone, so it fails closed as REVIEW instead of passing silently.",
    fix: "Use a known subscriber kind, or allowlist this rule with an owner, expiry and rationale if the kind is safe.",
  },
  {
    id: "unknown-placeholder-public-owner",
    severity: "REVIEW",
    title: "Unknown path placeholder on a publicly owned topic",
    why: "A placeholder notifygate cannot classify might be a per-user identifier in disguise. Combined with a public owner it fails closed as REVIEW rather than clearing a topic it does not understand.",
    fix: "Rename the placeholder to say what it identifies, set the real owner, or allowlist this rule with an owner, expiry and rationale.",
  },
  {
    id: "public-owner-private-topic",
    severity: "REVIEW",
    title: "Private topic owned by the public",
    why: "A topic declared private whose owner is a public synonym (world, anonymous, guest, anybody, global, open, everyone and friends) contradicts itself: the spec names no account to authorize subscribers against, so notifygate cannot tell a reviewed public feed from a mislabeled private one.",
    fix: "Either declare the topic public on purpose, or set the owner to the account that owns the data.",
  },
];

const CONTENT_FIELDS = [
  "title",
  "subtitle",
  "subject",
  "filename",
  "preview",
  "body",
  "headline",
  "summary",
  "snippet",
  "message",
  "description",
  "caption",
  "excerpt",
  "heading",
  "abstract",
  "text",
  "content",
];
// A content token immediately followed by one of these is metadata
// about the content, not the content itself: contentType,
// content-length, messageId, messageCount, bodySize and titleCase
// describe shape or identity and do not flag. The exemption is per
// occurrence, so messageText and notificationText still flag, and
// a second content token in the same field still flags.
const METADATA_TOKENS = new Set([
  "id",
  "ids",
  "type",
  "count",
  "length",
  "size",
  "case",
  "format",
  "kind",
  "byte",
  "char",
  "character",
  "word",
]);
// "<prefix> name" pairs that name a document, so documentName and
// attachmentName flag like fileName. A bare name token stays clear,
// so chatName does not flag.
const NAME_CONTENT_PREFIXES = new Set(["file", "document", "attachment"]);
const STABLE_ID_FIELDS = [
  "stableid",
  "pseudonymousid",
  "deviceid",
  "installid",
  "anonymousid",
  "trackingid",
  "visitorid",
  "fingerprint",
];
// Owner values that mean "the public", compared after normalization
// (trim, lowercase, punctuation/space/underscore runs become
// hyphens, so " Public. ", "signed_out" and "public access" land
// here). "system" and "service" are deliberately absent: they can
// be real service accounts. Any other non-empty owner outside the
// missing-owner set below is taken as a named account declaration;
// an empty or placeholder owner on a private topic is REVIEW
// (missing-owner).
const PUBLIC_OWNERS = new Set([
  "public",
  "anyone",
  "everyone",
  "everybody",
  "any",
  "*",
  "all",
  "world",
  "anonymous",
  "anon",
  "guest",
  "guests",
  "visitor",
  "visitors",
  "internet",
  "none",
  "unauthenticated",
  "signed-out",
  "signedout",
  "public-users",
  "all-users",
  "any-user",
  "every-user",
  "anybody",
  "any-body",
  "any-one",
  "global",
  "open",
  "open-access",
  "openaccess",
  "public-access",
  "publicaccess",
  "the-public",
  "general-public",
  "logged-out",
  "loggedout",
  "world-readable",
  "worldreadable",
  "unrestricted",
  "broadcast",
]);
// Owner values that declare nobody in particular. On a private or
// per-user topic these are missing-owner REVIEW, not a named
// account and not a public owner: the spec still names no account
// to authorize subscribers against. "none" stays a public owner
// above; "system" and "service" stay named accounts and CLEAR.
const MISSING_OWNERS = new Set([
  "nobody",
  "no-body",
  "no-one",
  "noone",
  "null",
  "tbd",
  "n-a",
  "na",
  "unknown",
  "unassigned",
  "not-assigned",
]);
// Subscriber vocabulary. Kinds are normalized (lowercase, underscores
// and spaces become hyphens) before lookup, so "other_user" and
// "other-user" mean the same thing. Anything outside owner plus these
// two groups is unknown and fails closed on private topics.
const SIGNED_OUT = new Set([
  "signed-out",
  "signedout",
  "anonymous",
  "anon",
  "public",
  "anyone",
  "unauthenticated",
  "all",
  "any",
  "*",
  "everyone",
]);
const CROSS_ACCOUNT = new Set([
  "other-account",
  "other-accounts",
  "cross-account",
  "any-authenticated",
  "any-signed-in",
  "authenticated",
  "other",
  "other-user",
  "other-users",
  "authenticated-user",
  "authenticated-users",
  "logged-in",
]);
const KNOWN_SUBSCRIBERS = new Set(["owner", ...SIGNED_OUT, ...CROSS_ACCOUNT]);
// Placeholder names that identify a person or account, matched per
// token after camelCase splitting: {userId}, {memberId}, {uid},
// {tenantId} and friends all land here.
const PERSON_TOKENS = new Set([
  "user",
  "account",
  "owner",
  "member",
  "customer",
  "tenant",
  "uid",
  "person",
  "employee",
  "patient",
  "recipient",
]);
// Placeholder bases known not to identify a person, so a public
// owner on them stays CLEAR (a stock {symbol} is the classic case).
// Matching is general, not a list of spellings: the normalized name
// has any trailing "id" stripped before the base is looked up, so
// room, roomId, :room and {roomId} all classify the same, and so do
// channel, topic, conversation, feed, team, org, project and
// region with or without the suffix. Person bases never match:
// userId strips to "user", memberId to "member", and neither is in
// this set, so per-user shapes stay per-user. Content placeholders
// are known too; they get their own finding.
const NEUTRAL_BASES = new Set([
  "symbol",
  "ticker",
  "tickersymbol",
  "conversation",
  "chat",
  "topic",
  "channel",
  "room",
  "feed",
  "team",
  "org",
  "project",
  "region",
  "alert",
  "event",
]);

function isNeutralPlaceholder(name: string): boolean {
  let base = normalize(name);
  if (base.length > 2 && base.endsWith("id")) base = base.slice(0, -2);
  if (NEUTRAL_BASES.has(base)) return true;
  // Plural spellings of a neutral base (rooms, channels, teams).
  return base.endsWith("s") && NEUTRAL_BASES.has(base.slice(0, -1));
}

function normalize(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, "");
}

/**
 * Normalize an owner or subscriber-kind label before vocabulary
 * lookup: trim, lowercase, and every run of punctuation, spaces or
 * underscores becomes one hyphen, so " Public. ", "signed_out",
 * "public access", "logged out" and "n/a" (as "n-a") classify the
 * same as their hyphenated forms. The "*" wildcard survives.
 */
function normalizeLabel(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9*]+/g, "-")
    .replace(/^-+/, "")
    .replace(/-+$/, "");
}

function isMissingOwner(owner: string): boolean {
  return owner.trim() === "" || MISSING_OWNERS.has(normalizeLabel(owner));
}

function isPublicOwner(owner: string): boolean {
  return PUBLIC_OWNERS.has(normalizeLabel(owner));
}

/**
 * Split an identifier or path into lowercase word tokens:
 * "chatTitle" -> ["chat", "title"], "file_name" -> ["file", "name"],
 * "entitledPlan" -> ["entitled", "plan"] (no "title" hiding inside).
 */
function tokensOf(text: string): string[] {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length > 0);
}

function singular(token: string): string {
  return token.length > 3 && token.endsWith("s") ? token.slice(0, -1) : token;
}

function contentFieldsIn(text: string): string[] {
  const found: string[] = [];
  const add = (field: string): void => {
    if (!found.includes(field)) found.push(field);
  };
  // Judge each identifier chunk on its own (a path segment, a query
  // key or value, a placeholder name, or one payload field), so a
  // metadata token only exempts the content token it directly
  // follows inside the same identifier: messageId is metadata,
  // messageText is content, and contentTypeTitle still flags title.
  for (const chunk of text.split(/[/?&=#{}[\]<>:\s]+/)) {
    if (chunk === "") continue;
    const tokens = tokensOf(chunk).map(singular);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? "";
      const next = tokens[i + 1] ?? "";
      const afterNext = tokens[i + 2] ?? "";
      if (
        NAME_CONTENT_PREFIXES.has(token) &&
        next === "name" &&
        !METADATA_TOKENS.has(afterNext)
      ) {
        add(`${token}name`);
      }
      if (CONTENT_FIELDS.includes(token) && !METADATA_TOKENS.has(next)) {
        add(token);
      }
    }
  }
  return found;
}

/**
 * Clean one placeholder name: trim, drop a Next.js catch-all "..."
 * prefix, and drop a Flask-style converter prefix, so
 * "<int:user_id>" and "[...slug]" classify as "user_id" and "slug".
 */
function cleanPlaceholderName(raw: string): string {
  let name = raw.trim().replace(/^\.+/, "");
  const converter = name.lastIndexOf(":");
  if (converter >= 0) name = name.slice(converter + 1).trim();
  return name;
}

/**
 * Placeholder names in a path template, by syntax family:
 * templated covers {name}, ${name}, [name] (Next.js) and <name>
 * (Flask, including <int:user_id>); colon covers Express :name.
 */
function placeholdersIn(path: string): {
  templated: string[];
  colon: string[];
} {
  const templated: string[] = [];
  for (const match of path.matchAll(
    /\$\{([^}]*)\}|\{([^}]*)\}|\[([^\]]*)\]|<([^<>]*)>/g,
  )) {
    const name = cleanPlaceholderName(
      match[1] ?? match[2] ?? match[3] ?? match[4] ?? "",
    );
    if (name !== "") templated.push(name);
  }
  const colon: string[] = [];
  for (const match of path.matchAll(
    /(?:^|[/:?&=]):([A-Za-z_][A-Za-z0-9_]*)/g,
  )) {
    colon.push(match[1] ?? "");
  }
  return { templated, colon };
}

function isPersonName(name: string): boolean {
  return tokensOf(name).some((token) => PERSON_TOKENS.has(singular(token)));
}

const PERSON_SEGMENTS = new Set([
  "user",
  "users",
  "account",
  "accounts",
  "member",
  "members",
  "customer",
  "customers",
  "tenant",
  "tenants",
  "owner",
  "owners",
  "person",
  "persons",
  "people",
  "employee",
  "employees",
  "patient",
  "patients",
  "recipient",
  "recipients",
]);

function isPerUser(topic: Topic): boolean {
  if (topic.visibility === "per-user") return true;
  // A per-user shape in the path makes the topic per-user even when
  // the spec calls it public; the path shape wins over the label.
  // Shapes: an Express-style :param that is not a known neutral
  // (:symbol, :ticker, :room, :roomId, :channel, :teamId stay
  // public, :id and :userId do not), a person placeholder in any
  // template syntax ({uid}, [userId], <int:user_id>, {personId}),
  // a person query key carrying any value (notes?userId={id} and
  // the literals notes?uid=12345 and notes?personId=123 alike, so
  // the literal and placeholder spellings classify the same), and
  // a literal id segment after a person segment (users/12345).
  const { templated, colon } = placeholdersIn(topic.path);
  if (colon.some((name) => !isNeutralPlaceholder(name))) {
    return true;
  }
  if (templated.some(isPersonName)) return true;
  const [pathPart = "", query = ""] = topic.path.split("?");
  for (const pair of query.split("&")) {
    const eq = pair.indexOf("=");
    if (eq < 0) continue;
    const key = pair.slice(0, eq);
    const value = pair.slice(eq + 1);
    if (isPersonName(key) && value.trim() !== "") return true;
  }
  const segments = pathPart.split("/").filter((s) => s !== "");
  for (let i = 0; i + 1 < segments.length; i++) {
    const segment = (segments[i] ?? "").toLowerCase();
    const next = segments[i + 1] ?? "";
    if (
      PERSON_SEGMENTS.has(segment) &&
      /^[A-Za-z]*[_-]?[0-9][A-Za-z0-9_-]*$/.test(next)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Templated placeholders ({name}, [name], <name>) notifygate cannot
 * classify as person, neutral or content. On a publicly owned topic
 * these fail closed. Unknown colon params are already per-user, so
 * they never reach this list.
 */
function unknownPlaceholders(topic: Topic): string[] {
  return placeholdersIn(topic.path).templated.filter((name) => {
    if (isPersonName(name)) return false;
    if (isNeutralPlaceholder(name)) return false;
    if (contentFieldsIn(name).length > 0) return false;
    return true;
  });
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

  if (perUser && isPublicOwner(topic.owner)) {
    add(
      "public-owner-per-user",
      "LEAK",
      `topic "${topic.name}" is per-user but its owner is "${topic.owner}"; the user id in the path routes events, it does not authorize subscribers`,
      "set the owner to the data-owning account and authorize subscribers against it",
    );
  }

  if (!perUser && privateLike && isPublicOwner(topic.owner)) {
    add(
      "public-owner-private-topic",
      "REVIEW",
      `topic "${topic.name}" is declared ${topic.visibility} but its owner is "${topic.owner}"; the spec names no account to authorize subscribers against`,
      "declare the topic public on purpose, or set the owner to the data-owning account",
    );
  }

  if (privateLike && isMissingOwner(topic.owner)) {
    add(
      "missing-owner",
      "REVIEW",
      `topic "${topic.name}" is ${topic.visibility} but its owner is "${topic.owner.trim() || "(empty)"}"; an empty or placeholder owner (nobody, null, tbd, n/a, unknown, unassigned) names no account to authorize subscribers against`,
      "name the account that owns the topic data in the owner field",
    );
  }

  // Only when the topic is not already known per-user: there the
  // public-owner LEAK above is the finding, and this REVIEW would
  // just be noise on top of it.
  const unknown = perUser ? [] : unknownPlaceholders(topic);
  if (unknown.length > 0 && isPublicOwner(topic.owner)) {
    add(
      "unknown-placeholder-public-owner",
      "REVIEW",
      `topic "${topic.name}" routes on placeholder(s) ${unknown.map((name) => `"${name}"`).join(", ")} that notifygate cannot classify, with a public owner; an unclassified placeholder might identify a person`,
      "rename the placeholder to say what it identifies, set the real owner, or allowlist with owner and expiry",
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
    const kind = normalizeLabel(subscriber.kind);
    if (privateLike && !KNOWN_SUBSCRIBERS.has(kind)) {
      add(
        "unknown-subscriber-kind",
        "REVIEW",
        `topic "${topic.name}" is ${topic.visibility} but subscriber kind "${subscriber.kind || "(empty)"}" is not in the known vocabulary (owner, signed-out group, cross-account group); an unrecognized kind might mean everyone`,
        "use a known subscriber kind, or allowlist this rule with an owner, expiry and rationale",
      );
    }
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

/** Today plus two calendar years, clamped (Feb 29 becomes Feb 28). */
function expiryCap(today: string): string {
  const [year = 0, month = 1, day = 1] = today.split("-").map(Number);
  const cap = new Date(Date.UTC(2000, month - 1, day));
  cap.setUTCFullYear(year + 2);
  if (cap.getUTCMonth() !== month - 1) cap.setUTCDate(0);
  return [
    String(cap.getUTCFullYear()).padStart(4, "0"),
    String(cap.getUTCMonth() + 1).padStart(2, "0"),
    String(cap.getUTCDate()).padStart(2, "0"),
  ].join("-");
}

function allowState(
  entry: AllowEntry,
  today: string,
): "valid" | "expired" | "invalid" {
  // Every field is trimmed first: a whitespace-only owner or
  // rationale is a missing owner or rationale, not an accountable
  // exception, and suppresses nothing.
  const rule = entry.rule.trim();
  const owner = entry.owner.trim();
  const expiry = entry.expiry.trim();
  const rationale = entry.rationale.trim();
  if (!rule || !owner || !expiry || !rationale) return "invalid";
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expiry)) return "invalid";
  // The date must exist on the calendar: 2099-99-99 and 2026-02-30
  // match the shape but roll over to a different day when parsed, so
  // a round-trip mismatch means the entry suppresses nothing.
  const [year = 0, month = 0, day = 0] = expiry.split("-").map(Number);
  const parsed = new Date(Date.UTC(2000, month - 1, day));
  parsed.setUTCFullYear(year);
  const roundTrip = [
    String(parsed.getUTCFullYear()).padStart(4, "0"),
    String(parsed.getUTCMonth() + 1).padStart(2, "0"),
    String(parsed.getUTCDate()).padStart(2, "0"),
  ].join("-");
  if (roundTrip !== expiry) return "invalid";
  // Cap: an expiry more than two years out is invalid, so an entry
  // dated 9999-12-31 cannot suppress a finding forever. Exceptions
  // are re-decided within two years or not at all.
  if (expiry > expiryCap(today)) return "invalid";
  if (expiry < today) return "expired";
  return "valid";
}

export function checkSpec(spec: Spec, today?: string): CheckResult {
  const day = today ?? new Date().toISOString().slice(0, 10);
  const raw: Finding[] = [];
  for (const topic of spec.topics) raw.push(...topicFindings(topic));
  if (spec.defaultTopicAccess.trim().toLowerCase() === "allow") {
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
        topic: entry.topic.trim() || "(spec)",
        message: `allowlist entry for rule "${entry.rule.trim()}" expired on ${entry.expiry.trim()} (owner: ${entry.owner.trim()}); the original finding applies again`,
        fix: "renew with a fresh expiry and rationale, or fix the finding",
      });
    } else {
      findings.push({
        rule: "invalid-allowlist",
        severity: "REVIEW",
        topic: entry.topic.trim() || "(spec)",
        message: `allowlist entry for rule "${entry.rule.trim() || "(missing)"}" lacks a non-blank owner, a real YYYY-MM-DD expiry within two years, or a non-blank rationale; it suppresses nothing`,
        fix: "give the entry a rule, a non-blank owner, an expiry within two years and a non-blank rationale",
      });
    }
  }

  for (const finding of raw) {
    const covered = validAllow.some(
      (entry) =>
        entry.rule.trim() === finding.rule &&
        (entry.topic.trim() === "" || entry.topic.trim() === finding.topic),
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
