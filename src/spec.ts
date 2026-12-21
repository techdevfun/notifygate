/**
 * Spec model for notifygate.
 *
 * A spec is a small JSON declaration of every notification topic a
 * system exposes: who owns it, who may subscribe, what the routing
 * path and the payload carry, and whether the owner is proven to
 * still receive events. The check is only as good as this spec;
 * the probe command exists to test the live endpoint against it.
 */

export type Visibility = "public" | "private" | "per-user";
export type Severity = "LEAK" | "REVIEW";
export type Verdict = "LEAK" | "REVIEW" | "CLEAR";

export interface Subscriber {
  kind: string;
  grant: boolean;
}

export interface Topic {
  name: string;
  path: string;
  owner: string;
  visibility: Visibility;
  subscribers: Subscriber[];
  payloadFields: string[];
  authRequired: boolean;
  ownerReceivesProof: boolean;
  shareGrant: boolean;
  stablePseudonymousId: boolean;
}

export interface AllowEntry {
  rule: string;
  topic: string;
  owner: string;
  expiry: string;
  rationale: string;
}

export interface Spec {
  topics: Topic[];
  defaultTopicAccess: string;
  allow: AllowEntry[];
}

export interface Finding {
  rule: string;
  severity: Severity;
  topic: string;
  message: string;
  fix: string;
}

export interface CheckResult {
  verdict: Verdict;
  findings: Finding[];
  suppressed: Finding[];
  topicCount: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

/**
 * A present payloadFields (or its payload alias) must be an array of
 * strings. Dropping a mistyped value silently would clear content
 * fields the spec meant to declare, so wrong types are spec errors.
 */
function parsePayloadFields(
  value: Record<string, unknown>,
  index: number,
): string[] {
  let chosen: unknown;
  if (value.payloadFields !== undefined) {
    chosen = value.payloadFields;
  } else if (value.payload !== undefined) {
    chosen = value.payload;
  } else {
    return [];
  }
  // Validate the alias too when both are present: a mistyped field
  // the checker ignores is still a spec nobody reviewed.
  for (const [name, candidate] of [
    ["payloadFields", value.payloadFields],
    ["payload", value.payload],
  ] as const) {
    if (candidate === undefined) continue;
    if (!Array.isArray(candidate)) {
      throw new Error(
        `topics[${index}].${name} must be an array of strings (got ${JSON.stringify(candidate)})`,
      );
    }
    candidate.forEach((entry, entryIndex) => {
      if (typeof entry !== "string") {
        throw new Error(
          `topics[${index}].${name}[${entryIndex}] must be a string (got ${JSON.stringify(entry)})`,
        );
      }
    });
  }
  return chosen as string[];
}

function parseSubscriber(value: unknown): Subscriber {
  // Keep even empty or malformed entries as an empty kind: dropping
  // them would silently clear a subscriber nobody declared, while
  // the rules flag an unknown kind on private topics as REVIEW.
  if (typeof value === "string") return { kind: value, grant: false };
  if (isRecord(value)) {
    return {
      kind: asString(value.kind ?? value.type ?? value.who),
      grant: value.grant === true || value.shareGrant === true,
    };
  }
  return { kind: "", grant: false };
}

function parseTopic(value: unknown, index: number): Topic {
  if (!isRecord(value)) {
    throw new Error(`topics[${index}] must be an object`);
  }
  const name = asString(value.name, `topic-${index + 1}`);
  // A missing visibility defaults to private, but a present one must
  // be exact: a typo like "peruser" is a spec error, not a silent
  // downgrade that can turn a per-user topic CLEAR.
  let visibility: Visibility = "private";
  if (value.visibility !== undefined) {
    const rawVisibility =
      typeof value.visibility === "string"
        ? value.visibility.trim().toLowerCase()
        : "";
    if (
      rawVisibility !== "public" &&
      rawVisibility !== "private" &&
      rawVisibility !== "per-user"
    ) {
      throw new Error(
        `topics[${index}].visibility must be one of public, private, per-user (got ${JSON.stringify(value.visibility)})`,
      );
    }
    visibility = rawVisibility;
  }
  // The path is the routing declaration the whole check reads. A
  // present path of the wrong type, or a missing or blank path on
  // any topic (public included), is a spec error: dropping it would
  // clear a topic whose per-user shape nobody declared.
  if (typeof value.path !== "string" || value.path.trim() === "") {
    throw new Error(
      `topics[${index}].path must be a non-empty string (got ${JSON.stringify(value.path)})`,
    );
  }
  const proof = isRecord(value.proof) ? value.proof : {};
  // A present subscribers field must be an array. A string such as
  // "everyone" is a spec error, not an empty subscriber list: the
  // typo must fail closed instead of clearing the topic.
  const subscribers: Subscriber[] = [];
  if (value.subscribers !== undefined) {
    if (!Array.isArray(value.subscribers)) {
      throw new Error(
        `topics[${index}].subscribers must be an array (got ${JSON.stringify(value.subscribers)})`,
      );
    }
    for (const entry of value.subscribers) {
      subscribers.push(parseSubscriber(entry));
    }
  }
  return {
    name,
    path: value.path,
    owner: asString(value.owner),
    visibility,
    subscribers,
    payloadFields: parsePayloadFields(value, index),
    authRequired: value.authRequired === true,
    ownerReceivesProof: proof.ownerReceives === true,
    shareGrant: value.shareGrant === true,
    stablePseudonymousId: value.stablePseudonymousId === true,
  };
}

function parseAllow(value: unknown): AllowEntry[] {
  if (!Array.isArray(value)) return [];
  const entries: AllowEntry[] = [];
  for (const entry of value) {
    if (!isRecord(entry)) continue;
    entries.push({
      rule: asString(entry.rule).trim(),
      topic: asString(entry.topic).trim(),
      owner: asString(entry.owner).trim(),
      expiry: asString(entry.expiry ?? entry.expires).trim(),
      rationale: asString(entry.rationale ?? entry.reason).trim(),
    });
  }
  return entries;
}

export function parseSpec(text: string): Spec {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("spec is not valid JSON");
  }
  if (!isRecord(raw)) throw new Error("spec must be a JSON object");
  if (!Array.isArray(raw.topics)) {
    throw new Error("spec.topics must be an array");
  }
  if (raw.topics.length === 0) {
    throw new Error(
      "spec.topics is empty; declare at least one topic, an empty spec proves nothing",
    );
  }
  const policy = isRecord(raw.policy) ? raw.policy : {};
  // defaultTopicAccess is trimmed and lowercased before use, so
  // "allow " cannot slip past the default-allow rule. A present
  // value outside allow/deny is a spec error, like a visibility
  // typo, instead of a silent deny.
  const rawAccess = raw.defaultTopicAccess ?? policy.defaultTopicAccess;
  let defaultTopicAccess =
    raw.defaultAllowNewTopics === true ? "allow" : "deny";
  if (rawAccess !== undefined) {
    const normalized =
      typeof rawAccess === "string" ? rawAccess.trim().toLowerCase() : "";
    if (normalized !== "allow" && normalized !== "deny") {
      throw new Error(
        `defaultTopicAccess must be "allow" or "deny" (got ${JSON.stringify(rawAccess)})`,
      );
    }
    defaultTopicAccess = normalized;
  }
  return {
    topics: raw.topics.map(parseTopic),
    defaultTopicAccess,
    allow: parseAllow(policy.allow ?? policy.allowlist ?? raw.allowlist),
  };
}

export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((f) => f.severity === "LEAK")) return "LEAK";
  if (findings.length > 0) return "REVIEW";
  return "CLEAR";
}

export function exitCodeOf(verdict: Verdict): number {
  if (verdict === "LEAK") return 1;
  if (verdict === "REVIEW") return 2;
  return 0;
}
