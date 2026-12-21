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

function asStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string");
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
  const proof = isRecord(value.proof) ? value.proof : {};
  const subscribers: Subscriber[] = [];
  if (Array.isArray(value.subscribers)) {
    for (const entry of value.subscribers) {
      subscribers.push(parseSubscriber(entry));
    }
  }
  return {
    name,
    path: asString(value.path),
    owner: asString(value.owner),
    visibility,
    subscribers,
    payloadFields: asStringList(value.payloadFields ?? value.payload),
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
      rule: asString(entry.rule),
      topic: asString(entry.topic),
      owner: asString(entry.owner),
      expiry: asString(entry.expiry ?? entry.expires),
      rationale: asString(entry.rationale ?? entry.reason),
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
  const defaultTopicAccess = asString(
    raw.defaultTopicAccess ?? policy.defaultTopicAccess,
    raw.defaultAllowNewTopics === true ? "allow" : "deny",
  ).toLowerCase();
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
