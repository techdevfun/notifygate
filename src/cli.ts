#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { parseSpec, exitCodeOf } from "./spec.js";
import type { Finding, Verdict } from "./spec.js";
import { checkSpec, explainRule, RULES } from "./rules.js";
import { probe, PROBE_WARNING } from "./probe.js";
import {
  VERSION,
  renderCheck,
  renderProbe,
  renderSarif,
  renderSummary,
} from "./report.js";

const HELP = `notifygate ${VERSION} - who else receives your notifications?

Usage:
  notifygate check <spec.json> [--json] [--sarif [path]] [--summary [path]]
                               [--fail-on leak|review|never]
  notifygate probe --url <sse-url> --topic <name>
                   --owner-token-env <VAR> --other-token-env <VAR>
                   [--wait <seconds>] [--json] [--fail-on leak|review|never]
  notifygate diff <spec.json> --baseline <baseline.json>
  notifygate explain [rule]
  notifygate playbook [spec.json]
  notifygate init [path] [--force]

Verdicts: LEAK exits 1, REVIEW exits 2, CLEAR exits 0.
With --fail-on leak, REVIEW exits 0. With --fail-on never, the
verdict is printed but the exit code is always 0.

check reads a spec declaring each topic's owner, visibility,
subscribers, path, payload fields, auth and owner-receives proof.
probe subscribes three clients (owner, other account, signed-out)
to one topic on an SSE endpoint you own or are authorized to test.
--topic always wins over any topic parameter already in --url.
Tokens are read from environment variables, sent as an
Authorization header, and never printed.`;

interface Args {
  positional: string[];
  flags: Map<string, string | true>;
}

const VALUE_FLAGS = new Set([
  "fail-on",
  "baseline",
  "url",
  "topic",
  "owner-token-env",
  "other-token-env",
  "wait",
]);
const OPTIONAL_VALUE_FLAGS = new Set(["sarif", "summary"]);
const BOOL_FLAGS = new Set(["json", "force", "help", "version"]);

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
    const inline = eq >= 0 ? arg.slice(eq + 1) : undefined;
    if (VALUE_FLAGS.has(name)) {
      const value = inline ?? argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`--${name} needs a value`);
      }
      flags.set(name, value);
      if (inline === undefined) i += 1;
    } else if (OPTIONAL_VALUE_FLAGS.has(name)) {
      const next = argv[i + 1];
      if (inline !== undefined) {
        flags.set(name, inline);
      } else if (next !== undefined && !next.startsWith("--")) {
        flags.set(name, next);
        i += 1;
      } else {
        flags.set(name, true);
      }
    } else if (BOOL_FLAGS.has(name)) {
      flags.set(name, true);
    } else {
      throw new Error(`unknown flag --${name}`);
    }
  }
  return { positional, flags };
}

function failOnOf(args: Args): string {
  const value = args.flags.get("fail-on");
  const failOn = typeof value === "string" ? value : "review";
  if (!["leak", "review", "never"].includes(failOn)) {
    throw new Error("--fail-on must be leak, review, or never");
  }
  return failOn;
}

function gateExit(verdict: Verdict, failOn: string): number {
  if (failOn === "never") return 0;
  if (failOn === "leak") return verdict === "LEAK" ? 1 : 0;
  return exitCodeOf(verdict);
}

function emitReports(
  args: Args,
  title: string,
  verdict: Verdict,
  findings: Finding[],
  artifactUri: string,
): void {
  const sarif = args.flags.get("sarif");
  if (typeof sarif === "string") {
    writeFileSync(sarif, `${renderSarif(findings, artifactUri)}\n`);
  } else if (sarif === true) {
    console.log(renderSarif(findings, artifactUri));
  }
  const summary = args.flags.get("summary");
  if (typeof summary === "string") {
    writeFileSync(summary, renderSummary(title, verdict, findings));
  } else if (summary === true) {
    console.log(renderSummary(title, verdict, findings));
  }
}

function loadSpec(path: string) {
  return parseSpec(readFileSync(path, "utf8"));
}

function cmdCheck(args: Args): number {
  const path = args.positional[0];
  if (!path) throw new Error("check needs a spec path");
  const result = checkSpec(loadSpec(path));
  if (args.flags.has("json")) {
    console.log(
      JSON.stringify(
        {
          tool: "notifygate",
          version: VERSION,
          source: path,
          verdict: result.verdict,
          topicCount: result.topicCount,
          findings: result.findings,
          suppressed: result.suppressed,
        },
        null,
        2,
      ),
    );
  } else if (args.flags.get("sarif") !== true) {
    console.log(renderCheck(result, path));
  }
  emitReports(
    args,
    `Spec check of \`${path}\` (${result.topicCount} topic(s)).`,
    result.verdict,
    result.findings,
    basename(path),
  );
  return gateExit(result.verdict, failOnOf(args));
}

async function cmdProbe(args: Args): Promise<number> {
  const url = args.flags.get("url");
  const topic = args.flags.get("topic");
  const ownerEnv = args.flags.get("owner-token-env");
  const otherEnv = args.flags.get("other-token-env");
  if (
    typeof url !== "string" ||
    typeof topic !== "string" ||
    typeof ownerEnv !== "string" ||
    typeof otherEnv !== "string"
  ) {
    throw new Error(
      "probe needs --url, --topic, --owner-token-env and --other-token-env",
    );
  }
  const ownerToken = process.env[ownerEnv] ?? "";
  const otherToken = process.env[otherEnv] ?? "";
  if (!ownerToken) throw new Error(`environment variable ${ownerEnv} is empty`);
  if (!otherToken) throw new Error(`environment variable ${otherEnv} is empty`);
  const waitRaw = args.flags.get("wait");
  const waitSeconds = typeof waitRaw === "string" ? Number(waitRaw) : 5;
  if (!Number.isFinite(waitSeconds) || waitSeconds <= 0 || waitSeconds > 60) {
    throw new Error("--wait must be a number of seconds between 1 and 60");
  }
  console.error(PROBE_WARNING);
  const result = await probe({
    url,
    topic,
    ownerToken,
    otherToken,
    waitSeconds,
  });
  if (args.flags.has("json")) {
    console.log(
      JSON.stringify(
        {
          tool: "notifygate",
          version: VERSION,
          verdict: result.verdict,
          topic: result.topic,
          waitSeconds: result.waitSeconds,
          clients: result.clients,
          findings: result.findings,
        },
        null,
        2,
      ),
    );
  } else if (args.flags.get("sarif") !== true) {
    console.log(renderProbe(result));
  }
  let artifact: string;
  try {
    artifact = new URL(url).host;
  } catch {
    artifact = "probe";
  }
  emitReports(
    args,
    `Probe of topic \`${topic}\`.`,
    result.verdict,
    result.findings,
    artifact,
  );
  return gateExit(result.verdict, failOnOf(args));
}

function findingKey(finding: Finding): string {
  return `${finding.rule}|${finding.topic}|${finding.message}`;
}

function cmdDiff(args: Args): number {
  const path = args.positional[0];
  const baselinePath = args.flags.get("baseline");
  if (!path || typeof baselinePath !== "string") {
    throw new Error("diff needs a spec path and --baseline <file>");
  }
  const current = checkSpec(loadSpec(path));
  const baselineText = readFileSync(baselinePath, "utf8");
  let baselineFindings: Finding[];
  const parsed: unknown = JSON.parse(baselineText);
  if (
    typeof parsed === "object" &&
    parsed !== null &&
    Array.isArray((parsed as { findings?: unknown }).findings)
  ) {
    baselineFindings = (parsed as { findings: Finding[] }).findings;
  } else {
    baselineFindings = checkSpec(parseSpec(baselineText)).findings;
  }
  const baselineKeys = new Set(baselineFindings.map(findingKey));
  const currentKeys = new Set(current.findings.map(findingKey));
  const added = current.findings.filter(
    (f) => !baselineKeys.has(findingKey(f)),
  );
  const resolved = baselineFindings.filter(
    (f) => !currentKeys.has(findingKey(f)),
  );
  if (args.flags.has("json")) {
    console.log(
      JSON.stringify({ verdict: current.verdict, added, resolved }, null, 2),
    );
  } else {
    console.log(`notifygate diff: ${path} vs baseline ${baselinePath}`);
    for (const finding of added) {
      console.log(
        `[new ${finding.severity}] ${finding.rule} (${finding.topic})`,
      );
      console.log(`  ${finding.message}`);
    }
    for (const finding of resolved) {
      console.log(`[resolved] ${finding.rule} (${finding.topic})`);
    }
    if (added.length === 0) console.log("no new findings against the baseline");
    console.log(`verdict: ${added.length === 0 ? "CLEAR" : current.verdict}`);
  }
  const verdict: Verdict =
    added.length === 0
      ? "CLEAR"
      : added.some((f) => f.severity === "LEAK")
        ? "LEAK"
        : "REVIEW";
  return gateExit(verdict, failOnOf(args));
}

function cmdExplain(args: Args): number {
  const id = args.positional[0];
  if (!id) {
    console.log("notifygate rules:");
    for (const rule of RULES) {
      console.log(`  ${rule.id} [${rule.severity}] - ${rule.title}`);
    }
    console.log("Run: notifygate explain <rule>");
    return 0;
  }
  const rule = explainRule(id);
  if (!rule) {
    console.error(`unknown rule: ${id}`);
    console.error(`known rules: ${RULES.map((r) => r.id).join(", ")}`);
    return 2;
  }
  console.log(`${rule.id} [${rule.severity}] - ${rule.title}`);
  console.log("");
  console.log(`Why it matters: ${rule.why}`);
  console.log("");
  console.log(`Fix: ${rule.fix}`);
  return 0;
}

function cmdPlaybook(args: Args): number {
  const path = args.positional[0];
  console.log("notifygate playbook - first hour after a LEAK verdict");
  console.log("");
  if (path) {
    const result = checkSpec(loadSpec(path));
    console.log(`Spec: ${path} - verdict ${result.verdict}`);
    for (const finding of result.findings) {
      console.log(`  [${finding.severity}] ${finding.rule} (${finding.topic})`);
      console.log(`    fix: ${finding.fix}`);
    }
    console.log("");
  }
  const steps = [
    "1. Stop the bleed: reject unauthenticated and cross-account subscriptions to private topics at the subscribe endpoint, before any redesign.",
    "2. Check what already leaked: titles, subjects and filenames in paths or payloads are content. Treat observed values as exposed and rotate anything secret-shaped.",
    "3. Route on opaque ids: remove content fields from topic paths; keep them in payloads behind per-topic authorization.",
    "4. Default new topics to deny, so the next feature does not inherit public access.",
    "5. Prove the fix both ways: probe with owner, other-account and signed-out clients. Only the owner may receive an event, and the owner must receive one.",
    "6. Record proof.ownerReceives in the spec and gate CI on notifygate check, so the regression cannot ship silently.",
    "7. Allowlist only with a non-blank owner, an expiry within two years and a non-blank rationale. Expired entries bring the finding back on purpose.",
  ];
  for (const step of steps) console.log(step);
  return 0;
}

const INIT_SPEC = {
  version: 1,
  defaultTopicAccess: "deny",
  topics: [
    {
      name: "user-notifications",
      path: "users/{userId}/notifications",
      owner: "account",
      visibility: "per-user",
      subscribers: ["owner"],
      payloadFields: ["notificationId", "kind", "createdAt"],
      authRequired: true,
      proof: { ownerReceives: false },
    },
    {
      name: "public-status",
      path: "status/{region}",
      owner: "public",
      visibility: "public",
      subscribers: ["signed-out", "owner"],
      payloadFields: ["region", "state", "updatedAt"],
      authRequired: false,
      proof: { ownerReceives: true },
    },
  ],
  policy: { allow: [] },
};

function cmdInit(args: Args): number {
  const path = args.positional[0] ?? "notifygate.spec.json";
  if (existsSync(path) && !args.flags.has("force")) {
    throw new Error(`${path} already exists; pass --force to overwrite`);
  }
  writeFileSync(path, `${JSON.stringify(INIT_SPEC, null, 2)}\n`);
  console.log(`wrote ${path}`);
  console.log(
    "Edit the topics to match your system, then run: notifygate check " + path,
  );
  console.log(
    "proof.ownerReceives starts false on purpose: probe your endpoint, then record the proof.",
  );
  return 0;
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "help") {
    console.log(HELP);
    return 0;
  }
  if (command === "--version" || command === "version") {
    console.log(VERSION);
    return 0;
  }
  const args = parseArgs(rest);
  if (args.flags.has("help")) {
    console.log(HELP);
    return 0;
  }
  switch (command) {
    case "check":
      return cmdCheck(args);
    case "probe":
      return cmdProbe(args);
    case "diff":
      return cmdDiff(args);
    case "explain":
      return cmdExplain(args);
    case "playbook":
      return cmdPlaybook(args);
    case "init":
      return cmdInit(args);
    default:
      console.error(`unknown command: ${command}`);
      console.error(HELP);
      return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 2;
  },
);
