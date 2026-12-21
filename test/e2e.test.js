import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const EXAMPLES = new URL("../examples/", import.meta.url).pathname;

function run(args, env = {}) {
  return spawnSync("node", [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

test("check leak example exits 1 and names the rules", () => {
  const res = run(["check", join(EXAMPLES, "leak.spec.json")]);
  assert.equal(res.status, 1);
  assert.match(res.stdout, /verdict: LEAK/);
  assert.match(res.stdout, /public-owner-per-user/);
  assert.match(res.stdout, /content-field-in-path/);
  assert.match(res.stdout, /signed-out-subscribe-private/);
});

test("check clean example exits 0 (public stock topic not flagged)", () => {
  const res = run(["check", join(EXAMPLES, "clean.spec.json")]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /verdict: CLEAR/);
});

test("check review example exits 2", () => {
  const res = run(["check", join(EXAMPLES, "review.spec.json")]);
  assert.equal(res.status, 2);
  assert.match(res.stdout, /verdict: REVIEW/);
});

test("--fail-on leak lets REVIEW pass, --fail-on never always passes", () => {
  const review = join(EXAMPLES, "review.spec.json");
  const leak = join(EXAMPLES, "leak.spec.json");
  assert.equal(run(["check", review, "--fail-on", "leak"]).status, 0);
  assert.equal(run(["check", leak, "--fail-on", "leak"]).status, 1);
  assert.equal(run(["check", leak, "--fail-on", "never"]).status, 0);
  assert.equal(run(["check", leak, "--fail-on", "bogus"]).status, 2);
});

test("--json emits verdict and findings", () => {
  const res = run(["check", join(EXAMPLES, "leak.spec.json"), "--json"]);
  assert.equal(res.status, 1);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.verdict, "LEAK");
  assert.ok(parsed.findings.length >= 5);
});

test("--sarif writes a SARIF file with error level for LEAK", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const sarifPath = join(dir, "out.sarif");
  const res = run([
    "check",
    join(EXAMPLES, "leak.spec.json"),
    "--sarif",
    sarifPath,
    "--fail-on",
    "never",
  ]);
  assert.equal(res.status, 0);
  const sarif = JSON.parse(readFileSync(sarifPath, "utf8"));
  assert.equal(sarif.version, "2.1.0");
  const results = sarif.runs[0].results;
  assert.ok(results.some((r) => r.level === "error"));
  assert.ok(results.every((r) => r.ruleId && r.message.text));
});

test("--summary writes markdown with the verdict", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const summaryPath = join(dir, "summary.md");
  const res = run([
    "check",
    join(EXAMPLES, "clean.spec.json"),
    "--summary",
    summaryPath,
  ]);
  assert.equal(res.status, 0);
  assert.match(readFileSync(summaryPath, "utf8"), /notifygate: CLEAR/);
});

test("explain lists rules and details one rule", () => {
  const list = run(["explain"]);
  assert.equal(list.status, 0);
  assert.match(list.stdout, /public-owner-per-user/);
  const one = run(["explain", "missing-owner-proof"]);
  assert.equal(one.status, 0);
  assert.match(one.stdout, /dead feed/);
  assert.equal(run(["explain", "nope"]).status, 2);
});

test("playbook prints first-hour steps", () => {
  const res = run(["playbook", join(EXAMPLES, "leak.spec.json")]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /first hour/);
  assert.match(res.stdout, /verdict LEAK/);
});

test("init writes a spec that checks as REVIEW until proof is recorded", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const path = join(dir, "notifygate.spec.json");
  assert.equal(run(["init", path]).status, 0);
  assert.equal(run(["init", path]).status, 2);
  assert.equal(run(["init", path, "--force"]).status, 0);
  const check = run(["check", path]);
  assert.equal(check.status, 2);
  assert.match(check.stdout, /missing-owner-proof/);
});

test("diff against a clean baseline reports new findings", () => {
  const res = run([
    "diff",
    join(EXAMPLES, "leak.spec.json"),
    "--baseline",
    join(EXAMPLES, "clean.spec.json"),
  ]);
  assert.equal(res.status, 1);
  assert.match(res.stdout, /\[new LEAK\]/);
});

test("diff against itself is CLEAR", () => {
  const clean = join(EXAMPLES, "clean.spec.json");
  const res = run(["diff", clean, "--baseline", clean]);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /no new findings/);
});

test("diff accepts a previous --json report as baseline", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const baseline = join(dir, "baseline.json");
  const report = run(["check", join(EXAMPLES, "leak.spec.json"), "--json"]);
  writeFileSync(baseline, report.stdout);
  const res = run([
    "diff",
    join(EXAMPLES, "leak.spec.json"),
    "--baseline",
    baseline,
  ]);
  assert.equal(res.status, 0);
});

test("missing spec file and unknown command exit 2", () => {
  assert.equal(run(["check", "/nonexistent/spec.json"]).status, 2);
  assert.equal(run(["frobnicate"]).status, 2);
  assert.equal(run(["--version"]).stdout.trim(), "0.1.0");
});

test("local probe snippets set both demo tokens in both READMEs", () => {
  const root = new URL("../", import.meta.url).pathname;
  for (const file of ["README.md", "examples/README.md"]) {
    const text = readFileSync(join(root, file), "utf8");
    assert.ok(
      text.includes("NG_OWNER_TOKEN=demo-owner-token"),
      `${file} sets NG_OWNER_TOKEN`,
    );
    assert.ok(
      text.includes("NG_OTHER_TOKEN=demo-other-token"),
      `${file} sets NG_OTHER_TOKEN`,
    );
  }
});

test("empty topics and visibility typo exit 2 with a clear error", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const emptyPath = join(dir, "empty.spec.json");
  writeFileSync(emptyPath, JSON.stringify({ topics: [] }));
  const empty = run(["check", emptyPath]);
  assert.equal(empty.status, 2);
  assert.match(empty.stderr, /at least one topic/);
  const typoPath = join(dir, "typo.spec.json");
  writeFileSync(
    typoPath,
    JSON.stringify({
      topics: [
        {
          name: "chat-updates",
          path: "users/{id}/notes",
          owner: "public",
          visibility: "peruser",
          subscribers: ["owner"],
          payloadFields: ["id"],
          authRequired: true,
          proof: { ownerReceives: true },
        },
      ],
    }),
  );
  const typo = run(["check", typoPath]);
  assert.equal(typo.status, 2);
  assert.match(typo.stderr, /visibility must be one of/);
});

test("mistyped subscribers/payloadFields exit 2 with a spec error", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const base = {
    name: "chat-updates",
    path: "users/{userId}/notes",
    owner: "account",
    visibility: "per-user",
    subscribers: ["owner"],
    payloadFields: ["id"],
    authRequired: true,
    proof: { ownerReceives: true },
  };
  for (const [topic, pattern] of [
    [{ ...base, subscribers: "everyone" }, /subscribers must be an array/],
    [{ ...base, payloadFields: "title" }, /payloadFields must be an array/],
    [{ ...base, payloadFields: ["id", 42] }, /must be a string/],
  ]) {
    const path = join(dir, "spec.json");
    writeFileSync(path, JSON.stringify({ topics: [topic] }));
    const res = run(["check", path]);
    assert.equal(res.status, 2, pattern.source);
    assert.match(res.stderr, pattern);
  }
});

test("defaultTopicAccess with trailing space still reviews as allow", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const path = join(dir, "spec.json");
  writeFileSync(
    path,
    JSON.stringify({
      defaultTopicAccess: "allow ",
      topics: [
        {
          name: "chat-updates",
          path: "users/{userId}/notes",
          owner: "account",
          visibility: "per-user",
          subscribers: ["owner"],
          payloadFields: ["id"],
          authRequired: true,
          proof: { ownerReceives: true },
        },
      ],
    }),
  );
  const res = run(["check", path]);
  assert.equal(res.status, 2);
  assert.match(res.stdout, /verdict: REVIEW/);
  assert.match(res.stdout, /default-allow-new-topics/);
});

test("mistyped or missing path exits 2 with a spec error", () => {
  const dir = mkdtempSync(join(tmpdir(), "notifygate-"));
  const base = {
    name: "chat-updates",
    path: "users/{userId}/notes",
    owner: "account",
    visibility: "per-user",
    subscribers: ["owner"],
    payloadFields: ["id"],
    authRequired: true,
    proof: { ownerReceives: true },
  };
  const noPath = { ...base };
  delete noPath.path;
  for (const topic of [
    { ...base, path: 123 },
    noPath,
    { ...noPath, visibility: "public", owner: "public" },
  ]) {
    const path = join(dir, "spec.json");
    writeFileSync(path, JSON.stringify({ topics: [topic] }));
    const res = run(["check", path]);
    assert.equal(res.status, 2, JSON.stringify(topic));
    assert.match(res.stderr, /path must be a non-empty string/);
  }
});
