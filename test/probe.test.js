import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const OWNER_TOKEN = "test-owner-token-aaa111";
const OTHER_TOKEN = "test-other-token-bbb222";

/**
 * Local SSE fixture. Modes:
 * - leak: every subscriber gets an event, signed-out included.
 * - fixed: only the owner token gets an event.
 * - silent: nobody gets an event (dead feed shape).
 */
function startServer(mode) {
  const server = createServer((req, res) => {
    const authorized = req.headers.authorization === `Bearer ${OWNER_TOKEN}`;
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache",
    });
    res.write(": subscribed\n\n");
    const timer = setTimeout(() => {
      if (mode === "leak" || (mode === "fixed" && authorized)) {
        res.write('data: {"kind":"chat-updated"}\n\n');
      }
    }, 150);
    req.on("close", () => clearTimeout(timer));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function runProbe(port, extraArgs = []) {
  return new Promise((resolve) => {
    const child = spawn(
      "node",
      [
        CLI,
        "probe",
        "--url",
        `http://127.0.0.1:${port}/events`,
        "--topic",
        "chat-updates",
        "--owner-token-env",
        "NG_OWNER_TOKEN",
        "--other-token-env",
        "NG_OTHER_TOKEN",
        "--wait",
        "1",
        ...extraArgs,
      ],
      {
        env: {
          ...process.env,
          NG_OWNER_TOKEN: OWNER_TOKEN,
          NG_OTHER_TOKEN: OTHER_TOKEN,
        },
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

let leak;
let fixed;
let silent;

before(async () => {
  leak = await startServer("leak");
  fixed = await startServer("fixed");
  silent = await startServer("silent");
});

after(() => {
  leak.server.close();
  fixed.server.close();
  silent.server.close();
});

test("probe against leak server exits 1, non-owners received events", async () => {
  const res = await runProbe(leak.port);
  assert.equal(res.status, 1);
  assert.match(res.stdout, /verdict: LEAK/);
  assert.match(res.stdout, /signed-out: HTTP 200, 1 event/);
  assert.match(res.stdout, /other: HTTP 200, 1 event/);
  assert.match(res.stderr, /only probe systems you own/);
});

test("probe against fixed server exits 0, only owner received", async () => {
  const res = await runProbe(fixed.port);
  assert.equal(res.status, 0);
  assert.match(res.stdout, /verdict: CLEAR/);
  assert.match(res.stdout, /owner: HTTP 200, 1 event/);
  assert.match(res.stdout, /signed-out: HTTP 200, 0 event/);
});

test("probe where owner receives nothing is REVIEW exit 2", async () => {
  const res = await runProbe(silent.port);
  assert.equal(res.status, 2);
  assert.match(res.stdout, /verdict: REVIEW/);
  assert.match(res.stdout, /probe-owner-received-nothing/);
});

test("probe never prints tokens", async () => {
  for (const fixture of [leak, fixed, silent]) {
    const res = await runProbe(fixture.port, ["--json"]);
    assert.ok(!res.stdout.includes(OWNER_TOKEN), "owner token in stdout");
    assert.ok(!res.stdout.includes(OTHER_TOKEN), "other token in stdout");
    assert.ok(!res.stderr.includes(OWNER_TOKEN), "owner token in stderr");
    assert.ok(!res.stderr.includes(OTHER_TOKEN), "other token in stderr");
  }
});

test("probe --json reports per-client counts", async () => {
  const res = await runProbe(fixed.port, ["--json"]);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.verdict, "CLEAR");
  assert.equal(parsed.clients.length, 3);
  assert.equal(parsed.clients.find((c) => c.role === "owner").events, 1);
});

test("probe with empty token env exits 2 without probing", async () => {
  const res = await new Promise((resolve) => {
    const child = spawn(
      "node",
      [
        CLI,
        "probe",
        "--url",
        `http://127.0.0.1:${fixed.port}/events`,
        "--topic",
        "chat-updates",
        "--owner-token-env",
        "NG_MISSING_TOKEN",
        "--other-token-env",
        "NG_OTHER_TOKEN",
      ],
      { env: { ...process.env, NG_OTHER_TOKEN: OTHER_TOKEN } },
    );
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (status) => resolve({ status, stderr }));
  });
  assert.equal(res.status, 2);
  assert.match(res.stderr, /NG_MISSING_TOKEN is empty/);
});

/**
 * Topic-aware SSE fixture: the private topic leaks to every client,
 * the public topic only reaches the owner. Records every request
 * URL so tests can prove which topic was actually subscribed.
 */
function startTopicServer() {
  const seen = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    seen.push(url);
    const authorized = req.headers.authorization === `Bearer ${OWNER_TOKEN}`;
    const topic = url.searchParams.get("topic");
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-cache",
    });
    res.write(": subscribed\n\n");
    const timer = setTimeout(() => {
      if (topic === "private-topic" || authorized) {
        res.write('data: {"kind":"chat-updated"}\n\n');
      }
    }, 150);
    req.on("close", () => clearTimeout(timer));
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port, seen });
    });
  });
}

function runProbeUrl(url, topic) {
  return new Promise((resolve) => {
    const child = spawn(
      "node",
      [
        CLI,
        "probe",
        "--url",
        url,
        "--topic",
        topic,
        "--owner-token-env",
        "NG_OWNER_TOKEN",
        "--other-token-env",
        "NG_OTHER_TOKEN",
        "--wait",
        "1",
      ],
      {
        env: {
          ...process.env,
          NG_OWNER_TOKEN: OWNER_TOKEN,
          NG_OTHER_TOKEN: OTHER_TOKEN,
        },
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("probe --topic wins over a topic already in the URL", async () => {
  const fixture = await startTopicServer();
  try {
    const res = await runProbeUrl(
      `http://127.0.0.1:${fixture.port}/events?topic=public-topic`,
      "private-topic",
    );
    // The private topic leaks to all three clients; probing the
    // public topic from the URL instead would have said CLEAR.
    assert.equal(res.status, 1);
    assert.match(res.stdout, /verdict: LEAK/);
    assert.match(res.stdout, /topic "private-topic"/);
    assert.equal(fixture.seen.length, 3);
    for (const url of fixture.seen) {
      assert.deepEqual(url.searchParams.getAll("topic"), ["private-topic"]);
    }
  } finally {
    fixture.server.close();
  }
});

test("probe --topic replaces duplicate topic params, keeps others", async () => {
  const fixture = await startTopicServer();
  try {
    const res = await runProbeUrl(
      `http://127.0.0.1:${fixture.port}/events?topic=public-topic&foo=bar&topic=other-public`,
      "private-topic",
    );
    assert.equal(res.status, 1);
    assert.match(res.stdout, /topic "private-topic"/);
    assert.equal(fixture.seen.length, 3);
    for (const url of fixture.seen) {
      assert.deepEqual(url.searchParams.getAll("topic"), ["private-topic"]);
      assert.equal(url.searchParams.get("foo"), "bar");
    }
  } finally {
    fixture.server.close();
  }
});

test("probe --topic public wins over a private topic in the URL", async () => {
  const fixture = await startTopicServer();
  try {
    const res = await runProbeUrl(
      `http://127.0.0.1:${fixture.port}/events?topic=private-topic`,
      "public-topic",
    );
    assert.equal(res.status, 0);
    assert.match(res.stdout, /verdict: CLEAR/);
    assert.match(res.stdout, /topic "public-topic"/);
    assert.equal(fixture.seen.length, 3);
    for (const url of fixture.seen) {
      assert.deepEqual(url.searchParams.getAll("topic"), ["public-topic"]);
    }
  } finally {
    fixture.server.close();
  }
});
