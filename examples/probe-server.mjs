#!/usr/bin/env node
/**
 * Tiny local SSE server for trying notifygate probe.
 *
 *   node examples/probe-server.mjs leak 8791
 *   node examples/probe-server.mjs fixed 8791
 *
 * leak mode broadcasts an event to every subscriber, including
 * signed-out clients. fixed mode only sends to the client whose
 * Authorization header carries the demo owner token. This is a
 * local demo fixture with fake tokens, not a real service.
 */
import { createServer } from "node:http";

const mode = process.argv[2] ?? "leak";
const port = Number(process.argv[3] ?? 8791);
if (!["leak", "fixed"].includes(mode)) {
  console.error("usage: node examples/probe-server.mjs leak|fixed [port]");
  process.exit(2);
}

const OWNER_TOKEN = "demo-owner-token";

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://127.0.0.1");
  if (url.pathname !== "/events") {
    res.writeHead(404).end();
    return;
  }
  const authorized = req.headers.authorization === `Bearer ${OWNER_TOKEN}`;
  res.writeHead(200, {
    "content-type": "text/event-stream",
    "cache-control": "no-cache",
    connection: "keep-alive",
  });
  res.write(": subscribed\n\n");
  const timer = setTimeout(() => {
    if (mode === "leak" || authorized) {
      res.write(
        `data: ${JSON.stringify({ kind: "chat-updated", conversationId: "c-123" })}\n\n`,
      );
    }
  }, 300);
  req.on("close", () => clearTimeout(timer));
});

server.listen(port, "127.0.0.1", () => {
  console.log(`demo ${mode} server on http://127.0.0.1:${port}/events`);
});
