import type { Finding, Verdict } from "./spec.js";
import { verdictOf } from "./spec.js";

export interface ProbeClientResult {
  role: "owner" | "other" | "signed-out";
  status: number;
  events: number;
  error: string;
}

export interface ProbeResult {
  verdict: Verdict;
  findings: Finding[];
  clients: ProbeClientResult[];
  topic: string;
  waitSeconds: number;
}

export interface ProbeOptions {
  url: string;
  topic: string;
  ownerToken: string;
  otherToken: string;
  waitSeconds: number;
}

export const PROBE_WARNING =
  "warning: only probe systems you own or are authorized to test. " +
  "notifygate subscribes read-only to one topic; it never publishes.";

/** Replace every occurrence of each secret with a fixed marker. */
export function redact(text: string, secrets: string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (secret) out = out.split(secret).join("[redacted]");
  }
  return out;
}

/**
 * The --topic flag always wins. URLSearchParams.set replaces every
 * existing topic parameter (including duplicates) with the single
 * requested topic, so a URL that already carries ?topic=public can
 * never make the probe silently subscribe to the public topic while
 * reporting a verdict for --topic private. Other query parameters
 * are preserved. The topic reported in the result is therefore the
 * topic actually probed.
 */
function topicUrl(base: string, topic: string): string {
  const url = new URL(base);
  url.searchParams.set("topic", topic);
  return url.toString();
}

async function subscribe(
  role: ProbeClientResult["role"],
  url: string,
  token: string,
  waitMs: number,
  secrets: string[],
): Promise<ProbeClientResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), waitMs);
  let status = 0;
  let events = 0;
  let error = "";
  try {
    const headers: Record<string, string> = {
      accept: "text/event-stream",
      "cache-control": "no-cache",
    };
    if (token) headers.authorization = `Bearer ${token}`;
    const response = await fetch(url, {
      method: "GET",
      headers,
      signal: controller.signal,
      redirect: "manual",
    });
    status = response.status;
    if (response.body && status >= 200 && status < 300) {
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let newline = buffer.indexOf("\n");
        while (newline >= 0) {
          const line = buffer.slice(0, newline).trim();
          buffer = buffer.slice(newline + 1);
          if (line.startsWith("data:")) events += 1;
          newline = buffer.indexOf("\n");
        }
      }
    } else if (response.body) {
      await response.body.cancel().catch(() => undefined);
    }
  } catch (err) {
    const name = err instanceof Error ? err.name : "";
    if (name !== "AbortError") {
      error = redact(err instanceof Error ? err.message : String(err), secrets);
    }
  } finally {
    clearTimeout(timer);
  }
  return { role, status, events, error };
}

/**
 * Three clients subscribe to the same topic at the same time:
 * the owner, a different account, and a signed-out client.
 * A non-owner receiving an event is a LEAK. The owner receiving
 * nothing is REVIEW, because silence also matches a dead feed or
 * an event that simply had not happened yet.
 */
export async function probe(options: ProbeOptions): Promise<ProbeResult> {
  const url = topicUrl(options.url, options.topic);
  const waitMs = Math.round(options.waitSeconds * 1000);
  const secrets = [options.ownerToken, options.otherToken];
  const clients = await Promise.all([
    subscribe("owner", url, options.ownerToken, waitMs, secrets),
    subscribe("other", url, options.otherToken, waitMs, secrets),
    subscribe("signed-out", url, "", waitMs, secrets),
  ]);

  const findings: Finding[] = [];
  const owner = clients[0] as ProbeClientResult;
  for (const client of clients.slice(1)) {
    if (client.events > 0) {
      findings.push({
        rule: "probe-non-owner-received",
        severity: "LEAK",
        topic: options.topic,
        message: `${client.role} client received ${client.events} event(s) on topic "${options.topic}" (HTTP ${client.status}); subscribers who do not own this topic can read its events`,
        fix: "authorize the subscribing account against the topic owner at the subscribe endpoint, then probe again",
      });
    }
  }
  if (findings.length === 0 && owner.events === 0) {
    findings.push({
      rule: "probe-owner-received-nothing",
      severity: "REVIEW",
      topic: options.topic,
      message: `owner client received no event in ${options.waitSeconds}s (HTTP ${owner.status}); the fix is not proven, because silence also matches a dead feed or an event that had not happened yet`,
      fix: "trigger a real event for the owner during the probe window, or raise --wait, then probe again",
    });
  }

  return {
    verdict: verdictOf(findings),
    findings,
    clients,
    topic: options.topic,
    waitSeconds: options.waitSeconds,
  };
}
