import type { CheckResult, Finding, Verdict } from "./spec.js";
import type { ProbeResult } from "./probe.js";
import { RULES } from "./rules.js";

export const VERSION = "0.1.0";

export function renderCheck(result: CheckResult, source: string): string {
  const lines: string[] = [];
  lines.push(`notifygate check: ${source} (${result.topicCount} topic(s))`);
  for (const finding of result.findings) {
    lines.push(`[${finding.severity}] ${finding.rule} (${finding.topic})`);
    lines.push(`  ${finding.message}`);
    lines.push(`  fix: ${finding.fix}`);
  }
  for (const finding of result.suppressed) {
    lines.push(
      `[allowed] ${finding.rule} (${finding.topic}) suppressed by a valid allowlist entry`,
    );
  }
  if (result.findings.length === 0) {
    lines.push("no findings: every topic matches its declared access");
  }
  lines.push(`verdict: ${result.verdict}`);
  lines.push(
    "limits: check is only as good as the spec. Probe the live endpoint to prove the owner still receives events and nobody else does.",
  );
  return lines.join("\n");
}

export function renderProbe(result: ProbeResult): string {
  const lines: string[] = [];
  lines.push(
    `notifygate probe: topic "${result.topic}", ${result.waitSeconds}s window, 3 clients`,
  );
  for (const client of result.clients) {
    const note = client.error ? `, error: ${client.error}` : "";
    lines.push(
      `  ${client.role}: HTTP ${client.status}, ${client.events} event(s)${note}`,
    );
  }
  for (const finding of result.findings) {
    lines.push(`[${finding.severity}] ${finding.rule} (${finding.topic})`);
    lines.push(`  ${finding.message}`);
    lines.push(`  fix: ${finding.fix}`);
  }
  if (result.findings.length === 0) {
    lines.push("only the owner client received events");
  }
  lines.push(`verdict: ${result.verdict}`);
  return lines.join("\n");
}

export function renderSummary(
  title: string,
  verdict: Verdict,
  findings: Finding[],
): string {
  const lines: string[] = [];
  lines.push(`## notifygate: ${verdict}`);
  lines.push("");
  lines.push(title);
  lines.push("");
  if (findings.length === 0) {
    lines.push("No findings.");
  } else {
    lines.push("| Severity | Rule | Topic | Finding |");
    lines.push("| --- | --- | --- | --- |");
    for (const finding of findings) {
      const message = finding.message.replace(/\|/g, "\\|");
      lines.push(
        `| ${finding.severity} | ${finding.rule} | ${finding.topic} | ${message} |`,
      );
    }
  }
  lines.push("");
  return lines.join("\n");
}

export function renderSarif(findings: Finding[], artifactUri: string): string {
  const ruleIds = [...new Set(findings.map((f) => f.rule))];
  const rules = ruleIds.map((id) => {
    const info = RULES.find((r) => r.id === id);
    return {
      id,
      name: id,
      shortDescription: { text: info?.title ?? id },
      fullDescription: { text: info?.why ?? id },
      help: { text: info?.fix ?? "See the notifygate playbook." },
    };
  });
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "notifygate",
            version: VERSION,
            informationUri: "https://github.com/techdevfun/notifygate",
            rules,
          },
        },
        results: findings.map((finding) => ({
          ruleId: finding.rule,
          level: finding.severity === "LEAK" ? "error" : "warning",
          message: { text: finding.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
              },
            },
          ],
          properties: { topic: finding.topic, severity: finding.severity },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
