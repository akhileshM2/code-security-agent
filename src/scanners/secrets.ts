import type { Finding, SourceFile } from "../types.ts";

interface SecretRule {
  name: string;
  /** Group 1 (or the whole match if there is no group) is the secret value. */
  regex: RegExp;
  severity: Finding["severity"];
}

const RULES: SecretRule[] = [
  { name: "AWS access key ID", regex: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g, severity: "critical" },
  { name: "GitHub token", regex: /\b(gh[pousr]_[A-Za-z0-9]{36,})\b/g, severity: "critical" },
  { name: "OpenAI API key", regex: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b/g, severity: "critical" },
  { name: "Anthropic API key", regex: /\b(sk-ant-[A-Za-z0-9_-]{32,})\b/g, severity: "critical" },
  { name: "Stripe live key", regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{16,})\b/g, severity: "critical" },
  { name: "Slack token", regex: /\b(xox[abprs]-[A-Za-z0-9-]{10,})\b/g, severity: "high" },
  { name: "Google API key", regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g, severity: "high" },
  {
    name: "Credentials in URL",
    regex: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@"'`]+:([^\s:/@"'`]{4,})@[^\s"'`]+/gi,
    severity: "high",
  },
  {
    name: "Hardcoded credential",
    regex:
      /\b[\w.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[\w.-]*["']?\s*[:=]\s*["']([^"'\s]{8,})["']/gi,
    severity: "high",
  },
];

const PRIVATE_KEY = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;

const PLACEHOLDER =
  /^(?:\[REDACTED|your[_-]|<|\$\{|\{\{|x{4,}|\*{4,}|changeme|example|placeholder|dummy|test|todo|none|null|undefined|process\.env)/i;

function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function looksReal(rule: SecretRule, value: string): boolean {
  if (PLACEHOLDER.test(value)) return false;
  // Generic rules are noisy: require some randomness. Provider-specific ones are trusted.
  if (rule.name === "Hardcoded credential" || rule.name === "Credentials in URL") {
    return shannonEntropy(value) >= 2.5;
  }
  return true;
}

/** Replace every detected secret in `text` so it is safe to send to a third party. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const rule of RULES) {
    out = out.replace(rule.regex, (match, value: string | undefined) => {
      const secret = value ?? match;
      if (!looksReal(rule, secret)) return match;
      return match.replace(secret, `[REDACTED:${rule.name}]`);
    });
  }
  return out;
}

export function scanSecrets(files: SourceFile[]): Omit<Finding, "id">[] {
  const findings: Omit<Finding, "id">[] = [];

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (PRIVATE_KEY.test(line)) {
        findings.push({
          category: "hardcoded-secret",
          severity: "critical",
          file: file.path,
          line: i + 1,
          title: "Private key committed to the repository",
          evidence: line.trim(),
          details: "Multi-line key block: no automated patch is possible. The key must be rotated.",
        });
        return;
      }

      const seen = new Set<string>();
      for (const rule of RULES) {
        for (const m of line.matchAll(rule.regex)) {
          const secret = m[1] ?? m[0];
          if (!looksReal(rule, secret) || seen.has(secret)) continue;
          seen.add(secret);
          findings.push({
            category: "hardcoded-secret",
            severity: rule.severity,
            file: file.path,
            line: i + 1,
            title: `Hardcoded secret: ${rule.name}`,
            evidence: redactSecrets(line).trim(),
          });
        }
      }
    });
  }
  return findings;
}
