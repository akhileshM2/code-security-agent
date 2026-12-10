import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { AnalyzedFinding } from "./types.ts";
import type { ScanResult } from "./agent.ts";

export function renderMarkdown(result: ScanResult): string {
  const counts = new Map<string, number>();
  for (const f of result.findings) counts.set(f.severity, (counts.get(f.severity) ?? 0) + 1);
  const summary = (["critical", "high", "medium", "low"] as const)
    .filter((s) => counts.has(s))
    .map((s) => `${counts.get(s)} ${s}`)
    .join(", ");

  const out = [
    "# Security scan report",
    "",
    `${result.filesScanned} files scanned, ${result.findings.length} finding(s)${summary ? `: ${summary}` : ""}.`,
    "",
    "Patches are proposals only. Review each one, then apply from the repo root with `git apply <file>`.",
    "",
  ];

  for (const f of result.findings) {
    out.push(`## ${f.id} [${f.severity.toUpperCase()}] ${f.title}`, "");
    out.push(`\`${f.file}:${f.line}\` (${f.category})`, "", "```", f.evidence, "```", "");
    if (f.details) out.push(`> ${f.details}`, "");
    if (f.analysis) {
      if (f.analysis.falsePositive) out.push("**Likely false positive.**", "");
      out.push(f.analysis.explanation, "", `**Risk:** ${f.analysis.risk}`, "");
      if (f.analysis.fixNotes) out.push(`**Fix:** ${f.analysis.fixNotes}`, "");
    }
    out.push(f.patch ? "```diff\n" + f.patch.trimEnd() + "\n```" : "_No automated patch for this finding._", "");
  }
  return out.join("\n");
}

export async function writeReport(dir: string, result: ScanResult): Promise<string[]> {
  await mkdir(join(dir, "patches"), { recursive: true });
  const written: string[] = [];
  const write = async (name: string, data: string) => {
    await writeFile(join(dir, name), data);
    written.push(join(dir, name));
  };

  await write("report.md", renderMarkdown(result));
  await write("report.json", JSON.stringify(result.findings, null, 2));
  for (const f of result.findings) {
    if (f.patch) await write(join("patches", `${f.id}.patch`), f.patch);
  }
  if (result.combinedPatch) await write("combined.patch", result.combinedPatch);
  return written;
}

const COLORS: Record<AnalyzedFinding["severity"], string> = {
  critical: "\x1b[1;31m",
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
};

export function printSummary(result: ScanResult): void {
  const tty = process.stdout.isTTY;
  for (const f of result.findings) {
    const tag = `[${f.severity.toUpperCase()}]`.padEnd(10);
    console.log(`${f.id} ${tty ? COLORS[f.severity] + tag + "\x1b[0m" : tag} ${f.file}:${f.line}  ${f.title}`);
    if (f.analysis?.falsePositive) console.log("       (model: likely false positive)");
  }
}
