import { collectFiles } from "./files.ts";
import { redactSecrets, scanSecrets } from "./scanners/secrets.ts";
import { scanQueries } from "./scanners/queries.ts";
import { scanDependencies } from "./scanners/dependencies.ts";
import { applyEdit, InvalidEditError, makePatch } from "./patch.ts";
import { mapPool } from "./util.ts";
import type { Analyzer } from "./analyze.ts";
import type { AnalyzedFinding, Edit, Finding, Severity, SourceFile } from "./types.ts";

const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export interface ScanOptions {
  root: string;
  /** null = scanners only (no LLM explanations or generated fixes). */
  analyzer: Analyzer | null;
  skipDependencies?: boolean;
  log?: (msg: string) => void;
  warn?: (msg: string) => void;
}

export interface ScanResult {
  filesScanned: number;
  findings: AnalyzedFinding[];
  /** One patch with every non-overlapping fix, or null if there are none. */
  combinedPatch: string | null;
}

export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const log = opts.log ?? (() => {});
  const warn = opts.warn ?? (() => {});

  const files = await collectFiles(opts.root);
  const byPath = new Map(files.map((f) => [f.path, f]));
  log(`Scanning ${files.length} files...`);

  const raw = [
    ...scanSecrets(files),
    ...scanQueries(files),
    ...(opts.skipDependencies ? [] : await scanDependencies(files, warn)),
  ];

  const findings: Finding[] = raw
    .sort(
      (a, b) =>
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
        a.file.localeCompare(b.file) ||
        a.line - b.line,
    )
    .map((f, i) => ({ ...f, id: `F${String(i + 1).padStart(3, "0")}`, evidence: redactSecrets(f.evidence) }));

  log(`${findings.length} finding(s). ${opts.analyzer ? "Asking the model to explain and fix..." : ""}`);

  const analyzed = await mapPool(findings, 4, async (finding): Promise<AnalyzedFinding> => {
    const file = byPath.get(finding.file)!;
    let analysis: AnalyzedFinding["analysis"] = null;
    if (opts.analyzer) {
      try {
        analysis = await opts.analyzer.analyze(finding, file);
      } catch (e) {
        warn(`analysis failed for ${finding.id}: ${(e as Error).message}`);
      }
    }

    const fix = fixFor(finding, analysis);
    let patch: string | null = null;
    if (fix) {
      try {
        patch = makePatch(finding.file, file.content, applyEdit(file.content, fix));
      } catch (e) {
        if (!(e instanceof InvalidEditError)) throw e;
        warn(`discarded fix for ${finding.id}: ${e.message}`);
      }
    }
    return { ...finding, analysis, patch };
  });

  return {
    filesScanned: files.length,
    findings: analyzed,
    combinedPatch: buildCombinedPatch(analyzed, byPath, warn),
  };
}

function fixFor(finding: Finding, analysis: AnalyzedFinding["analysis"]): Edit | null {
  if (finding.autoFix) return finding.autoFix;
  if (analysis && !analysis.falsePositive) return analysis.fix;
  return null;
}

function buildCombinedPatch(
  findings: AnalyzedFinding[],
  byPath: Map<string, SourceFile>,
  warn: (msg: string) => void,
): string | null {
  const edits = new Map<string, { id: string; edit: Edit }[]>();
  for (const f of findings) {
    const edit = fixFor(f, f.analysis);
    if (!edit || !f.patch) continue; // skip fixes that were already rejected
    edits.set(f.file, [...(edits.get(f.file) ?? []), { id: f.id, edit }]);
  }

  const patches: string[] = [];
  for (const [path, list] of edits) {
    const original = byPath.get(path)!.content;
    let content = original;
    let lastStart = Infinity;
    // Apply bottom-up so earlier line numbers stay valid; drop overlapping edits.
    for (const { id, edit } of list.sort((a, b) => b.edit.startLine - a.edit.startLine)) {
      if (edit.endLine >= lastStart) {
        warn(`${id} overlaps another fix in ${path}; left out of combined.patch`);
        continue;
      }
      content = applyEdit(content, edit);
      lastStart = edit.startLine;
    }
    const patch = makePatch(path, original, content);
    if (patch) patches.push(patch);
  }
  return patches.length > 0 ? patches.join("\n") : null;
}
