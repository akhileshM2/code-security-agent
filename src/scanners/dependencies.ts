import type { Finding, SourceFile } from "../types.ts";
import { mapPool } from "../util.ts";

const DEP_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

interface Dep {
  name: string;
  spec: string;
  file: string;
  line: number;
  rawLine: string;
}

type Semver = [number, number, number];

function parseVersion(s: string): Semver | null {
  const m = /(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?/.exec(s);
  if (!m) return null;
  const n = (v: string | undefined) => (v && /^\d+$/.test(v) ? Number(v) : 0);
  return [n(m[1]), n(m[2]), n(m[3])];
}

/** Only plain registry specs can be checked; skip git/file/workspace/tag specs. */
function isRegistrySpec(spec: string): boolean {
  return /^[\^~<>=\s\d]/.test(spec) && /\d/.test(spec) && !spec.includes("||");
}

function extractDeps(file: SourceFile): Dep[] {
  let pkg: Record<string, unknown>;
  try {
    pkg = JSON.parse(file.content);
  } catch {
    return [];
  }
  const lines = file.content.split(/\r?\n/);
  const deps: Dep[] = [];

  for (const section of DEP_SECTIONS) {
    const block = pkg[section];
    if (!block || typeof block !== "object") continue;
    // Locate the section so identically-named deps in other sections map to the right line.
    const start = lines.findIndex((l) => l.includes(`"${section}"`));
    for (const [name, spec] of Object.entries(block as Record<string, unknown>)) {
      if (typeof spec !== "string" || !isRegistrySpec(spec)) continue;
      const idx = lines.findIndex(
        (l, i) => i > start && l.includes(`"${name}"`) && l.includes(`"${spec}"`),
      );
      if (idx === -1) continue;
      deps.push({ name, spec, file: file.path, line: idx + 1, rawLine: lines[idx]! });
    }
  }
  return deps;
}

async function getJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return (await res.json()) as T;
}

interface OsvVuln {
  id: string;
  summary?: string;
}

async function osvVulns(name: string, version: string): Promise<OsvVuln[]> {
  const res = await getJson<{ vulns?: OsvVuln[] }>("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ package: { name, ecosystem: "npm" }, version }),
  });
  return res.vulns ?? [];
}

export async function scanDependencies(
  files: SourceFile[],
  warn: (msg: string) => void,
): Promise<Omit<Finding, "id">[]> {
  const manifests = files.filter((f) => f.path === "package.json" || f.path.endsWith("/package.json"));
  const deps = manifests.flatMap(extractDeps);

  const perDep = await mapPool(deps, 8, async (dep): Promise<Omit<Finding, "id">[]> => {
    const current = parseVersion(dep.spec);
    if (!current) return [];
    const currentStr = current.join(".");

    let latest: string | undefined;
    try {
      latest = (await getJson<{ version: string }>(
        `https://registry.npmjs.org/${dep.name.replace("/", "%2F")}/latest`,
      )).version;
    } catch (e) {
      warn(`registry lookup failed for ${dep.name}: ${(e as Error).message}`);
    }

    const prefix = /^[\^~]/.exec(dep.spec)?.[0] ?? "^";
    const autoFix = latest
      ? {
          startLine: dep.line,
          endLine: dep.line,
          newText: dep.rawLine.replace(`"${dep.spec}"`, `"${prefix}${latest}"`),
        }
      : undefined;
    const base = { file: dep.file, line: dep.line, evidence: dep.rawLine.trim() };
    const out: Omit<Finding, "id">[] = [];

    try {
      const vulns = await osvVulns(dep.name, currentStr);
      if (vulns.length > 0) {
        const ids = vulns.slice(0, 5).map((v) => `${v.id}${v.summary ? ` (${v.summary})` : ""}`);
        out.push({
          ...base,
          category: "vulnerable-dependency",
          severity: "high",
          title: `${dep.name}@${currentStr} has ${vulns.length} known vulnerabilit${vulns.length === 1 ? "y" : "ies"}`,
          details:
            `Advisories: ${ids.join("; ")}. Latest version is ${latest ?? "unknown"}; ` +
            `the bump may include breaking changes and the lockfile must be regenerated.`,
          ...(autoFix && { autoFix }),
        });
      }
    } catch (e) {
      warn(`OSV lookup failed for ${dep.name}: ${(e as Error).message}`);
    }

    const latestV = latest ? parseVersion(latest) : null;
    if (latestV && latestV[0] > current[0] && out.length === 0) {
      out.push({
        ...base,
        category: "outdated-dependency",
        severity: latestV[0] - current[0] >= 2 ? "medium" : "low",
        title: `${dep.name} is ${latestV[0] - current[0]} major version(s) behind (${currentStr} -> ${latest})`,
        details: "A major bump may include breaking changes; review the changelog and run tests.",
        ...(autoFix && { autoFix }),
      });
    }
    return out;
  });

  return perDep.flat();
}
