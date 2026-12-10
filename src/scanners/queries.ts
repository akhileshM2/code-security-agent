import { extname } from "node:path";
import type { Category, Finding, Severity, SourceFile } from "../types.ts";

interface Rule {
  category: Category;
  severity: Severity;
  title: string;
  regex: RegExp;
  exts: string[];
}

const JS = [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"];
const PY = [".py"];

const RULES: Rule[] = [
  {
    category: "sql-injection",
    severity: "high",
    title: "SQL query built with string concatenation or interpolation",
    // query("..." + x), query(`... ${x}`), .raw / .execute variants
    regex: /\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[A-Za-z_$][\w$]*\s*\+\s*["'])/,
    exts: JS,
  },
  {
    category: "sql-injection",
    severity: "high",
    title: "SQL query built with f-string, % formatting or .format()",
    regex: /\.execute(?:many)?\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\.format\())/,
    exts: PY,
  },
  {
    category: "command-injection",
    severity: "high",
    title: "Shell command built from dynamic input",
    regex: /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)/,
    exts: JS,
  },
  {
    category: "command-injection",
    severity: "high",
    title: "Shell execution with dynamic input or shell=True",
    regex: /\bos\.system\s*\(\s*(?:f["']|["'][^"']*["']\s*[%+])|\bsubprocess\.\w+\([^)]*shell\s*=\s*True/,
    exts: PY,
  },
  {
    category: "code-injection",
    severity: "high",
    title: "Dynamic code evaluation",
    regex: /\beval\s*\(|\bnew\s+Function\s*\(/,
    exts: JS,
  },
  {
    category: "code-injection",
    severity: "high",
    title: "Dynamic code evaluation or unsafe deserialization",
    regex: /\b(?:eval|exec)\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)/,
    exts: PY,
  },
  {
    category: "xss",
    severity: "medium",
    title: "Unsanitised HTML sink (innerHTML / dangerouslySetInnerHTML / document.write)",
    regex: /\.innerHTML\s*=(?!=)|\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\(/,
    exts: JS,
  },
  {
    category: "weak-crypto",
    severity: "medium",
    title: "Weak hash algorithm (MD5/SHA-1)",
    regex: /createHash\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\(/i,
    exts: [...JS, ...PY],
  },
  {
    category: "insecure-transport",
    severity: "high",
    title: "TLS certificate verification disabled",
    regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|verify\s*=\s*False/,
    exts: [...JS, ...PY],
  },
];

const COMMENT = /^\s*(?:\/\/|#|\*|\/\*)/;

export function scanQueries(files: SourceFile[]): Omit<Finding, "id">[] {
  const findings: Omit<Finding, "id">[] = [];

  for (const file of files) {
    const ext = extname(file.path).toLowerCase();
    const rules = RULES.filter((r) => r.exts.includes(ext));
    if (rules.length === 0) continue;

    file.content.split(/\r?\n/).forEach((line, i) => {
      if (COMMENT.test(line)) return;
      for (const rule of rules) {
        if (!rule.regex.test(line)) continue;
        findings.push({
          category: rule.category,
          severity: rule.severity,
          file: file.path,
          line: i + 1,
          title: rule.title,
          evidence: line.trim().slice(0, 300),
        });
        break; // one finding per line
      }
    });
  }
  return findings;
}
