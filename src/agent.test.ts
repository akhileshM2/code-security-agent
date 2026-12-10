import { test } from "node:test";
import assert from "node:assert/strict";
import { scanSecrets, redactSecrets } from "./scanners/secrets.ts";
import { scanQueries } from "./scanners/queries.ts";
import { applyEdit, InvalidEditError, makePatch } from "./patch.ts";
import { scan } from "./agent.ts";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Analyzer } from "./analyze.ts";

const file = (path: string, content: string) => ({ path, content });
const AWS = "AKIA" + "IOSFODNN7REALKEY"; // split so this file doesn't trip scanners

test("secrets: detects provider keys and redacts evidence", () => {
  const f = scanSecrets([file("a.ts", `const k = "${AWS}";`)]);
  assert.equal(f.length, 1);
  assert.equal(f[0]!.severity, "critical");
  assert.ok(!f[0]!.evidence.includes(AWS));
  assert.ok(f[0]!.evidence.includes("[REDACTED:AWS access key ID]"));
});

test("secrets: generic password assignment found once, placeholders ignored", () => {
  const f = scanSecrets([
    file("a.py", `password = "Xk9#mQ2$vLp8zR"\npassword = "your_password_here"\napi_key = process.env.KEY`),
  ]);
  assert.equal(f.length, 1);
  assert.equal(f[0]!.line, 1);
});

test("secrets: redactSecrets strips values from surrounding context", () => {
  assert.ok(!redactSecrets(`x = "${AWS}"`).includes(AWS));
});

test("queries: flags SQL concatenation but not parameterised queries", () => {
  const f = scanQueries([
    file("db.ts", [
      'db.query("SELECT * FROM u WHERE id = " + id);',
      "db.query(`SELECT * FROM u WHERE id = ${id}`);",
      'db.query("SELECT * FROM u WHERE id = $1", [id]);',
      '// db.query("a" + b);',
    ].join("\n")),
  ]);
  assert.deepEqual(f.map((x) => x.line), [1, 2]);
});

test("queries: python rules only apply to .py files", () => {
  const code = 'cur.execute(f"SELECT * FROM t WHERE id={i}")';
  assert.equal(scanQueries([file("a.py", code)]).length, 1);
  assert.equal(scanQueries([file("a.txt", code)]).length, 0);
});

test("patch: applyEdit replaces lines, keeps CRLF, rejects bad ranges and placeholders", () => {
  const src = "a\r\nb\r\nc";
  assert.equal(applyEdit(src, { startLine: 2, endLine: 2, newText: "B1\nB2" }), "a\r\nB1\r\nB2\r\nc");
  assert.throws(() => applyEdit(src, { startLine: 2, endLine: 9, newText: "x" }), InvalidEditError);
  assert.throws(() => applyEdit(src, { startLine: 1, endLine: 1, newText: "[REDACTED:x]" }), InvalidEditError);
});

test("patch: makePatch emits a git-style diff", () => {
  const p = makePatch("src/a.ts", "a\nb\n", "a\nc\n")!;
  assert.match(p, /^--- a\/src\/a\.ts/m);
  assert.match(p, /^\+\+\+ b\/src\/a\.ts/m);
  assert.match(p, /^-b$/m);
  assert.match(p, /^\+c$/m);
  assert.equal(makePatch("x", "same", "same"), null);
});

test("agent: end to end with a fake analyzer, never sends secrets, drops bad fixes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "csa-"));
  await writeFile(
    join(dir, "app.js"),
    [`const key = "${AWS}";`, "db.query('SELECT 1 WHERE id=' + id);", "eval(input);"].join("\n"),
  );

  const prompts: string[] = [];
  const analyzer: Analyzer = {
    async analyze(finding, f) {
      prompts.push(f.content);
      const fixes: Record<number, { startLine: number; endLine: number; newText: string }> = {
        1: { startLine: 1, endLine: 1, newText: "const key = process.env.API_KEY;" },
        2: { startLine: 2, endLine: 2, newText: "db.query('SELECT 1 WHERE id=$1', [id]);" },
        3: { startLine: 3, endLine: 99, newText: "bad" }, // out of range -> discarded
      };
      return {
        explanation: "e",
        risk: "r",
        falsePositive: false,
        fix: fixes[finding.line] ?? null,
        fixNotes: "",
      };
    },
  };

  const warnings: string[] = [];
  const result = await scan({ root: dir, analyzer, skipDependencies: true, warn: (m) => warnings.push(m) });

  assert.equal(result.findings.length, 3);
  assert.equal(result.findings.filter((f) => f.patch).length, 2);
  assert.equal(warnings.length, 1);
  assert.ok(result.combinedPatch!.includes("process.env.API_KEY"));
  assert.ok(result.combinedPatch!.includes("$1"));
  assert.ok(result.findings.every((f) => !f.evidence.includes(AWS)));
});
