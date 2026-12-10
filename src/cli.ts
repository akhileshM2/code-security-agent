#!/usr/bin/env node
import { parseArgs } from "node:util";
import { resolve } from "node:path";
import { createOpenAIAnalyzer } from "./analyze.ts";
import { scan } from "./agent.ts";
import { cloneRepo, InvalidTargetError, parseGithubUrl } from "./github.ts";
import { printSummary, writeReport } from "./report.ts";

const HELP = `code-security-agent - scan a GitHub repo for risky patterns, explain them, and propose patches

Usage: code-security-agent <github-url> [options]

  <github-url>        https://github.com/<owner>/<repo>  (or .../tree/<branch>)
                      Only GitHub repositories are supported; local paths are rejected.

Options:
  --ref <name>        Branch or tag to scan (default: the repo's default branch)
  --out <dir>         Where to write report.md and patches (default: ./security-report)
  --model <name>      OpenAI model (default: $OPENAI_MODEL or gpt-4o)
  --no-llm            Scanners only: no explanations, only deterministic dependency fixes
  --skip-deps         Don't query the npm registry / OSV for dependency issues
  --fail-on <level>   Exit 1 if a finding at this severity or above exists (critical|high|medium|low)
  -h, --help          Show this help

Needs OPENAI_API_KEY (environment or a .env file in the current directory) unless --no-llm.
The repo is shallow-cloned to a temp folder (using your git credentials for private repos),
only read, and deleted afterwards. Patches are written for you to review and apply yourself.`;

const LEVELS = ["critical", "high", "medium", "low"] as const;

async function main(): Promise<number> {
  try {
    process.loadEnvFile(".env");
  } catch {
    // no .env file; fine
  }

  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      ref: { type: "string" },
      out: { type: "string", default: "security-report" },
      model: { type: "string" },
      "no-llm": { type: "boolean", default: false },
      "skip-deps": { type: "boolean", default: false },
      "fail-on": { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    console.log(HELP);
    return 0;
  }

  const failOn = values["fail-on"];
  if (failOn && !(LEVELS as readonly string[]).includes(failOn)) {
    console.error(`--fail-on must be one of: ${LEVELS.join(", ")}`);
    return 2;
  }

  if (positionals.length !== 1) {
    console.error("Expected exactly one argument: a GitHub repo URL (https://github.com/<owner>/<repo>).\n");
    console.error(HELP);
    return 2;
  }
  let target;
  try {
    target = parseGithubUrl(positionals[0]!, values.ref);
  } catch (e) {
    if (!(e instanceof InvalidTargetError)) throw e;
    console.error(e.message);
    return 2;
  }

  let analyzer = null;
  if (!values["no-llm"]) {
    const key = process.env.OPENAI_API_KEY;
    if (!key) {
      console.error("OPENAI_API_KEY is not set. Set it, or pass --no-llm to run scanners only.");
      return 2;
    }
    analyzer = createOpenAIAnalyzer(key, values.model ?? process.env.OPENAI_MODEL ?? "gpt-4o");
  }

  console.error(`Cloning ${target.owner}/${target.repo}${target.ref ? ` @ ${target.ref}` : ""}...`);
  const checkout = await cloneRepo(target);
  let result;
  try {
    result = await scan({
      root: checkout.dir,
      analyzer,
      skipDependencies: values["skip-deps"],
      log: (m) => console.error(m),
      warn: (m) => console.error(`warning: ${m}`),
    });
  } finally {
    await checkout.cleanup();
  }

  printSummary(result);
  if (result.findings.length === 0) {
    console.log("No findings.");
    return 0;
  }

  const outDir = resolve(values.out);
  await writeReport(outDir, result);
  const patched = result.findings.filter((f) => f.patch).length;
  console.log(`\n${result.findings.length} finding(s), ${patched} with a proposed patch.`);
  console.log(`Report: ${resolve(outDir, "report.md")}`);
  if (result.combinedPatch) {
    console.log(`Review, then from a clone of ${target.owner}/${target.repo}: git apply ${resolve(outDir, "combined.patch")}`);
  }

  if (failOn) {
    const limit = LEVELS.indexOf(failOn as (typeof LEVELS)[number]);
    if (result.findings.some((f) => LEVELS.indexOf(f.severity) <= limit)) return 1;
  }
  return 0;
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(err instanceof Error ? err.message : err);
    process.exit(2);
  },
);
