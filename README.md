# code-security-agent

Scans a **GitHub repository** for risky patterns, explains each finding with OpenAI, and proposes a fix as a patch you review and apply yourself. It only accepts `https://github.com/<owner>/<repo>` URLs: local paths and other hosts are rejected. It never modifies the repo.

## What it looks for

| Category | How |
| --- | --- |
| Hardcoded secrets | Provider-specific key patterns, credentials in URLs, entropy-filtered `password=`/`api_key=` assignments, private keys |
| Unsafe code | SQL built by concatenation/interpolation, shell commands from dynamic input, `eval`, `innerHTML`/`dangerouslySetInnerHTML`, MD5/SHA-1, disabled TLS verification (JS/TS and Python) |
| Dependencies | `package.json` checked against [OSV](https://osv.dev) for known vulnerabilities and the npm registry for versions a major behind |

## How it works

1. **Scanners** (deterministic regex/heuristics) find candidates.
2. **OpenAI** gets a numbered excerpt of each finding and returns, as structured JSON: an explanation, the risk, a false-positive verdict, and a replacement for the flagged lines.
3. **The tool builds the diff itself** from that replacement (the model never writes raw diff text), validates the line range, and emits a unified diff. Invalid fixes are discarded.
4. Dependency bumps are deterministic (no model-written fix).

Secrets are redacted before anything is sent to OpenAI, including on neighbouring lines. Excerpts are treated as untrusted input in the prompt.

## Usage

```sh
npm install
cp .env.example .env        # add OPENAI_API_KEY
npm run scan -- https://github.com/owner/repo
npm run scan -- https://github.com/owner/repo/tree/some-branch
# or: npm run build && node dist/cli.js https://github.com/owner/repo
```

The repo is shallow-cloned (`git` must be installed) into a temp folder, only read (nothing is installed or executed, symlinks are not followed), and deleted afterwards. Private repos work if your local git already has access; it never prompts for credentials.

Options: `--ref <branch|tag>`, `--out <dir>` (default `./security-report`), `--model <name>`, `--no-llm` (scanners + dependency fixes only, no key needed), `--skip-deps` (don't query npm/OSV), `--fail-on <severity>` (exit 1 for CI).

Output in the report directory:

- `report.md`: every finding with explanation, risk and diff
- `report.json`: same, machine-readable
- `patches/F001.patch`: one patch per finding
- `combined.patch`: all non-overlapping fixes

Review, then from a clone of the repo: `git apply --check combined.patch && git apply combined.patch`.

## Limits

- Pattern-based, so expect false positives (the model flags some) and misses (no data-flow analysis).
- A secret patch only moves the value to an env var. The secret is still in git history and must be rotated.
- Dependency bumps jump to latest and can be breaking. Regenerate the lockfile and run your tests.
- Only `package.json` is checked for dependencies; the OpenAI step was not exercised against the live API in development (tests use a fake analyzer).

## Development

```sh
npm test          # node:test, no network or API key needed
npm run typecheck
```

Node 22.18+ runs the TypeScript directly (`node src/cli.ts`).
