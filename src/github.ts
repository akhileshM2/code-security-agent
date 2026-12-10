import { execFile } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

export interface GithubTarget {
  owner: string;
  repo: string;
  /** Branch or tag, if one was given. */
  ref?: string;
  /** Canonical clone URL, rebuilt from the parsed parts (never the raw input). */
  cloneUrl: string;
}

const NAME = /^[A-Za-z0-9_.-]+$/;
const REF = /^[A-Za-z0-9._/-]+$/;

export class InvalidTargetError extends Error {}

/**
 * Accepts only `https://github.com/<owner>/<repo>` (optionally `.git` or `/tree/<ref>`).
 * Local paths, other hosts, other schemes, ports and embedded credentials are rejected.
 */
export function parseGithubUrl(input: string, refOverride?: string): GithubTarget {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new InvalidTargetError(
      `"${input}" is not a GitHub URL. Expected https://github.com/<owner>/<repo>`,
    );
  }
  if (url.protocol !== "https:" || url.hostname !== "github.com" || url.port || url.username || url.password) {
    throw new InvalidTargetError("Only https://github.com/<owner>/<repo> URLs are supported.");
  }

  const [owner, rawRepo, kind, ...rest] = url.pathname.split("/").filter(Boolean);
  const repo = rawRepo?.replace(/\.git$/, "");
  if (!owner || !repo || !NAME.test(owner) || !NAME.test(repo)) {
    throw new InvalidTargetError("URL must look like https://github.com/<owner>/<repo>");
  }

  let ref = refOverride;
  if (ref === undefined && kind === "tree" && rest.length > 0) ref = rest.join("/");
  else if (kind !== undefined && kind !== "tree") {
    throw new InvalidTargetError("Only the repository root or a /tree/<branch> URL is supported.");
  }
  if (ref !== undefined && (!REF.test(ref) || ref.startsWith("-") || ref.includes(".."))) {
    throw new InvalidTargetError(`Invalid branch or tag name: "${ref}"`);
  }

  return {
    owner,
    repo,
    ...(ref !== undefined && { ref }),
    cloneUrl: `https://github.com/${owner}/${repo}.git`,
  };
}

export interface Checkout {
  dir: string;
  cleanup: () => Promise<void>;
}

/**
 * Shallow-clones into a fresh temp directory. The checkout is only ever read: nothing in it
 * is installed, built or executed, and symlinks are not materialised.
 */
export async function cloneRepo(target: GithubTarget): Promise<Checkout> {
  const parent = await mkdtemp(join(tmpdir(), "csa-clone-"));
  const dir = join(parent, target.repo);
  const cleanup = () => rm(parent, { recursive: true, force: true, maxRetries: 3 });

  const args = [
    "-c", "core.symlinks=false",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "clone", "--depth", "1", "--no-tags", "--single-branch", "--quiet",
    ...(target.ref ? ["--branch", target.ref] : []),
    "--", target.cloneUrl, dir,
  ];

  try {
    await run("git", args, {
      timeout: 180_000,
      // Fail instead of hanging on a credentials prompt (private repo without access).
      env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
    });
  } catch (e) {
    await cleanup();
    const err = e as NodeJS.ErrnoException & { stderr?: string };
    if (err.code === "ENOENT") throw new Error("git is not installed or not on PATH.");
    const detail = (err.stderr ?? err.message).trim().split("\n").slice(-2).join(" ");
    throw new Error(
      `Could not clone ${target.owner}/${target.repo}${target.ref ? ` @ ${target.ref}` : ""}: ${detail}. ` +
        "Check the URL and branch, and that you have access if the repo is private.",
    );
  }
  return { dir, cleanup };
}
