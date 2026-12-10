import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative, extname, sep } from "node:path";
import type { SourceFile } from "./types.ts";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "coverage",
  ".next",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
  ".security-patches",
]);

const SKIP_FILES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
]);

const SKIP_EXT = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip", ".gz",
  ".tar", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".exe", ".dll",
  ".so", ".class", ".jar", ".min.js", ".map",
]);

const MAX_FILE_BYTES = 1_000_000;

export async function collectFiles(root: string): Promise<SourceFile[]> {
  const out: SourceFile[] = [];

  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(full);
        continue;
      }
      if (!entry.isFile() || SKIP_FILES.has(entry.name)) continue;
      if (SKIP_EXT.has(extname(entry.name).toLowerCase())) continue;
      if ((await stat(full)).size > MAX_FILE_BYTES) continue;

      const buf = await readFile(full);
      if (buf.includes(0)) continue; // binary
      out.push({
        path: relative(root, full).split(sep).join("/"),
        content: buf.toString("utf8"),
      });
    }
  }

  await walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}
