import { createTwoFilesPatch } from "diff";
import type { Edit } from "./types.ts";

const MAX_EDIT_LINES = 40;

export class InvalidEditError extends Error {}

/** Applies a line-range replacement, preserving the file's line endings. */
export function applyEdit(content: string, edit: Edit): string {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);

  if (!Number.isInteger(edit.startLine) || !Number.isInteger(edit.endLine)) {
    throw new InvalidEditError("line numbers must be integers");
  }
  if (edit.startLine < 1 || edit.endLine < edit.startLine || edit.endLine > lines.length) {
    throw new InvalidEditError(`line range ${edit.startLine}-${edit.endLine} is outside the file`);
  }
  if (edit.endLine - edit.startLine + 1 > MAX_EDIT_LINES) {
    throw new InvalidEditError(`edit replaces more than ${MAX_EDIT_LINES} lines`);
  }
  if (edit.newText.includes("[REDACTED")) {
    throw new InvalidEditError("replacement still contains a redaction placeholder");
  }

  const replacement = edit.newText.replace(/\r?\n$/, "").split(/\r?\n/);
  lines.splice(edit.startLine - 1, edit.endLine - edit.startLine + 1, ...replacement);
  return lines.join(eol);
}

/** Produces a unified diff that `git apply` / `patch -p1` accept from the repo root. */
export function makePatch(path: string, before: string, after: string): string | null {
  if (before === after) return null;
  return createTwoFilesPatch(`a/${path}`, `b/${path}`, before, after, "", "", { context: 3 });
}
