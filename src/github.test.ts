import { test } from "node:test";
import assert from "node:assert/strict";
import { InvalidTargetError, parseGithubUrl } from "./github.ts";

test("github: accepts repo URLs and rebuilds a canonical clone URL", () => {
  for (const input of [
    "https://github.com/octocat/Hello-World",
    "https://github.com/octocat/Hello-World.git",
    "https://github.com/octocat/Hello-World/",
  ]) {
    const t = parseGithubUrl(input);
    assert.equal(t.cloneUrl, "https://github.com/octocat/Hello-World.git");
    assert.equal(t.ref, undefined);
  }
});

test("github: reads the ref from /tree/ URLs, --ref overrides", () => {
  assert.equal(parseGithubUrl("https://github.com/o/r/tree/feature/x").ref, "feature/x");
  assert.equal(parseGithubUrl("https://github.com/o/r/tree/main", "v1.0").ref, "v1.0");
});

test("github: rejects everything that is not a github.com https repo URL", () => {
  for (const input of [
    ".",
    "C:\\Users\\me\\repo",
    "/home/me/repo",
    "file:///etc",
    "owner/repo",
    "http://github.com/o/r",
    "git@github.com:o/r.git",
    "ssh://git@github.com/o/r",
    "https://gitlab.com/o/r",
    "https://github.com.evil.com/o/r",
    "https://evil.com/github.com/o/r",
    "https://user:pw@github.com/o/r",
    "https://github.com:8443/o/r",
    "https://github.com/o",
    "https://github.com/o/r/blob/main/a.ts",
  ]) {
    assert.throws(() => parseGithubUrl(input), InvalidTargetError, input);
  }
});

test("github: rejects option-like or traversal refs", () => {
  for (const ref of ["--upload-pack=x", "-b", "a/../b", "a b", "a;b"]) {
    assert.throws(() => parseGithubUrl("https://github.com/o/r", ref), InvalidTargetError, ref);
  }
});
