export type Severity = "critical" | "high" | "medium" | "low";

export type Category =
  | "hardcoded-secret"
  | "sql-injection"
  | "command-injection"
  | "code-injection"
  | "xss"
  | "weak-crypto"
  | "insecure-transport"
  | "vulnerable-dependency"
  | "outdated-dependency";

/** A line-range replacement inside a single file (1-based, inclusive). */
export interface Edit {
  startLine: number;
  endLine: number;
  newText: string;
}

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  /** Path relative to the scan root, using forward slashes. */
  file: string;
  line: number;
  title: string;
  /** The offending source line. Secrets are already redacted. */
  evidence: string;
  /** Deterministic fix (e.g. a version bump). When set, the LLM is not asked for one. */
  autoFix?: Edit;
  /** Extra facts the scanner knows, passed to the LLM as context. */
  details?: string;
}

export interface Analysis {
  explanation: string;
  risk: string;
  falsePositive: boolean;
  fix: Edit | null;
  fixNotes: string;
}

export interface AnalyzedFinding extends Finding {
  analysis: Analysis | null;
  /** Unified diff, or null if no safe fix was produced. */
  patch: string | null;
}

export interface SourceFile {
  path: string;
  content: string;
}
