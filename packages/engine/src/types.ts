export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SourcePosition { offset: number; line: number; column: number; }
export interface SourceSpan { start: SourcePosition; end: SourcePosition; }
export interface Diagnostic { code: string; message: string; span?: SourceSpan; }
/** `shell-sink`: matched in a rendered `do shell script` command; the span is that command's argument in the source. */
export interface Finding { id: string; severity: Severity; title: string; evidence: string; span: SourceSpan; sourceKind: "original" | "decoded" | "shell-sink"; }
export interface Indicator { type: "url" | "domain" | "path" | "command" | "crypto-address" | "encoded-blob"; value: string; evidence: string; span: SourceSpan; sourceKind: "original" | "decoded"; }
export interface Transformation { technique: string; original: string; decoded: string; sourceSpan: SourceSpan; depth: number; }
export interface CommandCandidate { value: string; status: "possible"; execution: "unknown"; definitionSpan: SourceSpan; loopSpan: SourceSpan; sinkSpan: SourceSpan; }
export interface TargetTextFragment { value: string; span: SourceSpan; }
export type TargetField = { expression: string; span: SourceSpan } & (
  | { status: "proven"; value: string; fragments?: never }
  | { status: "symbolic"; value?: never; fragments: TargetTextFragment[] }
  | { status: "unknown"; value?: never; fragments?: never }
);
export interface TargetManifestRow { appendSpan: SourceSpan; label: TargetField; path: TargetField; }
export interface TargetManifest { accumulator: string; status: "observed"; execution: "unknown"; initializerSpan: SourceSpan; interrupted: boolean; rows: TargetManifestRow[]; }
export type ShellSinkPart = { kind: "text"; value: string } | { kind: "dynamic"; expression: string };
export interface ShellSink { span: SourceSpan; status: "proven" | "symbolic" | "unknown"; execution: "unknown"; command: string; parts: ShellSinkPart[]; truncated: boolean; }
export interface AnalyzeOptions { maxDepth?: number; }
export interface AnalysisResult { schemaVersion: "1.3"; source: string; reconstructedSource: string; transformations: Transformation[]; commandCandidates: CommandCandidate[]; targetManifests: TargetManifest[]; shellSinks: ShellSink[]; diagnostics: Diagnostic[]; findings: Finding[]; indicators: Indicator[]; partial: boolean; }
