export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SourcePosition { offset: number; line: number; column: number; }
export interface SourceSpan { start: SourcePosition; end: SourcePosition; }
export interface Diagnostic { code: string; message: string; span?: SourceSpan; }
export interface Finding { id: string; severity: Severity; title: string; evidence: string; span: SourceSpan; sourceKind: "original" | "decoded"; }
export interface Indicator { type: "url" | "domain" | "path" | "command" | "encoded-blob"; value: string; evidence: string; span: SourceSpan; sourceKind: "original" | "decoded"; }
export interface Transformation { technique: string; original: string; decoded: string; sourceSpan: SourceSpan; depth: number; }
export interface CommandCandidate { value: string; status: "possible"; execution: "unknown"; definitionSpan: SourceSpan; loopSpan: SourceSpan; sinkSpan: SourceSpan; }
export interface AnalyzeOptions { maxDepth?: number; }
export interface AnalysisResult { schemaVersion: "1.1"; source: string; reconstructedSource: string; transformations: Transformation[]; commandCandidates: CommandCandidate[]; diagnostics: Diagnostic[]; findings: Finding[]; indicators: Indicator[]; partial: boolean; }
