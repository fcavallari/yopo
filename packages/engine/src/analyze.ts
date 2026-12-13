import type { AnalysisResult, AnalyzeOptions } from "./types.js";
import { transformSource } from "./transform.js";
import { extractIndicators } from "./indicators.js";
import { detectFindings } from "./rules.js";

export function analyzeSource(source: string, options: AnalyzeOptions = {}): AnalysisResult {
  const transformed = transformSource(source, options.maxDepth);
  const decoded = transformed.text;
  const changed = decoded !== source;
  return { schemaVersion: "1.0", source, reconstructedSource: decoded, transformations: transformed.transformations, diagnostics: transformed.diagnostics, findings: [...detectFindings(source, "original"), ...(changed ? detectFindings(decoded, "decoded") : [])], indicators: [...extractIndicators(source, "original"), ...(changed ? extractIndicators(decoded, "decoded") : [])], partial: transformed.partial };
}

export type { AnalysisResult, AnalyzeOptions, Diagnostic, Finding, Indicator, SourceSpan, Transformation } from "./types.js";
