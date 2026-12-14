import type { AnalysisResult } from "@yopo/engine";
export const renderJson = (result: AnalysisResult): string => JSON.stringify(result, null, 2) + "\n";
const block = (value: string): string => {
  let longest = 3;
  for (const match of value.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = "`".repeat(longest + 1);
  return `${fence}\n${value}\n${fence}`;
};
export function renderMarkdown(result: AnalysisResult): string {
  const lines = ["# Yopo analysis report", "", `Schema: \`${result.schemaVersion}\``, `Status: ${result.partial ? "partial" : "complete"}`, "", "## Reconstructed source", block(result.reconstructedSource)];
  if (result.diagnostics.length) {
    lines.push("", "## Analysis limits");
    for (const diagnostic of result.diagnostics) {
      const location = diagnostic.span ? ` (line ${diagnostic.span.start.line})` : "";
      lines.push(`- **${diagnostic.code}**${location}:\n${block(diagnostic.message)}`);
    }
  }
  lines.push("", "## Findings");
  for (const finding of result.findings) lines.push(`- **${finding.severity}** ${finding.title}:\n${block(finding.evidence)}`);
  lines.push("", "## Indicators");
  for (const indicator of result.indicators) lines.push(`- ${indicator.type}:\n${block(indicator.value)}`);
  return lines.join("\n") + "\n";
}
