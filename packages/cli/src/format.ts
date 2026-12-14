import type { AnalysisResult, TargetField } from "@yopo/engine";
export const renderJson = (result: AnalysisResult): string => JSON.stringify(result, null, 2) + "\n";
const block = (value: string): string => {
  let longest = 3;
  for (const match of value.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = "`".repeat(longest + 1);
  return `${fence}\n${value}\n${fence}`;
};
const fieldLines = (name: string, field: TargetField): string[] => {
  const lines = [`${name} — ${field.status} · line ${field.span.start.line}, column ${field.span.start.column}`];
  if (field.status === "proven") lines.push("Proven value:", block(field.value));
  else {
    lines.push(field.status === "symbolic" ? "Symbolic expression (unresolved):" : "Unknown expression:", block(field.expression));
    if (field.status === "symbolic") for (const fragment of field.fragments) {
      lines.push(`Proven fragment · line ${fragment.span.start.line}, column ${fragment.span.start.column}:`, block(fragment.value));
    }
  }
  return lines;
};
export function renderMarkdown(result: AnalysisResult): string {
  const lines = ["# Yopo analysis report", "", `Schema: \`${result.schemaVersion}\``, `Status: ${result.partial ? "partial" : "complete"}`];
  if (result.shellSinks.length) {
    lines.push("", "## Shell commands", "Commands in source order; execution unknown. ⟨…⟩ marks a part Yopo could not prove.");
    for (const sink of result.shellSinks) {
      lines.push(`- Line ${sink.span.start.line}, column ${sink.span.start.column} · ${sink.status}${sink.truncated ? " · truncated" : ""}`, block(sink.command));
    }
  }
  lines.push("", "## Reconstructed source", block(result.reconstructedSource));
  if (result.diagnostics.length) {
    lines.push("", "## Analysis limits");
    for (const diagnostic of result.diagnostics) {
      const location = diagnostic.span ? ` (line ${diagnostic.span.start.line})` : "";
      lines.push(`- **${diagnostic.code}**${location}:\n${block(diagnostic.message)}`);
    }
  }
  if (result.commandCandidates.length) {
    lines.push("", "## Possible shell command candidates", "These commands are possible only; execution is unknown. Yopo never executes the sample.");
    for (const [index, candidate] of result.commandCandidates.entries()) {
      const { start, end } = candidate.definitionSpan;
      const excerptEnd = Math.min(end.offset, start.offset + 160);
      const originalMember = result.source.slice(start.offset, excerptEnd) + (excerptEnd < end.offset ? "…" : "");
      lines.push("", `### Candidate ${index + 1} — possible`,
        `Definition: line ${start.line}, column ${start.column}; loop: line ${candidate.loopSpan.start.line}, column ${candidate.loopSpan.start.column}; shell argument: line ${candidate.sinkSpan.start.line}, column ${candidate.sinkSpan.start.column}`,
        "Possible value:", block(candidate.value), "Original member:", block(originalMember));
    }
  }
  if (result.targetManifests.length) {
    lines.push("", "## Source-observed target manifests", "Rows are observed in source order; execution unknown. A symbolic or unknown path is an unresolved dynamic path, not a complete IOC.");
    for (const [manifestIndex, manifest] of result.targetManifests.entries()) {
      lines.push("", `### Manifest ${manifestIndex + 1} — source observed · execution unknown${manifest.interrupted ? " · interrupted prefix" : ""}`,
        `Accumulator:`, block(manifest.accumulator),
        `Initializer: line ${manifest.initializerSpan.start.line}, column ${manifest.initializerSpan.start.column}`);
      for (const [rowIndex, row] of manifest.rows.entries()) {
        lines.push("", `#### Row ${rowIndex + 1} · append line ${row.appendSpan.start.line}, column ${row.appendSpan.start.column}`,
          ...fieldLines("Label", row.label), ...fieldLines("Path", row.path));
      }
    }
  }
  lines.push("", "## Findings");
  for (const finding of result.findings) lines.push(`- **${finding.severity}** ${finding.title}:\n${block(finding.evidence)}`);
  lines.push("", "## Indicators");
  for (const indicator of result.indicators) lines.push(`- ${indicator.type}:\n${block(indicator.value)}`);
  return lines.join("\n") + "\n";
}
