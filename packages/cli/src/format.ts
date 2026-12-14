import type { AnalysisResult, Finding, TargetField } from "@yopo/engine";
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
  const findingGroups = groupBy(result.findings, finding => finding.id)
    .sort((a, b) => SEVERITY_RANK[a[0].severity] - SEVERITY_RANK[b[0].severity] || firstLine(a) - firstLine(b));
  for (const group of findingGroups) {
    lines.push("", `### ${group[0].severity} · ${group[0].title}`);
    for (const row of placeRows(group.map(finding => ({ kind: finding.sourceKind, line: finding.span.start.line, text: finding.evidence })))) {
      lines.push(`- ${placeLabel(row)}`, block(row.text));
    }
  }
  lines.push("", "## Indicators");
  const indicatorGroups = groupBy(result.indicators, indicator => `${indicator.type}\u0000${indicator.value}`).sort((a, b) => firstLine(a) - firstLine(b));
  for (const group of indicatorGroups) {
    const places = placeRows(group.map(indicator => ({ kind: indicator.sourceKind, line: indicator.span.start.line, text: "" })));
    lines.push(`- ${group[0].type} · ${places.map(placeLabel).join("; ")}`, block(group[0].value));
  }
  return lines.join("\n") + "\n";
}

type SourceKind = Finding["sourceKind"];
const SOURCE_LABEL: Record<SourceKind, string> = { original: "Original", decoded: "Reconstructed", "shell-sink": "Shell command" };
const SOURCE_RANK: Record<SourceKind, number> = { original: 0, decoded: 1, "shell-sink": 2 };
const SEVERITY_RANK: Record<Finding["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const lineList = (lines: number[]): string => `${lines.length > 1 ? "lines" : "line"} ${lines.join(", ")}`;
const firstLine = (items: Array<{ span: { start: { line: number } } }>): number => items.reduce((least, item) => Math.min(least, item.span.start.line), Infinity);

function groupBy<T>(items: T[], key: (item: T) => string): T[][] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const group = groups.get(key(item));
    if (group) group.push(item); else groups.set(key(item), [item]);
  }
  return [...groups.values()];
}

/**
 * One row per source and text, with its lines; exact repeats collapse, and sources with the same text on the
 * same lines share a row. Rows run by first line, then original → reconstructed → shell command.
 */
function placeRows(occurrences: Array<{ kind: SourceKind; line: number; text: string }>): Array<{ kinds: SourceKind[]; text: string; lines: number[] }> {
  const bySource = new Map<string, { kind: SourceKind; text: string; lines: Set<number> }>();
  for (const occurrence of occurrences) {
    const key = JSON.stringify([occurrence.kind, occurrence.text]);
    const row = bySource.get(key) ?? { kind: occurrence.kind, text: occurrence.text, lines: new Set<number>() };
    row.lines.add(occurrence.line);
    bySource.set(key, row);
  }
  const merged = new Map<string, { kinds: SourceKind[]; text: string; lines: number[] }>();
  for (const row of bySource.values()) {
    const lines = [...row.lines].sort((a, b) => a - b);
    const key = JSON.stringify([row.text, lines]);
    const existing = merged.get(key);
    if (existing) existing.kinds.push(row.kind); else merged.set(key, { kinds: [row.kind], text: row.text, lines });
  }
  const rows = [...merged.values()];
  for (const row of rows) row.kinds.sort((a, b) => SOURCE_RANK[a] - SOURCE_RANK[b]);
  return rows.sort((a, b) => a.lines[0] - b.lines[0] || SOURCE_RANK[a.kinds[0]] - SOURCE_RANK[b.kinds[0]]);
}

const placeLabel = (row: { kinds: SourceKind[]; lines: number[] }): string => `${row.kinds.map(kind => SOURCE_LABEL[kind]).join(", ")} · ${lineList(row.lines)}`;
