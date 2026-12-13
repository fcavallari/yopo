import type { Finding, SourceSpan } from "./types.js";

const makeSpan = (text: string, offset: number, length: number): SourceSpan => {
  const locate = (at: number) => { const lines = text.slice(0, at).split("\n"); return { offset: at, line: lines.length, column: lines.at(-1)!.length + 1 }; };
  return { start: locate(offset), end: locate(offset + length) };
};
const rules: Array<{ id: string; severity: Finding["severity"]; title: string; pattern: RegExp }> = [
  { id: "shell-execution", severity: "medium", title: "Shell command execution", pattern: /\bdo\s+shell\s+script\b/i },
  { id: "credential-prompt", severity: "high", title: "Credential prompt", pattern: /display\s+dialog[\s\S]{0,200}with\s+hidden\s+answer/i },
  { id: "browser-collection", severity: "high", title: "Browser or wallet data collection", pattern: /Library\/Application Support\/(?:Google\/Chrome|Brave|Mozilla|Firefox)|(?:wallet|key4\.db|cookies\.sqlite)/i },
  { id: "persistence", severity: "medium", title: "Potential persistence location", pattern: /LaunchAgents|LaunchDaemons|Login Items/i },
  { id: "host-profiling", severity: "low", title: "Host identity collection", pattern: /\b(?:whoami|system_profiler|id\s+-u|scutil)\b/i },
  { id: "network-exfiltration", severity: "high", title: "Potential network exfiltration", pattern: /\b(?:curl|wget)\b(?=[\s\S]{0,120}\b(?:-X\s*POST|--data(?:-binary|-raw)?|--form)\b)[\s\S]{0,200}https?:\/\//i },
];

export function detectFindings(text: string, sourceKind: "original" | "decoded"): Finding[] {
  return rules.flatMap(rule => [...text.matchAll(new RegExp(rule.pattern.source, `${rule.pattern.flags}g`))]
    .map(match => ({ id: rule.id, severity: rule.severity, title: rule.title, evidence: match[0], span: makeSpan(text, match.index, match[0].length), sourceKind })));
}
