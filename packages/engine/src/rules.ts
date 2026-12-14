import type { Finding, ShellSink } from "./types.js";
import { createSpanLocator } from "./positions.js";
const rules: Array<{ id: string; severity: Finding["severity"]; title: string; pattern: RegExp }> = [
  { id: "shell-execution", severity: "medium", title: "Shell command execution", pattern: /\bdo\s+shell\s+script\b/i },
  { id: "credential-prompt", severity: "high", title: "Credential prompt", pattern: /display\s+dialog(?:(?!display\s+dialog)[\s\S]){0,2000}?with\s+hidden\s+answer/i },
  { id: "password-validation", severity: "high", title: "Local password validation", pattern: /\bdscl\s+\.\s+-?authonly\b/i },
  { id: "tcc-tampering", severity: "high", title: "Privacy permission (TCC) tampering", pattern: /\btccutil\s+reset\b|\bTCC\.db\b/i },
  { id: "remote-code-execution", severity: "critical", title: "Downloaded code piped to an interpreter", pattern: /\b(?:curl|wget)\b[^\n|]{0,2000}(?:\|[^\n|]{0,2000}){0,8}?\|\s*(?:sudo\s+)?(?:(?:ba|z)?sh|osascript)\b/i },
  { id: "detached-execution", severity: "medium", title: "Detached background process", pattern: /\bnohup\b[^\n&]{0,2000}(?:&(?!["'\n]|$)[^\n&]{0,2000}){0,8}?\s&(?=["'\n]|$)/im },
  { id: "blockchain-lookup", severity: "high", title: "Smart-contract lookup (possible C2 resolution)", pattern: /\beth_call\b/i },
  { id: "browser-collection", severity: "high", title: "Browser or wallet data collection", pattern: /Library\/Application Support\/(?:Google\/Chrome|Brave|Mozilla|Firefox)|(?:wallet|key4\.db|cookies\.sqlite)/i },
  { id: "persistence", severity: "medium", title: "Potential persistence location", pattern: /LaunchAgents|LaunchDaemons|Login Items/i },
  { id: "host-profiling", severity: "low", title: "Host identity collection", pattern: /\b(?:whoami|system_profiler|id\s+-u|scutil|ioreg)\b|\bIOPlatform(?:UUID|SerialNumber)\b/i },
  { id: "network-exfiltration", severity: "high", title: "Potential network exfiltration", pattern: /\b(?:curl|wget)\b(?=[\s\S]{0,120}(?:-X\s*POST|--data(?:-binary|-raw)?|--form)\b)[\s\S]{0,200}https?:\/\//i },
];

/**
 * Runs the behavior rules on each rendered shell command; every match points at that command's source span.
 * Unproven parts are masked with same-length filler, so a rule can span a ⟨…⟩ but never match the text inside one.
 */
export function detectSinkFindings(sinks: ShellSink[]): Finding[] {
  return sinks.flatMap(sink => {
    const masked = sink.parts.map(part => part.kind === "text" ? part.value : `⟨${"·".repeat(part.expression.length)}⟩`).join("");
    return rules
      .filter(rule => rule.id !== "shell-execution")
      .flatMap(rule => [...masked.matchAll(new RegExp(rule.pattern.source, `${rule.pattern.flags}g`))]
        .map(match => ({ id: rule.id, severity: rule.severity, title: rule.title, evidence: sink.command.slice(match.index, match.index + match[0].length), span: sink.span, sourceKind: "shell-sink" as const })));
  });
}

export function detectFindings(text: string, sourceKind: "original" | "decoded"): Finding[] {
  const span = createSpanLocator(text);
  return rules.flatMap(rule => [...text.matchAll(new RegExp(rule.pattern.source, `${rule.pattern.flags}g`))]
    .map(match => ({ id: rule.id, severity: rule.severity, title: rule.title, evidence: match[0], span: span(match.index, match.index + match[0].length), sourceKind })));
}
