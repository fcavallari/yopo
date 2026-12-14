import type { Indicator } from "./types.js";
import { createSpanLocator } from "./positions.js";

export function extractIndicators(text: string, sourceKind: "original" | "decoded"): Indicator[] {
  const span = createSpanLocator(text);
  const patterns: Array<[Indicator["type"], RegExp]> = [
    ["url", /https?:\/\/[^\s"']+/g],
    ["domain", /\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi],
    ["path", /(?:~\/|\/(?:tmp|Users|Library|private|var)\/)(?:[\w .-]+\/)*[\w .-]+/g],
    ["command", /\b(?:curl|wget|osascript|bash|sh|python)\b/gi],
    ["crypto-address", /\b0x[a-fA-F0-9]{40}\b/g],
    ["encoded-blob", /\b(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)(?=$|[^A-Za-z0-9+/])/g],
  ];
  const output: Indicator[] = [];
  for (const [type, pattern] of patterns) for (const match of text.matchAll(pattern)) {
    const value = match[0];
    output.push({ type, value, evidence: value, span: span(match.index!, match.index! + value.length), sourceKind });
  }
  return output;
}
