import type { Indicator, SourceSpan } from "./types.js";

const spanFor = (text: string, offset: number, length: number): SourceSpan => {
  const before = text.slice(0, offset).split("\n");
  const start = { offset, line: before.length, column: before.at(-1)!.length + 1 };
  const end = { offset: offset + length, line: start.line, column: start.column + length };
  return { start, end };
};

export function extractIndicators(text: string, sourceKind: "original" | "decoded"): Indicator[] {
  const patterns: Array<[Indicator["type"], RegExp]> = [
    ["url", /https?:\/\/[^\s"']+/g],
    ["domain", /\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi],
    ["path", /(?:~\/|\/(?:tmp|Users|Library|private|var)\/)(?:[\w .-]+\/)*[\w .-]+/g],
    ["command", /\b(?:curl|wget|osascript|bash|sh|python)\b/gi],
    ["encoded-blob", /\b(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)(?=$|[^A-Za-z0-9+/])/g],
  ];
  const output: Indicator[] = [];
  for (const [type, pattern] of patterns) for (const match of text.matchAll(pattern)) {
    const value = match[0];
    output.push({ type, value, evidence: value, span: spanFor(text, match.index!, value.length), sourceKind });
  }
  return output;
}
