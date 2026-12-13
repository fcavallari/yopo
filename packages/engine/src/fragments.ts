import { evaluateExpression } from "./expressions.js";
import { createSpanLocator } from "./positions.js";

export interface StaticFragment { start: number; end: number; value: string | number; }
export interface OccupiedSpan { start: number; end: number; }
interface Group extends OccupiedSpan { depth: number; }

const decoderSyntax = /\b(?:character\s+id|ASCII\s+character|string\s+id|base64|quoted\s+form\s+of)\b|\bas\s+hex\b/i;

function containsDecoderSyntax(expression: string): boolean {
  let outside = "";
  let quoted = false; let escaped = false;
  for (const char of expression) {
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
    } else if (char === '"') quoted = true;
    else outside += char;
  }
  return decoderSyntax.test(outside);
}

function parenthesizedGroups(source: string): Group[] {
  const groups: Group[] = [];
  const stack: Array<{ start: number; childDepth: number }> = [];
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0;
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    const next = source[index + 1];
    if (lineComment) { if (char === "\n") lineComment = false; continue; }
    if (blockDepth) {
      if (char === "(" && next === "*") { blockDepth++; index++; }
      else if (char === "*" && next === ")") { blockDepth--; index++; }
      continue;
    }
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    if (char === "#") { lineComment = true; continue; }
    if (char === "-" && next === "-") { lineComment = true; index++; continue; }
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    if (char === "(") stack.push({ start: index, childDepth: 0 });
    else if (char === ")" && stack.length) {
      const opened = stack.pop()!;
      const depth = opened.childDepth + 1;
      groups.push({ start: opened.start, end: index + 1, depth });
      if (stack.length) stack[stack.length - 1].childDepth = Math.max(stack[stack.length - 1].childDepth, depth);
    }
  }
  return groups.sort((left, right) => left.start - right.start || right.end - left.end);
}

export function findStaticFragments(source: string, occupied: OccupiedSpan[]): StaticFragment[] {
  const span = createSpanLocator(source);
  const fragments: StaticFragment[] = [];
  let previousEnd = 0;
  for (const group of parenthesizedGroups(source)) {
    if (group.depth > 32) continue;
    if (group.start < previousEnd || occupied.some(item => group.start < item.end && group.end > item.start)) continue;
    const expression = source.slice(group.start, group.end);
    if (!containsDecoderSyntax(expression)) continue;
    const result = evaluateExpression(expression, span(group.start, group.end));
    if (!result.resolved || result.value === undefined) continue;
    fragments.push({ ...group, value: result.value });
    previousEnd = group.end;
  }
  return fragments;
}
