import { evaluateExpression, evaluateStaticList, staticListItemValue } from "./expressions.js";
import type { StaticListValue } from "./expressions.js";
import { findStaticFragments } from "./fragments.js";
import { createSpanLocator } from "./positions.js";
import type { CommandCandidate, Diagnostic, TargetManifest, Transformation } from "./types.js";
import { extractTargetManifests } from "./target-manifests.js";

export interface TransformResult { text: string; transformations: Transformation[]; commandCandidates: CommandCandidate[]; targetManifests: TargetManifest[]; diagnostics: Diagnostic[]; partial: boolean; }
const maxExpandedChars = 500_000;
const maxTotalExpandedChars = 2_000_000;
const maxKnownLists = 256;
class ExpansionLimit extends Error {}

function shellModifier(expression: string): { start: number; end: number } | undefined {
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0; let previousNonWhitespace = "";
  for (let index = 0; index < expression.length; index++) {
    const char = expression[index]; const next = expression[index + 1];
    const preceding = previousNonWhitespace;
    if (!/\s/.test(char)) previousNonWhitespace = char;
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
    if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; continue; }
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    if ((char === "w" || char === "W") && /\s/.test(expression[index - 1] ?? "")) {
      if (/[&,(]/.test(preceding)) continue;
      const match = /^(?:with(?:out)?\s+administrator\s+privileges|with(?:out)?\s+altering\s+line\s+endings|user\s+name|password)\b/i.exec(expression.slice(index, index + 80));
      if (match) return { start: index, end: index + match[0].length };
    } else if ((char === "u" || char === "U" || char === "p" || char === "P") && /\s/.test(expression[index - 1] ?? "")) {
      if (/[&,(]/.test(preceding) || /\b(?:of|as)\s+$/i.test(expression.slice(Math.max(0, index - 12), index))) continue;
      const match = /^(?:user\s+name|password)\b/i.exec(expression.slice(index, index + 80));
      if (match) return { start: index, end: index + match[0].length };
    }
  }
  return undefined;
}

export function stripShellTrivia(argument: string): string {
  let text = ""; let quoted = false; let escaped = false;
  for (let index = 0; index < argument.length; index++) {
    const char = argument[index];
    if (quoted) {
      text += char;
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
    } else if (char === '"') { quoted = true; text += char; }
    else if (char === "(" && argument[index + 1] === "*") {
      let depth = 1; index += 2;
      while (index < argument.length && depth > 0) {
        if (argument[index] === "(" && argument[index + 1] === "*") { depth++; index += 2; }
        else if (argument[index] === "*" && argument[index + 1] === ")") { depth--; index += 2; }
        else index++;
      }
      if (depth > 0) { text += "(*"; break; }
      text += " "; index--;
    }
    else if (char === "#" || (char === "-" && argument[index + 1] === "-")) {
      while (index < argument.length && argument[index] !== "\n") index++;
      text += "\n";
    } else if (char === "¬" && /^[\t ]*\r?\n/.test(argument.slice(index + 1))) {
      const continuation = /^[\t ]*\r?\n/.exec(argument.slice(index + 1))![0];
      index += continuation.length;
    } else text += char;
  }
  const modifier = shellModifier(text);
  if (modifier) return text.slice(0, modifier.start).trimEnd();
  return text;
}

function quote(value: string | number): string { return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, "\\\"")}"`; }
function syntaxKeyword(expression: string, token: string, at: number): boolean {
  const before = expression.slice(0, at);
  const after = expression.slice(at + token.length);
  if (token === "base64") return /^\s*$/.test(before) && /^\s+(?:"|[A-Za-z_]\w*\b)/.test(after);
  if (token === "character") return /^\s*(?:ascii\s+)?$/i.test(before) && /^\s+id\b/i.test(after);
  if (token === "ascii") return /^\s*$/.test(before) && /^\s+character\s+id\b/i.test(after);
  if (token === "string") return /^\s*$/.test(before) && /^\s+id\b/i.test(after);
  if (token === "quoted") return /^\s*$/.test(before) && /^\s+form\s+of\b/i.test(after);
  if (token === "form") return /\bquoted\s+$/i.test(before) && /^\s+of\b/i.test(after);
  if (token === "of") return /\bquoted\s+form\s+$/i.test(before);
  if (token === "id") return /\b(?:character|string)\s+$/i.test(before);
  if (token === "as") return /^\s*"[^"\n]*"\s+$/i.test(before) && /^\s+hex\s*$/i.test(after);
  if (token === "hex") return /\bas\s+$/i.test(before);
  return false;
}

interface IndexedReference { start: number; end: number; value?: string | number; depth: number; }

function indexedReferences(expression: string, lists: Map<string, StaticListValue>): IndexedReference[] {
  if (expression.length > maxExpandedChars) throw new ExpansionLimit();
  const references: IndexedReference[] = [];
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0;
  const headPattern = /item\s+([^\s]+)\s+of\s+/iy;
  const namePattern = /[A-Za-z_]\w*/y;
  for (let index = 0; index < expression.length; index++) {
    const char = expression[index]; const next = expression[index + 1];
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
    if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; continue; }
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    if (expression.slice(index, index + 4).toLowerCase() !== "item" || /[A-Za-z_\d]/.test(expression[index - 1] ?? "") || /[A-Za-z_\d]/.test(expression[index + 4] ?? "")) continue;
    headPattern.lastIndex = index;
    const head = headPattern.exec(expression);
    if (!head) continue;
    const operandStart = index + head[0].length;
    let end = operandStart;
    let list: StaticListValue | undefined;
    if (expression[operandStart] === "{" || expression[operandStart] === "(") {
      const delimiter = expression[operandStart];
      const closing = delimiter === "{" ? "}" : ")";
      let depth = 0; let inString = false; let stringEscape = false;
      let complete = false;
      for (; end < expression.length; end++) {
        const current = expression[end];
        if (inString) {
          if (current === '"' && !stringEscape) inString = false;
          stringEscape = current === "\\" && !stringEscape;
          if (current !== "\\") stringEscape = false;
        } else if (current === '"') inString = true;
        else if (current === delimiter) depth++;
        else if (current === closing && --depth === 0) { end++; complete = true; break; }
      }
      if (complete && delimiter === "{") list = evaluateStaticList(expression.slice(operandStart, end));
    } else {
      namePattern.lastIndex = operandStart;
      const name = namePattern.exec(expression);
      if (name) { end += name[0].length; list = lists.get(name[0].toLowerCase()); }
    }
    if (/^\s*(?:of\b|[.(['])/i.test(expression.slice(end, end + 12))) list = undefined;
    // Reserve the range even when the index or list is unknown, so syntax
    // words cannot be mistaken for scalar variables.
    references.push({ start: index, end, value: list ? staticListItemValue(list, head[1]) : undefined, depth: 1 });
    index = Math.max(index, end - 1);
  }
  return references;
}

function referencesKnownList(expression: string, lists: Map<string, StaticListValue>, indexed: IndexedReference[]): boolean {
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0; let indexedCursor = 0;
  const namePattern = /[A-Za-z_]\w*/y;
  for (let index = 0; index < expression.length; index++) {
    const item = indexed[indexedCursor];
    if (item && index === item.start) { index = item.end - 1; indexedCursor++; continue; }
    const char = expression[index]; const next = expression[index + 1];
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
    if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; continue; }
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    if (/[A-Za-z_]/.test(char) && !/[A-Za-z_\d]/.test(expression[index - 1] ?? "")) {
      namePattern.lastIndex = index;
      const name = namePattern.exec(expression);
      if (name) {
        if (lists.has(name[0].toLowerCase())) return true;
        index += name[0].length - 1;
      }
    }
  }
  return false;
}

function substitute(expression: string, values: Map<string, { value: string | number; depth: number }>, indexed: IndexedReference[] = []): { text: string; depths: number[] } {
  const depths: number[] = [];
  let text = ""; let index = 0; let indexedCursor = 0;
  const append = (part: string): void => {
    if (text.length + part.length > maxExpandedChars) throw new ExpansionLimit();
    text += part;
  };
  if (expression.length > maxExpandedChars) throw new ExpansionLimit();
  while (index < expression.length) {
    const reference = indexed[indexedCursor];
    if (reference && index === reference.start) {
      if (reference.value === undefined) append(expression.slice(reference.start, reference.end));
      else { append(quote(reference.value)); depths.push(reference.depth); }
      index = reference.end; indexedCursor++; continue;
    }
    if (expression[index] === '"') {
      const start = index++;
      while (index < expression.length) {
        if (expression[index] === "\\") { index += 2; continue; }
        if (expression[index++] === '"') break;
      }
      append(expression.slice(start, index));
      continue;
    }
    const match = /^[A-Za-z_]\w*/.exec(expression.slice(index));
    if (match) {
      const token = match[0];
      const stored = syntaxKeyword(expression, token.toLowerCase(), index) ? undefined : values.get(token.toLowerCase());
      if (stored) {
        if (text.length + String(stored.value).length * 2 + 2 > maxExpandedChars) throw new ExpansionLimit();
        append(quote(stored.value)); depths.push(stored.depth + 1);
      }
      else append(token);
      index += token.length;
      continue;
    }
    append(expression[index++]);
  }
  return { text, depths };
}

interface KnownReference { start: number; end: number; value: string | number; depth: number; technique?: string; }

function shellSyntaxWord(expression: string, token: string, index: number): boolean {
  const before = expression.slice(Math.max(0, index - 32), index);
  const after = expression.slice(index + token.length, index + token.length + 32);
  if (/\bas\s+$/i.test(before)) return true;
  if (token === "ascii") return /^\s+character\b/i.test(after);
  if (token === "character" || token === "string") return /^\s+id\b/i.test(after);
  if (token === "id") return /\b(?:character|string)\s+$/i.test(before);
  if (token === "base64") return /^\s+"/.test(after);
  if (token === "quoted") return /^\s+form\s+of\b/i.test(after);
  if (token === "form") return /\bquoted\s+$/i.test(before) && /^\s+of\b/i.test(after);
  if (token === "of") return /\bquoted\s+form\s+$/i.test(before);
  if (token === "as") return /^\s+hex\b/i.test(after);
  if (token === "hex") return /\bas\s+$/i.test(before);
  return false;
}

function knownShellReferences(expression: string, values: Map<string, { value: string | number; depth: number }>, indexed: IndexedReference[] = []): KnownReference[] {
  const references: KnownReference[] = [];
  const modifier = shellModifier(expression);
  const commandEnd = modifier ? modifier.start : expression.length;
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0; let indexedCursor = 0;
  for (let index = 0; index < commandEnd; index++) {
    const item = indexed[indexedCursor];
    if (item && index === item.start) {
      if (item.value !== undefined && item.end <= commandEnd) references.push({ start: item.start, end: item.end, value: item.value, depth: item.depth, technique: "list-index" });
      index = item.end - 1; indexedCursor++; continue;
    }
    const char = expression[index]; const next = expression[index + 1];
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
    if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; continue; }
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    const match = /^[A-Za-z_]\w*/.exec(expression.slice(index));
    if (!match) continue;
    const token = match[0];
    const stored = values.get(token.toLowerCase());
    const before = expression.slice(Math.max(0, index - 32), index);
    const after = expression.slice(index + token.length, index + token.length + 16);
    const propertyAccess = /^\s+of\b/i.test(after) || (/\bof\s+$/i.test(before) && !/\bquoted\s+form\s+of\s+$/i.test(before));
    if (stored && !shellSyntaxWord(expression, token.toLowerCase(), index) && !propertyAccess && expression[index - 1] !== "." && expression[index + token.length] !== "(") {
      references.push({ start: index, end: index + token.length, value: stored.value, depth: stored.depth });
    }
    index += token.length - 1;
  }
  return references;
}

function applyKnownReferences(expression: string, references: KnownReference[]): string {
  const pieces: string[] = []; let cursor = 0; let length = 0;
  for (const reference of references) {
    const literal = quote(reference.value);
    pieces.push(expression.slice(cursor, reference.start), literal);
    length += reference.start - cursor + literal.length;
    if (length > maxExpandedChars) throw new ExpansionLimit();
    cursor = reference.end;
  }
  pieces.push(expression.slice(cursor));
  length += expression.length - cursor;
  if (length > maxExpandedChars) throw new ExpansionLimit();
  return pieces.join("");
}

export function nonCodeLineStarts(source: string): Set<number> {
  const blocked = new Set<number>();
  let line = 1; let depth = 0; let quoted = false; let escaped = false; let lineComment = false;
  for (let index = 0; index < source.length; index++) {
    const char = source[index]; const next = source[index + 1];
    if (char === "\n") {
      line++;
      if (depth || quoted) blocked.add(line);
      lineComment = false;
      continue;
    }
    if (lineComment) continue;
    if (depth) {
      if (char === "(" && next === "*") { depth++; index++; }
      else if (char === "*" && next === ")") { depth--; index++; }
      continue;
    }
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; }
    else if (char === "(" && next === "*") { depth = 1; index++; }
  }
  return blocked;
}

export function shellPrefix(line: string): { start: number; end: number } | undefined {
  let quoted = false; let escaped = false; let blockDepth = 0;
  const prefixEnd = (start: number): number | undefined => {
    let cursor = start;
    for (const word of ["do", "shell", "script"]) {
      if (line.slice(cursor, cursor + word.length).toLowerCase() !== word) return undefined;
      cursor += word.length;
      if (!/[\t ]/.test(line[cursor] ?? "")) return undefined;
      while (/[\t ]/.test(line[cursor] ?? "")) cursor++;
    }
    return cursor;
  };
  for (let index = 0; index < line.length; index++) {
    const char = line[index]; const next = line[index + 1];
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
    if (char === "#" || (char === "-" && next === "-")) break;
    if (char === "(" && next === "*") { blockDepth = 1; index++; continue; }
    if ((char === "d" || char === "D") && !/[A-Za-z_\d]/.test(line[index - 1] ?? "")) {
      const end = prefixEnd(index);
      if (end !== undefined) return { start: index, end };
    }
  }
  return undefined;
}

export function shellContinues(expression: string): boolean {
  let quoted = false; let escaped = false; let depth = 0; let lineComment = false; let blockDepth = 0; let lastCode = "";
  for (let index = 0; index < expression.length; index++) {
    const char = expression[index]; const next = expression[index + 1];
    if (char === "\n") { lineComment = false; continue; }
    if (lineComment) continue;
    if (blockDepth) {
      if (char === "(" && next === "*") { blockDepth++; index++; }
      else if (char === "*" && next === ")") { blockDepth--; index++; }
      continue;
    }
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
    } else if (char === '"') { quoted = true; lastCode = char; }
    else if (char === "#" || (char === "-" && next === "-")) { lineComment = true; if (char === "-") index++; }
    else if (char === "(" && next === "*") { blockDepth = 1; index++; }
    else {
      if (char === "(") depth++;
      else if (char === ")") depth--;
      if (!/\s/.test(char)) lastCode = char;
    }
  }
  return quoted || depth > 0 || lastCode === "&" || lastCode === "¬";
}

/** A narrow, whole-body proof for list items that may reach a shell sink. */
function loopCommandCandidates(
  source: string, maxDepth: number, lines: string[], lineStarts: number[],
  blockedLines: Set<number>, span: ReturnType<typeof createSpanLocator>,
): CommandCandidate[] {
  if (maxDepth < 1) return [];
  const candidates: CommandCandidate[] = [];
  const maxLoopCandidates = 32;
  const maxTotalCandidates = 256;
  const maxLoopChars = 100_000;
  for (let index = 0; index + 1 < lines.length; index++) {
    if (blockedLines.has(index + 1) || blockedLines.has(index + 2)) continue;
    const assignmentLine = lines[index].replace(/\r$/, "");
    const assignmentPrefix = /^[ \t]*set[ \t]+([A-Za-z_]\w*)[ \t]+to[ \t]+/i.exec(assignmentLine);
    if (!assignmentPrefix) continue;
    const loopLine = lines[index + 1].replace(/\r$/, "");
    const loop = /^[ \t]*repeat[ \t]+with[ \t]+([A-Za-z_]\w*)[ \t]+in[ \t]+([A-Za-z_]\w*)[ \t]*$/i.exec(loopLine);
    if (!loop || loop[2].toLowerCase() !== assignmentPrefix[1].toLowerCase() || loop[1].toLowerCase() === loop[2].toLowerCase()) continue;
    const list = evaluateStaticList(assignmentLine.slice(assignmentPrefix[0].length));
    if (!list || list.elements.length > maxLoopCandidates || !list.elements.every((value): value is string => typeof value === "string")) continue;
    if (list.elements.reduce((total, value) => total + value.length, 0) > maxLoopChars || candidates.length + list.elements.length > maxTotalCandidates) continue;
    const loopVar = loop[1].toLowerCase();
    const listName = loop[2].toLowerCase();
    const loopStart = lineStarts[index + 1] + loopLine.search(/\S/);
    const loopSpan = span(loopStart, lineStarts[index + 1] + loopLine.length);
    const definitionStart = lineStarts[index] + assignmentPrefix[0].length;
    let sinkSpan: ReturnType<typeof span> | undefined;
    let resultVar: string | undefined;
    const blocks: ("repeat" | "try" | "if")[] = ["repeat"];
    let proven = false;
    for (let bodyIndex = index + 2; bodyIndex < lines.length && bodyIndex - index - 1 <= 100; bodyIndex++) {
      if (blockedLines.has(bodyIndex + 1)) break;
      const bodyLine = lines[bodyIndex].replace(/\r$/, "");
      if (!bodyLine.trim() || /^[ \t]*(?:--|#)/.test(bodyLine)) continue;
      if (!sinkSpan) {
        if (/^[ \t]*try[ \t]*$/i.test(bodyLine) && blocks.length === 1) { blocks.push("try"); continue; }
        const sink = /^[ \t]*(?:set[ \t]+([A-Za-z_]\w*)[ \t]+to[ \t]+)?do[ \t]+shell[ \t]+script[ \t]+((?:contents[ \t]+of[ \t]+)?[A-Za-z_]\w*)(?:[ \t]*(?:--|#).*)?$/i.exec(bodyLine);
        if (!sink) break;
        const argumentName = sink[2].replace(/^contents[ \t]+of[ \t]+/i, "").toLowerCase();
        if (argumentName !== loopVar || sink[1]?.toLowerCase() === loopVar || sink[1]?.toLowerCase() === listName) break;
        const shellHead = /\bdo[ \t]+shell[ \t]+script[ \t]+/i.exec(bodyLine);
        if (!shellHead) break;
        const argumentStart = lineStarts[bodyIndex] + shellHead.index + shellHead[0].length;
        sinkSpan = span(argumentStart, argumentStart + sink[2].length);
        resultVar = sink[1]?.toLowerCase();
        continue;
      }
      if (/^[ \t]*end[ \t]+repeat[ \t]*$/i.test(bodyLine)) {
        proven = blocks.length === 1;
        break;
      }
      if (/^[ \t]*end[ \t]+try[ \t]*$/i.test(bodyLine) && blocks.at(-1) === "try") { blocks.pop(); continue; }
      if (/^[ \t]*end[ \t]+if[ \t]*$/i.test(bodyLine) && blocks.at(-1) === "if") { blocks.pop(); continue; }
      if (!resultVar) break;
      const resultName = resultVar.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      if (new RegExp(`^[ \\t]*if[ \\t]+length[ \\t]+of[ \\t]+${resultName}[ \\t]+is[ \\t]+[0-9]+[ \\t]+then[ \\t]*$`, "i").test(bodyLine) ||
          new RegExp(`^[ \\t]*if[ \\t]+${resultName}[ \\t]+contains[ \\t]+\"(?:[^\"\\\\]|\\\\.)*\"[ \\t]+then[ \\t]*$`, "i").test(bodyLine)) {
        blocks.push("if");
        continue;
      }
      if (blocks.at(-1) === "if" && new RegExp(`^[ \\t]*return[ \\t]+${resultName}[ \\t]*$`, "i").test(bodyLine)) continue;
      break;
    }
    if (!proven || !sinkSpan) continue;
    for (let item = 0; item < list.elements.length; item++) {
      const range = list.elementRanges[item];
      candidates.push({
        value: list.elements[item] as string,
        status: "possible",
        execution: "unknown",
        definitionSpan: span(definitionStart + range.start, definitionStart + range.end),
        loopSpan,
        sinkSpan,
      });
    }
  }
  return candidates;
}

export function transformSource(source: string, maxDepth = 3): TransformResult {
  const span = createSpanLocator(source);
  const values = new Map<string, { value: string | number; depth: number }>();
  const lists = new Map<string, StaticListValue>();
  const transformations: Transformation[] = [];
  const diagnostics: Diagnostic[] = [];
  const replacements: Array<{ start: number; end: number; value: string }> = [];
  const shellDiagnosticStarts = new Set<number>();
  let totalExpandedChars = 0;
  const lines = source.split(/\n/);
  const lineStarts = [0];
  for (let index = 0; index < lines.length - 1; index++) lineStarts.push(lineStarts[index] + lines[index].length + 1);
  const blockedLines = nonCodeLineStarts(source);
  for (let currentLine = 0; currentLine < lines.length; currentLine++) {
    const line = lines[currentLine].replace(/\r$/, "");
    const offset = lineStarts[currentLine];
    if (blockedLines.has(currentLine + 1)) continue;
    if (/^\s*(?:if|else|repeat|try|tell|on|end)\b/i.test(line)) { values.clear(); lists.clear(); }
    const copy = /^\s*copy\s+(.+?)\s+to\s+([A-Za-z_]\w*)(?:\s*\(\*.*\*\))*\s*(?:(?:--|#).*)?$/i.exec(line);
    if (copy) {
      values.delete(copy[2].toLowerCase()); lists.delete(copy[2].toLowerCase());
      try {
        const indexed = indexedReferences(copy[1], lists);
        if (lists.size > 0 && referencesKnownList(copy[1], lists, indexed)) lists.clear();
      } catch (error) {
        if (!(error instanceof ExpansionLimit)) throw error;
        lists.clear();
      }
    }
    const match = line.match(/^\s*set\s+([A-Za-z_]\w*)\s+to\s+(.+)$/i);
    if (/^\s*(?:copy|set)\b/i.test(line) && !copy && !match) { values.clear(); lists.clear(); }
    if (match) {
      const expression = match[2]; const start = offset + line.indexOf(expression);
      const target = match[1].toLowerCase();
      values.delete(target); lists.delete(target);
      const staticList = evaluateStaticList(expression);
      if (staticList) {
        const trackedChars = [...lists.values()].reduce((total, item) => total + item.source.length, 0);
        if (lists.size < maxKnownLists && trackedChars + staticList.source.length <= maxTotalExpandedChars) lists.set(target, staticList);
        continue;
      }
      let substitution; let indexed: IndexedReference[] = [];
      try {
        indexed = indexedReferences(expression, lists);
        if (lists.size > 0 && referencesKnownList(expression, lists, indexed)) lists.clear();
        substitution = substitute(expression, values, indexed);
      }
      catch (error) {
        if (!(error instanceof ExpansionLimit)) throw error;
        diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: span(start, start + expression.length) });
        values.delete(target); continue;
      }
      const result = evaluateExpression(substitution.text, span(start, start + expression.length));
      if (!result.resolved || result.value === undefined) {
        values.delete(target);
        const withoutTrivia = stripShellTrivia(expression);
        if (withoutTrivia === expression || !evaluateExpression(withoutTrivia, result.span).resolved) lists.clear();
      }
      else {
        const depth = Math.max(1, ...substitution.depths);
        if (depth > maxDepth) { diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: result.span }); values.delete(target); }
        else {
          const decoded = String(result.value);
          if (decoded.length > maxExpandedChars || totalExpandedChars + decoded.length * 3 > maxTotalExpandedChars) {
            diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: result.span });
            values.delete(target);
          } else {
            const replacement = quote(result.value);
            totalExpandedChars += decoded.length + replacement.length;
            values.set(target, { value: result.value, depth });
            const selectedItem = indexed.length === 1 && indexed[0].value !== undefined && expression.trim() === expression.slice(indexed[0].start, indexed[0].end);
            transformations.push({ technique: selectedItem ? "list-index" : result.technique ?? "literal", original: expression, decoded, sourceSpan: result.span, depth });
            if (!selectedItem) for (const reference of indexed) {
              if (reference.value === undefined) continue;
              transformations.push({ technique: "list-index", original: expression.slice(reference.start, reference.end), decoded: String(reference.value), sourceSpan: span(start + reference.start, start + reference.end), depth: reference.depth });
            }
            replacements.push({ start, end: start + expression.length, value: replacement });
          }
        }
      }
    }
      const shell = shellPrefix(line);
      if (!match && !copy && (!shell || stripShellTrivia(line.slice(0, shell.start)).trim()) && stripShellTrivia(line).trim()) {
        lists.clear();
      }
      if (shell) {
        let expression = lines[currentLine].slice(shell.end);
        let lastLine = currentLine;
        while (shellContinues(expression) && lastLine + 1 < lines.length && expression.length < maxExpandedChars) {
          lastLine++;
          expression += "\n" + lines[lastLine];
        }
        const start = offset + shell.end;
        const itemSpan = span(start, start + expression.length);
        let references: KnownReference[];
        let expanded: string;
        try {
          references = knownShellReferences(expression, values, indexedReferences(expression, lists));
          expanded = applyKnownReferences(expression, references);
        }
        catch (error) {
          if (!(error instanceof ExpansionLimit)) throw error;
          diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: itemSpan });
          continue;
        }
        const cleaned = stripShellTrivia(expanded);
        const result = evaluateExpression(cleaned, itemSpan);
        const wholeReplacement = result.resolved && result.value !== undefined ? quote(result.value) : undefined;
        const noTrivia = cleaned.trim() === expanded.trim();
        if (wholeReplacement && noTrivia && wholeReplacement !== expression) {
          const decoded = String(result.value);
          const depth = Math.max(1, ...references.map(reference => reference.depth));
          if (depth > maxDepth) diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: itemSpan });
          else if (decoded.length > maxExpandedChars || totalExpandedChars + decoded.length + wholeReplacement.length > maxTotalExpandedChars) diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: itemSpan });
          else {
            totalExpandedChars += decoded.length + wholeReplacement.length;
            const selectedItem = references.length === 1 && references[0].technique === "list-index" && expression.trim() === expression.slice(references[0].start, references[0].end);
            transformations.push({ technique: selectedItem ? "list-index" : references.length ? "variable-propagation" : result.technique ?? "literal", original: expression, decoded, sourceSpan: itemSpan, depth });
            if (!selectedItem) for (const reference of references) {
              if (reference.technique !== "list-index") continue;
              transformations.push({ technique: "list-index", original: expression.slice(reference.start, reference.end), decoded: String(reference.value), sourceSpan: span(start + reference.start, start + reference.end), depth: reference.depth });
            }
            replacements.push({ start, end: start + expression.length, value: wholeReplacement });
          }
        } else {
          for (const reference of references) {
            const replacement = quote(reference.value);
            const decoded = String(reference.value);
            const referenceSpan = span(start + reference.start, start + reference.end);
            if (reference.depth > maxDepth) {
              diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: referenceSpan });
              continue;
            }
            if (totalExpandedChars + decoded.length + replacement.length > maxTotalExpandedChars) {
              diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: referenceSpan });
              continue;
            }
            totalExpandedChars += decoded.length + replacement.length;
            transformations.push({ technique: reference.technique ?? "variable-propagation", original: expression.slice(reference.start, reference.end), decoded, sourceSpan: referenceSpan, depth: reference.depth });
            replacements.push({ start: start + reference.start, end: start + reference.end, value: replacement });
          }
        }
        if (!result.resolved && !shellDiagnosticStarts.has(start)) {
          diagnostics.push({ code: "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT", message: "Shell command includes an unresolved dynamic expression", span: itemSpan });
          shellDiagnosticStarts.add(start);
        }
      }
  }
  const reportedShellArguments = new Set<number>();
  const checkedStatementStarts = new Set<number>();
  for (const fragment of findStaticFragments(source, replacements)) {
    const decoded = String(fragment.value);
    const itemSpan = span(fragment.start, fragment.end);
    if (maxDepth < 1) {
      diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: itemSpan });
      continue;
    }
    const replacement = /[A-Za-z0-9_]/.test(source[fragment.start - 1] ?? "") ? `(${quote(fragment.value)})` : quote(fragment.value);
    if (decoded.length > maxExpandedChars || totalExpandedChars + decoded.length + replacement.length > maxTotalExpandedChars) {
      diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: itemSpan });
      continue;
    }
    totalExpandedChars += decoded.length + replacement.length;
    transformations.push({ technique: "static-fragment", original: source.slice(fragment.start, fragment.end), decoded, sourceSpan: itemSpan, depth: 1 });
    replacements.push({ start: fragment.start, end: fragment.end, value: replacement });
    let lineIndex = itemSpan.start.line - 1;
    while (lineIndex > 0) {
      if (!/¬[\t ]*\r?$/.test(lines[lineIndex - 1])) break;
      lineIndex--;
    }
    const lineStart = lineStarts[lineIndex];
    if (checkedStatementStarts.has(lineStart)) continue;
    checkedStatementStarts.add(lineStart);
    const lineEnd = lineStarts[itemSpan.end.line] === undefined ? source.length : lineStarts[itemSpan.end.line] - 1;
    const originalLine = source.slice(lineStart, lineEnd);
    const shell = /^\s*do\s+shell\s+script\s+([\s\S]+)$/i.exec(originalLine);
    if (!shell) continue;
    const argumentStart = lineStart + shell.index + shell[0].indexOf(shell[1]);
    if (reportedShellArguments.has(argumentStart) || shellDiagnosticStarts.has(argumentStart)) continue;
    reportedShellArguments.add(argumentStart);
    const argument = evaluateExpression(stripShellTrivia(shell[1]), span(argumentStart, lineEnd));
    if (argument.resolved) continue;
    diagnostics.push({ code: "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT", message: "Shell command includes an unresolved dynamic expression", span: span(argumentStart, lineEnd) });
  }
  const pieces: string[] = [];
  let cursor = 0;
  for (const item of replacements.sort((a, b) => a.start - b.start)) {
    pieces.push(source.slice(cursor, item.start), item.value);
    cursor = item.end;
  }
  pieces.push(source.slice(cursor));
  const text = pieces.join("");
  const manifests = extractTargetManifests(source, lines, lineStarts, span);
  diagnostics.push(...manifests.diagnostics);
  return { text, transformations, commandCandidates: loopCommandCandidates(source, maxDepth, lines, lineStarts, blockedLines, span), targetManifests: manifests.targetManifests, diagnostics, partial: diagnostics.length > 0 };
}
