import type { SourceSpan } from "./types.js";

export interface EvaluationResult {
  resolved: boolean;
  value?: string | number;
  technique?: string;
  span: SourceSpan;
}

export interface StaticListValue {
  readonly source: string;
  readonly elements: readonly (string | number)[];
  readonly elementRanges: readonly { readonly start: number; readonly end: number }[];
}

export interface TargetPairAppend {
  readonly accumulator: string;
  readonly labelRange: { readonly start: number; readonly end: number };
  readonly pathRange: { readonly start: number; readonly end: number };
}

const MAX_LIST_SOURCE = 500_000;
const MAX_LIST_ELEMENTS = 256;
const MAX_LIST_ELEMENT_SOURCE = 100_000;
const MAX_LIST_EXPANSION = 500_000;
const MAX_LIST_PARSE_DEPTH = 32;
export const MAX_TARGET_APPEND_LINE = 16_384;

const unresolved = (span: SourceSpan): EvaluationResult => ({ resolved: false, span });

function decodeBase64(input: string): string | undefined {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(input)) return undefined;
  try {
    const bytes = Uint8Array.from(atob(input), character => character.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch { return undefined; }
}

function decodeAppleScriptString(content: string): string | undefined {
  let valid = true;
  const decoded = content.replace(/\\(.)/g, (_match, escaped: string) => {
    if (escaped === "n") return "\n";
    if (escaped === "t") return "\t";
    if (escaped === "r") return "\r";
    if (escaped === "\\" || escaped === '"') return escaped;
    valid = false;
    return "";
  });
  return valid ? decoded : undefined;
}

function scalar(source: string): string | number | undefined {
  const text = source.trim();
  const quote = text.match(/^"((?:[^"\\]|\\.)*)"$/);
  if (quote) return decodeAppleScriptString(quote[1]);
  const char = text.match(/^(?:ASCII\s+)?character\s+id\s+(\d+)$/i);
  if (char) { const n = Number(char[1]); return n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : undefined; }
  const ascii = text.match(/^ASCII\s+character\s+(\d+)$/i);
  if (ascii) { const n = Number(ascii[1]); return n >= 0 && n <= 127 ? String.fromCharCode(n) : undefined; }
  const ids = text.match(/^string\s+id\s+\{\s*(\d+(?:\s*,\s*\d+)*)\s*\}$/i);
  if (ids) {
    const values = ids[1].split(",").map(Number);
    if (!values.every(n => Number.isInteger(n) && n >= 0 && n <= 0x10ffff)) return undefined;
    const pieces: string[] = [];
    for (let index = 0; index < values.length; index += 8192) pieces.push(String.fromCodePoint(...values.slice(index, index + 8192)));
    return pieces.join("");
  }
  const hex = text.match(/^"([0-9a-fA-F]+)"\s+as\s+hex$/i);
  if (hex && hex[1].length % 2 === 0) { try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(hex[1].match(/../g)!, byte => parseInt(byte, 16))); } catch { return undefined; } }
  const b64 = text.match(/^base64\s+"([^"]*)"$/i);
  if (b64) return decodeBase64(b64[1]);
  const quoted = text.match(/^quoted\s+form\s+of\s+"((?:[^"\\]|\\.)*)"$/i);
  if (quoted) {
    const decoded = decodeAppleScriptString(quoted[1]);
    return decoded === undefined ? undefined : `'${decoded.replace(/'/g, "'\\''")}'`;
  }
  if (/^[\d\s+*()/-]+$/.test(text)) {
    const tokens = text.match(/\d+(?:\.\d+)?|[()+*/-]/g);
    if (!tokens || tokens.join("") !== text.replace(/\s/g, "")) return undefined;
    let index = 0;
    let nesting = 0;
    const primary = (): number | undefined => {
      const token = tokens[index++];
      if (token === "(") {
        if (nesting >= 100) return undefined;
        nesting++;
        const value = sum();
        nesting--;
        if (tokens[index++] !== ")") return undefined;
        return value;
      }
      return token && /^\d/.test(token) ? Number(token) : undefined;
    };
    const product = (): number | undefined => { let value = primary(); while (value !== undefined && /[*/]/.test(tokens[index] ?? "")) { const op = tokens[index++]; const rhs = primary(); if (rhs === undefined || (op === "/" && rhs === 0)) return undefined; value = op === "*" ? value * rhs : value / rhs; } return value; };
    const sum = (): number | undefined => { let value = product(); while (value !== undefined && /[+-]/.test(tokens[index] ?? "")) { const op = tokens[index++]; const rhs = product(); if (rhs === undefined) return undefined; value = op === "+" ? value + rhs : value - rhs; } return value; };
    const value = sum();
    return index === tokens.length && value !== undefined && Number.isFinite(value) ? value : undefined;
  }
  return undefined;
}

function structure(source: string): { parts: string[]; wrapped: boolean } | undefined {
  const parts: string[] = [];
  let round = 0; let brace = 0; let quoted = false; let escaped = false;
  let start = 0;
  let wrapped = source[0] === "(" && source.at(-1) === ")";
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    if (char === "(") round++;
    else if (char === ")") {
      if (--round < 0) return undefined;
      if (round === 0 && index !== source.length - 1) wrapped = false;
    } else if (char === "{") brace++;
    else if (char === "}" && --brace < 0) return undefined;
    else if (char === "&" && round === 0 && brace === 0) { parts.push(source.slice(start, index).trim()); start = index + 1; }
  }
  if (round !== 0 || brace !== 0 || quoted) return undefined;
  parts.push(source.slice(start).trim());
  return { parts, wrapped };
}

function literal(source: string, depth: number): { value: string | number; concatenated: boolean } | undefined {
  if (depth > 32 || source.length > 500_000) return undefined;
  const text = source.trim();
  const parsed = structure(text);
  if (!parsed) return undefined;
  if (parsed.parts.length > 1) {
    const values = parsed.parts.map(part => literal(part, depth + 1));
    if (values.some(value => !value)) return undefined;
    return { value: values.map(value => value!.value).join(""), concatenated: true };
  }
  if (parsed.wrapped) return literal(text.slice(1, -1), depth + 1);
  const value = scalar(text);
  return value === undefined ? undefined : { value, concatenated: false };
}

export function evaluateExpression(source: string, span: SourceSpan): EvaluationResult {
  const result = literal(source, 0);
  return result ? { resolved: true, value: result.value, technique: result.concatenated ? "concatenation" : "literal", span } : unresolved(span);
}

function hasMalformedStringIds(source: string): boolean {
  const decoderPattern = /string\s+id\s*\{([^{}]*)\}/iy;
  let quoted = false;
  let escaped = false;
  for (let index = 0; index < source.length; index++) {
    const char = source[index];
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    decoderPattern.lastIndex = index;
    const decoder = decoderPattern.exec(source);
    if (decoder) {
      if (!/^\s*\d+(?:\s*,\s*\d+)*\s*$/.test(decoder[1])) return true;
      index += decoder[0].length - 1;
    }
  }
  return false;
}

/** Returns a complete, bounded list only when every element has a proven scalar value. */
export function evaluateStaticList(source: string): StaticListValue | undefined {
  if (source.length > MAX_LIST_SOURCE) return undefined;
  const text = source.trim();
  if (!text.startsWith("{") || !text.endsWith("}") || /[\r\n]/.test(source)) return undefined;

  const parts: string[] = [];
  const elementRanges: { start: number; end: number }[] = [];
  const sourceStart = source.length - source.trimStart().length;
  const pushPart = (end: number): void => {
    const raw = text.slice(start, end);
    const part = raw.trim();
    const partStart = sourceStart + start + raw.length - raw.trimStart().length;
    parts.push(part);
    elementRanges.push({ start: partStart, end: partStart + part.length });
  };
  let start = 1;
  let braces = 0;
  let parentheses = 0;
  let quoted = false;
  let escaped = false;
  for (let index = 1; index < text.length - 1; index++) {
    const char = text[index];
    if (quoted) {
      if (char === '"' && !escaped) quoted = false;
      escaped = char === "\\" && !escaped;
      if (char !== "\\") escaped = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    if (char === "{") braces++;
    else if (char === "}" && --braces < 0) return undefined;
    else if (char === "(") parentheses++;
    else if (char === ")" && --parentheses < 0) return undefined;
    else if (char === "," && braces === 0 && parentheses === 0) {
      pushPart(index);
      if (parts.length >= MAX_LIST_ELEMENTS) return undefined;
      start = index + 1;
    }
    if (braces + parentheses > MAX_LIST_PARSE_DEPTH) return undefined;
  }
  if (quoted || braces !== 0 || parentheses !== 0) return undefined;
  pushPart(text.length - 1);
  if (parts.some(part => part.length === 0 || part.length > MAX_LIST_ELEMENT_SOURCE)) return undefined;

  const elements: (string | number)[] = [];
  let expansion = 0;
  for (const part of parts) {
    if (hasMalformedStringIds(part)) return undefined;
    const result = literal(part, 0);
    if (!result) return undefined;
    const length = String(result.value).length;
    if (length > MAX_LIST_ELEMENT_SOURCE) return undefined;
    expansion += length;
    if (expansion > MAX_LIST_EXPANSION) return undefined;
    elements.push(result.value);
  }
  return { source, elements, elementRanges: Object.freeze(elementRanges.map(range => Object.freeze(range))) };
}

/** Parses one complete, single-line self-append without evaluating either field. */
export function parseTargetPairAppend(source: string): TargetPairAppend | undefined {
  if (source.length > MAX_TARGET_APPEND_LINE || /[\r\n]/.test(source)) return undefined;
  const match = /^([ \t]*set[ \t]+)([A-Za-z_][A-Za-z0-9_]*)([ \t]+to[ \t]+)([A-Za-z_][A-Za-z0-9_]*)([ \t]*&[ \t]*)(.*)$/i.exec(source);
  if (!match || match[2].toLowerCase() !== match[4].toLowerCase()) return undefined;

  const expressionStart = match[1].length + match[2].length + match[3].length + match[4].length + match[5].length;
  const stack: ("{" | "(")[] = [];
  let quoted = false;
  let escaped = false;
  let innerStart = -1;
  let innerEnd = -1;
  let separator = -1;
  let outerEnd = -1;

  for (let index = expressionStart; index < source.length; index++) {
    const char = source[index];
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
      continue;
    }
    if (char === '"') {
      if (stack.length < 2) return undefined;
      quoted = true;
      continue;
    }
    if (char === "#" || (char === "-" && source[index + 1] === "-") ||
        (char === "(" && source[index + 1] === "*") ||
        (char === "*" && source[index + 1] === ")")) return undefined;

    if (char === "{") {
      if (stack.length === 0 && (index !== expressionStart || outerEnd !== -1)) return undefined;
      if (stack.length === 1) {
        if (innerStart !== -1) return undefined;
        innerStart = index;
      }
      stack.push("{");
      if (stack.length > MAX_LIST_PARSE_DEPTH) return undefined;
    } else if (char === "(") {
      if (stack.length < 2) return undefined;
      stack.push("(");
      if (stack.length > MAX_LIST_PARSE_DEPTH) return undefined;
    } else if (char === "}" || char === ")") {
      if (stack.at(-1) !== (char === "}" ? "{" : "(")) return undefined;
      if (char === "}" && stack.length === 2) innerEnd = index + 1;
      if (char === "}" && stack.length === 1) {
        if (innerEnd === -1 || separator === -1) return undefined;
        outerEnd = index + 1;
      }
      stack.pop();
    } else if (char === ",") {
      if (stack.length < 2) return undefined;
      if (stack.length === 2) {
        if (separator !== -1) return undefined;
        separator = index;
      }
    } else if (stack.length < 2 && char !== " " && char !== "\t") {
      return undefined;
    }
  }
  if (quoted || stack.length !== 0 || outerEnd === -1 || innerStart === -1 || innerEnd === -1) return undefined;

  const trimmedRange = (start: number, end: number): { start: number; end: number } | undefined => {
    const raw = source.slice(start, end);
    const text = raw.trim();
    if (!text) return undefined;
    const fieldStart = start + raw.length - raw.trimStart().length;
    return { start: fieldStart, end: fieldStart + text.length };
  };
  const labelRange = trimmedRange(innerStart + 1, separator);
  const pathRange = trimmedRange(separator + 1, innerEnd - 1);
  if (!labelRange || !pathRange) return undefined;
  return { accumulator: match[2].toLowerCase(), labelRange, pathRange };
}

/** Selects a constant AppleScript item index, counting negative indices from the end. */
export function staticListItemValue(list: StaticListValue, indexSource: string): string | number | undefined {
  const text = indexSource.trim();
  if (!/^[+-]?[1-9]\d*$/.test(text)) return undefined;
  const index = Number(text);
  if (!Number.isSafeInteger(index)) return undefined;
  const offset = index > 0 ? index - 1 : list.elements.length + index;
  return list.elements[offset];
}

/** Resolves a proven item value at its original use site. */
export function resolveStaticListItem(list: StaticListValue, indexSource: string, span: SourceSpan): EvaluationResult {
  const value = staticListItemValue(list, indexSource);
  return value === undefined ? unresolved(span) : { resolved: true, value, technique: "list-index", span };
}
