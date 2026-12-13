import type { SourceSpan } from "./types.js";

export interface EvaluationResult {
  resolved: boolean;
  value?: string | number;
  technique?: string;
  span: SourceSpan;
}

const unresolved = (span: SourceSpan): EvaluationResult => ({ resolved: false, span });

function decodeBase64(input: string): string | undefined {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(input)) return undefined;
  const bytes = Buffer.from(input, "base64");
  const text = new TextDecoder("utf-8", { fatal: true });
  try { return text.decode(bytes); } catch { return undefined; }
}

function scalar(source: string): string | number | undefined {
  const text = source.trim();
  const quote = text.match(/^"((?:[^"\\]|\\.)*)"$/);
  if (quote) return quote[1].replace(/\\([\\"])/g, "$1");
  const char = text.match(/^(?:ASCII\s+)?character\s+id\s+(\d+)$/i);
  if (char) { const n = Number(char[1]); return n >= 0 && n <= 0x10ffff ? String.fromCodePoint(n) : undefined; }
  const ascii = text.match(/^ASCII\s+character\s+(\d+)$/i);
  if (ascii) { const n = Number(ascii[1]); return n >= 0 && n <= 127 ? String.fromCharCode(n) : undefined; }
  const ids = text.match(/^string\s+id\s+\{([\d\s,]+)\}$/i);
  if (ids) {
    const values = ids[1].split(",").map(Number);
    if (!values.every(n => Number.isInteger(n) && n >= 0 && n <= 0x10ffff)) return undefined;
    const pieces: string[] = [];
    for (let index = 0; index < values.length; index += 8192) pieces.push(String.fromCodePoint(...values.slice(index, index + 8192)));
    return pieces.join("");
  }
  const hex = text.match(/^"([0-9a-fA-F]+)"\s+as\s+hex$/i);
  if (hex && hex[1].length % 2 === 0) { try { return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(hex[1], "hex")); } catch { return undefined; } }
  const b64 = text.match(/^base64\s+"([^"]*)"$/i);
  if (b64) return decodeBase64(b64[1]);
  const quoted = text.match(/^quoted\s+form\s+of\s+"((?:[^"\\]|\\.)*)"$/i);
  if (quoted) return `'${quoted[1].replace(/\\([\\"])/g, "$1").replace(/'/g, "'\\''")}'`;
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
