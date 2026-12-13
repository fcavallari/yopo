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

export function evaluateExpression(source: string, span: SourceSpan): EvaluationResult {
  const parts: string[] = []; let current = ""; let quoted = false; let escaped = false;
  for (const char of source) { if (char === '"' && !escaped) quoted = !quoted; if (char === "&" && !quoted) { parts.push(current.trim()); current = ""; } else current += char; escaped = char === "\\" && !escaped; if (char !== "\\") escaped = false; }
  parts.push(current.trim());
  if (parts.length > 1) {
    const values = parts.map(scalar);
    return values.every((value): value is string | number => value !== undefined) ? { resolved: true, value: values.join(""), technique: "concatenation", span } : unresolved(span);
  }
  const value = scalar(source);
  return value === undefined ? unresolved(span) : { resolved: true, value, technique: "literal", span };
}
