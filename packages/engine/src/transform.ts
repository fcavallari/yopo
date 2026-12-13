import { evaluateExpression } from "./expressions.js";
import { findStaticFragments } from "./fragments.js";
import { createSpanLocator } from "./positions.js";
import type { Diagnostic, Transformation } from "./types.js";

export interface TransformResult { text: string; transformations: Transformation[]; diagnostics: Diagnostic[]; partial: boolean; }
const maxExpandedChars = 500_000;
const maxTotalExpandedChars = 2_000_000;
class ExpansionLimit extends Error {}

function stripShellTrivia(argument: string): string {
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
  return text.replace(/\s+with\s+administrator\s+privileges\s*$/i, "");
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

function substitute(expression: string, values: Map<string, { value: string | number; depth: number }>): { text: string; depths: number[] } {
  const depths: number[] = [];
  let text = ""; let index = 0;
  const append = (part: string): void => {
    if (text.length + part.length > maxExpandedChars) throw new ExpansionLimit();
    text += part;
  };
  if (expression.length > maxExpandedChars) throw new ExpansionLimit();
  while (index < expression.length) {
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

export function transformSource(source: string, maxDepth = 3): TransformResult {
  const span = createSpanLocator(source);
  const values = new Map<string, { value: string | number; depth: number }>();
  const transformations: Transformation[] = [];
  const diagnostics: Diagnostic[] = [];
  const replacements: Array<{ start: number; end: number; value: string }> = [];
  let totalExpandedChars = 0;
  const lines = source.split(/\n/); let offset = 0;
  const lineStarts = [0];
  for (let index = 0; index < lines.length - 1; index++) lineStarts.push(lineStarts[index] + lines[index].length + 1);
  for (const line of lines) {
    const match = line.match(/^\s*set\s+([A-Za-z_]\w*)\s+to\s+(.+)$/i);
    if (match) {
      const expression = match[2]; const start = offset + line.indexOf(expression);
      let substitution;
      try { substitution = substitute(expression, values); }
      catch (error) {
        if (!(error instanceof ExpansionLimit)) throw error;
        diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: span(start, start + expression.length) });
        values.delete(match[1].toLowerCase()); offset += line.length + 1; continue;
      }
      const result = evaluateExpression(substitution.text, span(start, start + expression.length));
      if (!result.resolved || result.value === undefined) values.delete(match[1].toLowerCase());
      else {
        const depth = Math.max(1, ...substitution.depths);
        if (depth > maxDepth) { diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: result.span }); values.delete(match[1].toLowerCase()); }
        else {
          const decoded = String(result.value);
          if (decoded.length > maxExpandedChars || totalExpandedChars + decoded.length * 3 > maxTotalExpandedChars) {
            diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: result.span });
            values.delete(match[1].toLowerCase());
          } else {
            const replacement = quote(result.value);
            totalExpandedChars += decoded.length + replacement.length;
            values.set(match[1].toLowerCase(), { value: result.value, depth });
            transformations.push({ technique: result.technique ?? "literal", original: expression, decoded, sourceSpan: result.span, depth });
            replacements.push({ start, end: start + expression.length, value: replacement });
          }
        }
      }
    } else {
      const shell = line.match(/^(\s*do\s+shell\s+script\s+)([A-Za-z_]\w*)\s*$/i);
      if (shell && values.has(shell[2].toLowerCase())) {
        const start = offset + line.lastIndexOf(shell[2]); const stored = values.get(shell[2].toLowerCase())!; const itemSpan = span(start, start + shell[2].length);
        const decoded = String(stored.value);
        if (totalExpandedChars + decoded.length * 3 > maxTotalExpandedChars) diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: itemSpan });
        else {
          const replacement = quote(stored.value);
          totalExpandedChars += decoded.length + replacement.length;
          transformations.push({ technique: "variable-propagation", original: shell[2], decoded, sourceSpan: itemSpan, depth: stored.depth });
          replacements.push({ start, end: start + shell[2].length, value: replacement });
        }
      } else {
        const literalShell = line.match(/^(\s*do\s+shell\s+script\s+)(.+)$/i);
        if (literalShell) {
          const expression = literalShell[2];
          const start = offset + literalShell[1].length;
          const result = evaluateExpression(expression, span(start, start + expression.length));
          if (result.resolved && result.value !== undefined) {
            const replacement = quote(result.value);
            const decoded = String(result.value);
            if (replacement !== expression) {
              if (maxDepth < 1) diagnostics.push({ code: "MAX_TRANSFORM_DEPTH", message: `Maximum transformation depth (${maxDepth}) reached`, span: result.span });
              else if (decoded.length > maxExpandedChars || totalExpandedChars + decoded.length + replacement.length > maxTotalExpandedChars) diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: result.span });
              else {
                totalExpandedChars += decoded.length + replacement.length;
                transformations.push({ technique: result.technique ?? "literal", original: expression, decoded, sourceSpan: result.span, depth: 1 });
                replacements.push({ start, end: start + expression.length, value: replacement });
              }
            }
          }
        }
      }
    }
    offset += line.length + 1;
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
    if (reportedShellArguments.has(argumentStart)) continue;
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
  return { text, transformations, diagnostics, partial: diagnostics.length > 0 };
}
