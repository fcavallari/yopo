import { evaluateExpression } from "./expressions.js";
import { findStaticFragments } from "./fragments.js";
import { createSpanLocator } from "./positions.js";
import type { Diagnostic, Transformation } from "./types.js";

export interface TransformResult { text: string; transformations: Transformation[]; diagnostics: Diagnostic[]; partial: boolean; }
const maxExpandedChars = 500_000;
const maxTotalExpandedChars = 2_000_000;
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

interface KnownReference { start: number; end: number; value: string | number; depth: number; }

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

function knownShellReferences(expression: string, values: Map<string, { value: string | number; depth: number }>): KnownReference[] {
  const references: KnownReference[] = [];
  const modifier = shellModifier(expression);
  const commandEnd = modifier ? modifier.start : expression.length;
  let quoted = false; let escaped = false; let lineComment = false; let blockDepth = 0;
  for (let index = 0; index < commandEnd; index++) {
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

function nonCodeLineStarts(source: string): Set<number> {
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

function shellPrefix(line: string): { start: number; end: number } | undefined {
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

function shellContinues(expression: string): boolean {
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

export function transformSource(source: string, maxDepth = 3): TransformResult {
  const span = createSpanLocator(source);
  const values = new Map<string, { value: string | number; depth: number }>();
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
    if (/^\s*(?:if|else|repeat|try|tell|on|end)\b/i.test(line)) values.clear();
    const copy = /^\s*copy\s+.+?\s+to\s+([A-Za-z_]\w*)(?:\s*\(\*.*\*\))*\s*(?:(?:--|#).*)?$/i.exec(line);
    if (copy) values.delete(copy[1].toLowerCase());
    const match = line.match(/^\s*set\s+([A-Za-z_]\w*)\s+to\s+(.+)$/i);
    if (/^\s*(?:copy|set)\b/i.test(line) && !copy && !match) values.clear();
    if (match) {
      const expression = match[2]; const start = offset + line.indexOf(expression);
      let substitution;
      try { substitution = substitute(expression, values); }
      catch (error) {
        if (!(error instanceof ExpansionLimit)) throw error;
        diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: span(start, start + expression.length) });
        values.delete(match[1].toLowerCase()); continue;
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
    }
      const shell = shellPrefix(line);
      if (shell) {
        let expression = lines[currentLine].slice(shell.end);
        let lastLine = currentLine;
        while (shellContinues(expression) && lastLine + 1 < lines.length && expression.length < maxExpandedChars) {
          lastLine++;
          expression += "\n" + lines[lastLine];
        }
        const start = offset + shell.end;
        const itemSpan = span(start, start + expression.length);
        const references = knownShellReferences(expression, values);
        let expanded: string;
        try { expanded = applyKnownReferences(expression, references); }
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
            transformations.push({ technique: references.length ? "variable-propagation" : result.technique ?? "literal", original: expression, decoded, sourceSpan: itemSpan, depth });
            replacements.push({ start, end: start + expression.length, value: wholeReplacement });
          }
        } else {
          for (const reference of references) {
            const replacement = quote(reference.value);
            const decoded = String(reference.value);
            const referenceSpan = span(start + reference.start, start + reference.end);
            if (totalExpandedChars + decoded.length + replacement.length > maxTotalExpandedChars) {
              diagnostics.push({ code: "MAX_TRANSFORM_SIZE", message: "Maximum reconstructed size reached", span: referenceSpan });
              continue;
            }
            totalExpandedChars += decoded.length + replacement.length;
            transformations.push({ technique: "variable-propagation", original: expression.slice(reference.start, reference.end), decoded, sourceSpan: referenceSpan, depth: reference.depth });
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
  return { text, transformations, diagnostics, partial: diagnostics.length > 0 };
}
