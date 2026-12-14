import { evaluateExpression, MAX_TARGET_APPEND_LINE, parseTargetPairAppend } from "./expressions.js";
import type { Diagnostic, SourceSpan, TargetField, TargetManifest, TargetTextFragment } from "./types.js";

const MAX_MANIFESTS = 16;
const MAX_ROWS_PER_MANIFEST = 64;
const MAX_TOTAL_ROWS = 256;
const MAX_FIELD_TEXT = 4_096;
const MAX_COMBINED_TEXT = 100_000;
const MAX_FRAGMENTS_PER_FIELD = 128;
const MAX_TOTAL_FRAGMENTS = 4_096;

export interface Range { start: number; end: number }
interface ProvenPart extends Range { value: string }
interface FieldResult { field: TargetField; textCost: number; fragments: number }

export function trimRange(source: string, start: number, end: number): Range {
  while (start < end && /\s/.test(source[start])) start++;
  while (end > start && /\s/.test(source[end - 1])) end--;
  return { start, end };
}

/** Splits only unquoted, ungrouped concatenation. An invalid or deep expression stays unknown. */
export function concatParts(source: string, range: Range): Range[] | undefined {
  const parts: Range[] = [];
  let quoted = false; let escaped = false; let round = 0; let brace = 0; let start = range.start;
  for (let index = range.start; index < range.end; index++) {
    const char = source[index];
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
      continue;
    }
    if (char === '"') { quoted = true; continue; }
    if (char === "(") round++;
    else if (char === ")" && --round < 0) return undefined;
    else if (char === "{") brace++;
    else if (char === "}" && --brace < 0) return undefined;
    else if (char === "&" && round === 0 && brace === 0) {
      const part = trimRange(source, start, index);
      if (part.start === part.end) return undefined;
      parts.push(part);
      start = index + 1;
    }
    if (round + brace > 32) return undefined;
  }
  if (quoted || round || brace) return undefined;
  const last = trimRange(source, start, range.end);
  if (last.start === last.end) return undefined;
  parts.push(last);
  return parts;
}

export function unwrap(source: string, range: Range): Range | undefined {
  if (source[range.start] !== "(" || source[range.end - 1] !== ")") return undefined;
  let depth = 0; let quoted = false; let escaped = false;
  for (let index = range.start; index < range.end; index++) {
    const char = source[index];
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') quoted = false;
      continue;
    }
    if (char === '"') quoted = true;
    else if (char === "(") depth++;
    else if (char === ")" && --depth === 0 && index !== range.end - 1) return undefined;
  }
  return depth === 0 && !quoted ? trimRange(source, range.start + 1, range.end - 1) : undefined;
}

function provenParts(source: string, range: Range, span: (start: number, end: number) => SourceSpan, depth = 0): { complete?: string; parts: ProvenPart[] } {
  if (depth > 32) return { parts: [] };
  const segments = concatParts(source, range);
  if (!segments) return { parts: [] };
  if (segments.length > 1) {
    const children = segments.map(segment => provenParts(source, segment, span, depth + 1));
    if (children.every(child => child.complete !== undefined)) return { complete: children.map(child => child.complete).join(""), parts: [{ ...range, value: children.map(child => child.complete).join("") }] };
    return { parts: children.flatMap(child => child.parts) };
  }
  const inner = unwrap(source, range);
  if (inner) {
    const child = provenParts(source, inner, span, depth + 1);
    return child.complete === undefined ? child : { complete: child.complete, parts: [{ ...range, value: child.complete }] };
  }
  const result = evaluateExpression(source.slice(range.start, range.end), span(range.start, range.end));
  return result.resolved && typeof result.value === "string"
    ? { complete: result.value, parts: [{ ...range, value: result.value }] }
    : { parts: [] };
}

function decodeField(source: string, range: Range, span: (start: number, end: number) => SourceSpan): FieldResult | undefined {
  const expression = source.slice(range.start, range.end);
  const location = span(range.start, range.end);
  const proof = provenParts(source, range, span);
  if (proof.complete !== undefined) {
    if (proof.complete.length > MAX_FIELD_TEXT) return undefined;
    return { field: { expression, span: location, status: "proven", value: proof.complete }, textCost: expression.length + proof.complete.length, fragments: 0 };
  }
  if (proof.parts.length > MAX_FRAGMENTS_PER_FIELD) return undefined;
  if (!proof.parts.length) return { field: { expression, span: location, status: "unknown" }, textCost: expression.length, fragments: 0 };
  const fragments: TargetTextFragment[] = proof.parts.map(part => ({ value: part.value, span: span(part.start, part.end) }));
  const decodedLength = fragments.reduce((sum, fragment) => sum + fragment.value.length, 0);
  if (decodedLength > MAX_FIELD_TEXT) return undefined;
  return { field: { expression, span: location, status: "symbolic", fragments }, textCost: expression.length + decodedLength, fragments: fragments.length };
}

interface LexState { block: number; quoted: boolean; escaped: boolean }
function classifyLine(line: string, state: LexState): "trivia" | "code" | "ambiguous" {
  const startedUncertain = state.block > 0 || state.quoted;
  let code = false; let comment = false;
  for (let index = 0; index < line.length; index++) {
    const char = line[index]; const next = line[index + 1];
    if (state.block) {
      if (char === "(" && next === "*") { state.block++; index++; }
      else if (char === "*" && next === ")") { state.block--; index++; }
      continue;
    }
    if (state.quoted) {
      if (state.escaped) state.escaped = false;
      else if (char === "\\") state.escaped = true;
      else if (char === '"') state.quoted = false;
      continue;
    }
    if (char === '"') { code = true; state.quoted = true; }
    else if (char === "(" && next === "*") { comment = true; state.block++; index++; }
    else if (char === "#" || (char === "-" && next === "-")) { if (code) comment = true; break; }
    else if (!/\s/.test(char)) code = true;
  }
  return startedUncertain || state.block || state.quoted || (comment && code) ? "ambiguous" : code ? "code" : "trivia";
}

export function extractTargetManifests(source: string, lines: string[], lineStarts: number[], span: (start: number, end: number) => SourceSpan): { targetManifests: TargetManifest[]; diagnostics: Diagnostic[] } {
  const targetManifests: TargetManifest[] = [];
  const diagnostics: Diagnostic[] = [];
  const state: LexState = { block: 0, quoted: false, escaped: false };
  let active: TargetManifest | undefined;
  let totalRows = 0; let totalFragments = 0; let totalText = 0;
  const close = (interrupted: boolean, start: number, end: number, reason: string): void => {
    if (!active) return;
    if (interrupted) {
      active.interrupted = true;
      diagnostics.push({ code: reason === "limit" ? "TARGET_MANIFEST_LIMIT" : "TARGET_MANIFEST_INTERRUPTED", message: reason === "limit" ? "Target manifest resource limit reached" : "Target manifest source corridor interrupted", span: span(start, end) });
    }
    if (active.rows.length) targetManifests.push(active);
    active = undefined;
  };
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].replace(/\r$/, "");
    const start = lineStarts[index]; const end = start + line.length;
    const kind = classifyLine(line, state);
    if (kind === "trivia") continue;
    if (kind === "ambiguous") { close(Boolean(active?.rows.length), start, end, "uncertain"); continue; }
    const initializer = /^\s*set\s+([A-Za-z_]\w*)\s+to\s+\{\}\s*$/i.exec(line);
    if (initializer) {
      close(false, start, end, "natural");
      if (line.length > MAX_TARGET_APPEND_LINE || targetManifests.length >= MAX_MANIFESTS) {
        diagnostics.push({ code: "TARGET_MANIFEST_LIMIT", message: "Target manifest resource limit reached", span: span(start, end) });
        continue;
      }
      active = { accumulator: initializer[1].toLowerCase(), status: "observed", execution: "unknown", initializerSpan: span(start, end), interrupted: false, rows: [] };
      continue;
    }
    if (!active) continue;
    const mayAppend = new RegExp(`^\\s*set\\s+${active.accumulator}\\s+to\\s+${active.accumulator}\\s*&`, "i").test(line);
    if (!mayAppend) {
      // An empty initializer can be an ordinary list assignment; do not diagnose unrelated work.
      close(active.rows.length > 0, start, end, "statement");
      continue;
    }
    if (line.length > MAX_TARGET_APPEND_LINE) { close(true, start, end, "limit"); continue; }
    const pair = parseTargetPairAppend(line);
    if (!pair || pair.accumulator !== active.accumulator) { close(true, start, end, "malformed"); continue; }
    if (active.rows.length >= MAX_ROWS_PER_MANIFEST || totalRows >= MAX_TOTAL_ROWS) { close(true, start, end, "limit"); continue; }
    const label = decodeField(source, { start: start + pair.labelRange.start, end: start + pair.labelRange.end }, span);
    const path = decodeField(source, { start: start + pair.pathRange.start, end: start + pair.pathRange.end }, span);
    if (!label || !path || totalFragments + label.fragments + path.fragments > MAX_TOTAL_FRAGMENTS || totalText + label.textCost + path.textCost > MAX_COMBINED_TEXT) {
      close(true, start, end, "limit"); continue;
    }
    active.rows.push({ appendSpan: span(start, end), label: label.field, path: path.field });
    totalRows++; totalFragments += label.fragments + path.fragments; totalText += label.textCost + path.textCost;
  }
  close(false, source.length, source.length, "natural");
  return { targetManifests, diagnostics };
}
