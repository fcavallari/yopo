import { evaluateExpression } from "./expressions.js";
import { createSpanLocator } from "./positions.js";
import { concatParts, trimRange, unwrap } from "./target-manifests.js";
import type { Range } from "./target-manifests.js";
import { nonCodeLineStarts, shellContinues, shellPrefix, stripShellTrivia } from "./transform.js";
import type { ShellSink, ShellSinkPart } from "./types.js";

const MAX_SINKS = 512;
const MAX_TEXT = 8_000;
const MAX_PARTS = 256;
const MAX_DEPTH = 32;
const MAX_EXPRESSION = 120;
const MAX_CONTINUATION = 64;

type Parts = ShellSinkPart[];
interface Scope { env: Map<string, Parts>; stable: Map<string, Parts>; constants: Map<string, string>; shadowed: Set<string>; }

const CONSTANTS: Record<string, string> = { space: " ", tab: "\t", return: "\r", linefeed: "\n", quote: '"' };
const BLOCK_LINE = /^\s*(?:if|else|repeat|try|tell|on|end|considering|ignoring|using|with\s+(?:timeout|transaction)|to\s+[A-Za-z_]\w*\s*(?:\(|$))\b/i;
const IDENTIFIER = /^[A-Za-z_]\w*$/;

const text = (value: string): ShellSinkPart => ({ kind: "text", value });
function dynamic(expression: string): ShellSinkPart {
  const compact = expression.replace(/\s+/g, " ").trim();
  return { kind: "dynamic", expression: compact.length > MAX_EXPRESSION ? `${compact.slice(0, MAX_EXPRESSION)}…` : compact };
}

function merge(parts: Parts): Parts {
  const merged: Parts = [];
  for (const part of parts) {
    const last = merged.at(-1);
    if (part.kind === "text" && last?.kind === "text") merged[merged.length - 1] = text(last.value + part.value);
    else merged.push(part);
  }
  return merged;
}

const textLength = (parts: Parts): number => parts.reduce((sum, part) => sum + (part.kind === "text" ? part.value.length : part.expression.length + 2), 0);
const shellQuote = (value: string): string => `'${value.replace(/'/g, "'\\''")}'`;

/** Evaluates an AppleScript expression into proven text and unproven expressions, without guessing values. */
function evaluate(source: string, range: Range, scope: Scope, depth = 0): Parts {
  const expression = source.slice(range.start, range.end);
  if (depth > MAX_DEPTH || range.start >= range.end) return [dynamic(expression)];
  const segments = concatParts(source, range);
  if (segments && segments.length > 1) return merge(segments.flatMap(segment => evaluate(source, segment, scope, depth + 1)));
  const inner = unwrap(source, range);
  if (inner) return evaluate(source, inner, scope, depth + 1);
  const result = evaluateExpression(expression, { start: { offset: 0, line: 1, column: 1 }, end: { offset: 0, line: 1, column: 1 } });
  if (result.resolved && result.value !== undefined) return [text(String(result.value))];
  const name = expression.toLowerCase();
  if (Object.hasOwn(CONSTANTS, name)) return [text(CONSTANTS[name])];
  if (IDENTIFIER.test(expression)) {
    const known = scope.env.get(name) ?? scope.stable.get(name);
    if (known) return known;
    const constant = !scope.shadowed.has(name) ? scope.constants.get(name) : undefined;
    return constant === undefined ? [dynamic(expression)] : [text(constant)];
  }
  const own = /^my\s+([A-Za-z_]\w*)$/i.exec(expression);
  if (own) {
    const constant = scope.constants.get(own[1].toLowerCase());
    return constant === undefined ? [dynamic(expression)] : [text(constant)];
  }
  const quoted = /^quoted\s+form\s+of\s+/i.exec(expression);
  if (quoted) {
    const value = evaluate(source, trimRange(source, range.start + quoted[0].length, range.end), scope, depth + 1);
    if (value.every(part => part.kind === "text")) return [text(shellQuote(value.map(part => (part as { value: string }).value).join("")))];
    return merge([text("'"), ...value, text("'")]);
  }
  return [dynamic(expression)];
}

const evaluateText = (expression: string, scope: Scope): Parts => {
  const cleaned = stripShellTrivia(expression);
  return evaluate(cleaned, trimRange(cleaned, 0, cleaned.length), scope);
};

const withoutStrings = (line: string): string => line.replace(/"(?:[^"\\]|\\.)*"/g, '""');
const names = (text: string): string[] => [...text.matchAll(/[A-Za-z_]\w*/g)].map(match => match[0].toLowerCase());

/** Properties declared once with a static value and never assigned anywhere become constants. */
function constantProperties(lines: string[], blocked: Set<number>): { constants: Map<string, string>; globals: Set<string> } {
  const declared = new Map<string, string[]>();
  const assigned = new Set<string>();
  const globals = new Set<string>();
  lines.forEach((raw, index) => {
    if (blocked.has(index + 1)) return;
    const line = raw.replace(/\r$/, "");
    const property = /^\s*property\s+([A-Za-z_]\w*)\s*:\s*(.+?)\s*$/i.exec(line);
    if (property) declared.set(property[1].toLowerCase(), [...(declared.get(property[1].toLowerCase()) ?? []), property[2]]);
    const code = withoutStrings(line);
    for (const match of code.matchAll(/\bset\s+(.+?)\s+to\b/gi)) names(match[1]).forEach(name => assigned.add(name));
    const copy = /\bcopy\s+.+\s+to\s+(.+)$/i.exec(code);
    if (copy) names(copy[1]).forEach(name => assigned.add(name));
    for (const match of code.matchAll(/\brepeat\s+with\s+([A-Za-z_]\w*)/gi)) assigned.add(match[1].toLowerCase());
    const caught = /^\s*on\s+error\b(.*)$/i.exec(code);
    if (caught) names(caught[1]).forEach(name => assigned.add(name));
    const global = /^\s*global\s+(.+)$/i.exec(code);
    if (global) names(global[1]).forEach(name => globals.add(name));
  });
  const constants = new Map<string, string>();
  for (const [name, values] of declared) {
    globals.add(name);
    if (values.length !== 1 || assigned.has(name)) continue;
    const result = evaluateExpression(stripShellTrivia(values[0]).trim(), { start: { offset: 0, line: 1, column: 1 }, end: { offset: 0, line: 1, column: 1 } });
    if (result.resolved && result.value !== undefined && String(result.value).length <= MAX_TEXT) constants.set(name, String(result.value));
  }
  return { constants, globals };
}

const OPENS_BLOCK = /^(?:if\b.*\bthen|repeat\b.*|try|tell\b(?!.*\bto\b).*|considering\b.*|ignoring\b.*|using\s+terms\s+from\b.*|with\s+(?:timeout|transaction)\b.*)$/i;
const CLOSES_BLOCK = /^end(?:\s+(?:if|repeat|try|tell|considering|ignoring|using|timeout|transaction))?$/i;
const codeOnly = (line: string): string => withoutStrings(line).replace(/\s*(?:--|#).*$/, "").replace(/\(\*.*?\*\)/g, " ").trim();

interface Regions {
  /** Region of each line: "top" or "handler:<line>". */
  regionAt: string[];
  /** Handler parameters and local/global names; they hide properties. */
  shadow: Map<string, Set<string>>;
  /** Regions whose block structure could not be followed; no single assignments or constants there. */
  unreliable: Set<string>;
  /** Lines whose `set x to` is the only assignment of x in its region, made outside any block. */
  single: Set<number>;
}

/**
 * Splits the source into handler regions and finds assignments that hold for the rest of their region.
 * Any closer without a recognized opener marks the region unreliable, so a missed opener fails closed.
 */
function scanRegions(lines: string[], blocked: Set<number>): Regions {
  const regionAt: string[] = [];
  const shadow = new Map<string, Set<string>>([["top", new Set()]]);
  const unreliable = new Set<string>();
  const counts = new Map<string, number>();
  const candidates: Array<{ key: string; region: string; line: number }> = [];
  let region = "top"; let handler: string | undefined; let depth = 0;
  lines.forEach((raw, index) => {
    regionAt[index] = region;
    if (blocked.has(index + 1)) return;
    const line = codeOnly(raw.replace(/\r$/, ""));
    const opened = handlerParameters(line);
    if (opened && handler === undefined) {
      handler = opened.name; region = `handler:${index}`; depth = 0;
      regionAt[index] = region; shadow.set(region, new Set(opened.parameters));
      return;
    }
    if (handler !== undefined && depth === 0 && (new RegExp(`^end\\s+${handler}\\b`, "i").test(line) || /^end$/i.test(line))) {
      handler = undefined; region = "top"; depth = 0;
      return;
    }
    const declaration = /^(?:local|global)\s+(.+)$/i.exec(line);
    if (declaration && handler !== undefined) names(declaration[1]).forEach(name => shadow.get(region)!.add(name));
    const targets: string[] = [];
    for (const match of line.matchAll(/\bset\s+(.+?)\s+to\b/gi)) targets.push(...names(match[1]));
    const copy = /\bcopy\s+.+\s+to\s+(.+)$/i.exec(line);
    if (copy) targets.push(...names(copy[1]));
    for (const match of line.matchAll(/\brepeat\s+with\s+([A-Za-z_]\w*)/gi)) targets.push(match[1].toLowerCase());
    const caught = /^on\s+error\b(.*)$/i.exec(line);
    if (caught) targets.push(...names(caught[1]));
    for (const name of targets) counts.set(`${region}:${name}`, (counts.get(`${region}:${name}`) ?? 0) + 1);
    const simple = /^set\s+([A-Za-z_]\w*)\s+to\b/i.exec(line);
    if (simple && depth === 0) candidates.push({ key: `${region}:${simple[1].toLowerCase()}`, region, line: index });
    if (/^end\b/i.test(line)) { if (CLOSES_BLOCK.test(line) && depth > 0) depth--; else unreliable.add(region); }
    else if (OPENS_BLOCK.test(line)) depth++;
  });
  const single = new Set(candidates.filter(candidate => counts.get(candidate.key) === 1 && !unreliable.has(candidate.region)).map(candidate => candidate.line));
  return { regionAt, shadow, unreliable, single };
}

function handlerParameters(line: string): { name: string; parameters: string[] } | undefined {
  const handler = /^\s*(?:on|to)\s+([A-Za-z_]\w*)\b(.*)$/i.exec(line);
  if (!handler || /^error$/i.test(handler[1])) return undefined;
  const rest = handler[2];
  const grouped = /^\s*\(([^)]*)\)/.exec(rest);
  if (grouped) return { name: handler[1].toLowerCase(), parameters: names(grouped[1]) };
  const single = /^\s+([A-Za-z_]\w*)\s*$/.exec(rest);
  return { name: handler[1].toLowerCase(), parameters: single ? [single[1].toLowerCase()] : [] };
}

function finish(parts: Parts, span: ShellSink["span"]): ShellSink {
  let truncated = false;
  let kept = parts;
  if (kept.length > MAX_PARTS) { kept = kept.slice(0, MAX_PARTS); truncated = true; }
  if (textLength(kept) > MAX_TEXT) {
    const limited: Parts = []; let used = 0;
    for (const part of kept) {
      const cost = part.kind === "text" ? part.value.length : part.expression.length + 2;
      if (used + cost > MAX_TEXT) {
        if (part.kind === "text") limited.push(text(part.value.slice(0, MAX_TEXT - used)));
        break;
      }
      limited.push(part); used += cost;
    }
    kept = limited; truncated = true;
  }
  const hasText = kept.some(part => part.kind === "text");
  const hasDynamic = kept.some(part => part.kind === "dynamic");
  return {
    span,
    status: hasDynamic ? (hasText ? "symbolic" : "unknown") : "proven",
    execution: "unknown",
    command: kept.map(part => part.kind === "text" ? part.value : `⟨${part.expression}⟩`).join(""),
    parts: kept,
    truncated,
  };
}

/** Lists each do shell script in source order with its argument rendered from proven text and unproven expressions. */
export function extractShellSinks(source: string): ShellSink[] {
  const span = createSpanLocator(source);
  const lines = source.split("\n");
  const lineStarts = [0];
  for (let index = 0; index < lines.length - 1; index++) lineStarts.push(lineStarts[index] + lines[index].length + 1);
  const blocked = nonCodeLineStarts(source);
  const { constants, globals } = constantProperties(lines, blocked);
  const { regionAt, shadow, unreliable, single } = scanRegions(lines, blocked);
  const stableByRegion = new Map<string, Map<string, Parts>>();
  const scope: Scope = { env: new Map(), stable: new Map(), constants, shadowed: new Set() };
  let region: string | undefined;
  const sinks: ShellSink[] = [];
  for (let current = 0; current < lines.length && sinks.length < MAX_SINKS; current++) {
    if (blocked.has(current + 1)) continue;
    const line = lines[current].replace(/\r$/, "");
    if (regionAt[current] !== region) {
      region = regionAt[current];
      if (!stableByRegion.has(region)) stableByRegion.set(region, new Map());
      scope.stable = stableByRegion.get(region)!;
      scope.shadowed = shadow.get(region) ?? new Set();
      scope.constants = unreliable.has(region) ? new Map() : constants;
      scope.env.clear();
    }
    if (BLOCK_LINE.test(line)) scope.env.clear();

    const shell = shellPrefix(line);
    let last = current;
    if (shell) {
      let expression = lines[current].slice(shell.end);
      while (shellContinues(expression) && last + 1 < lines.length && last - current < MAX_CONTINUATION) expression += "\n" + lines[++last];
      const start = lineStarts[current] + shell.end;
      const argument = expression.replace(/\s+$/, "");
      sinks.push(finish(evaluateText(argument, scope), span(start, start + argument.length)));
    }

    const assignment = /^\s*set\s+([A-Za-z_]\w*)\s+to\s+(.+)$/i.exec(line);
    const copy = /^\s*copy\s+.+?\s+to\s+([A-Za-z_]\w*)\s*$/i.exec(withoutStrings(line));
    if (assignment) {
      const target = assignment[1].toLowerCase();
      scope.env.delete(target);
      if (!shell && !globals.has(target) && !shellContinues(assignment[2])) {
        const value = evaluateText(assignment[2], scope);
        if (value.some(part => part.kind === "text") && textLength(value) <= MAX_TEXT && value.length <= MAX_PARTS) {
          scope.env.set(target, value);
          if (single.has(current)) scope.stable.set(target, value);
        }
      }
    } else if (copy) scope.env.delete(copy[1].toLowerCase());
    else if (/^\s*(?:copy|set)\b/i.test(line)) scope.env.clear();
    current = last;
  }
  return sinks;
}
