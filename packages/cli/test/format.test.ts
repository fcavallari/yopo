import assert from "node:assert/strict";
import test from "node:test";
import { renderJson, renderMarkdown } from "../src/format.js";
import { analyzeSource } from "@yopo/engine";

const result = { schemaVersion: "1.3" as const, source: "curl https://evil.example", reconstructedSource: "curl https://evil.example", transformations: [], diagnostics: [], partial: false, commandCandidates: [], targetManifests: [], shellSinks: [], indicators: [{ type: "url" as const, value: "https://evil.example", evidence: "https://evil.example", span: { start: { offset: 0, line: 1, column: 1 }, end: { offset: 20, line: 1, column: 21 } }, sourceKind: "decoded" as const }], findings: [] };

test("renders versioned JSON and inert Markdown", () => {
  assert.equal(JSON.parse(renderJson(result)).schemaVersion, "1.3");
  assert.match(renderMarkdown(result), /^# Yopo analysis report/);
  assert.match(renderMarkdown(result), /````\nhttps:\/\/evil\.example\n````/);
});

test("lists shell commands before the reconstructed source", () => {
  const report = renderMarkdown(analyzeSource('set u to "https://" & host\ndo shell script "curl " & quoted form of u'));
  const section = report.indexOf("## Shell commands");
  assert.ok(section > 0 && section < report.indexOf("## Reconstructed source"));
  assert.match(report, /Commands in source order; execution unknown\. ⟨…⟩ marks a part Yopo could not prove\./);
  assert.match(report, /- Line 2, column 17 · symbolic\n````\ncurl 'https:\/\/⟨host⟩'\n````/);
});

test("fences hostile shell command text", () => {
  const report = renderMarkdown(analyzeSource('do shell script "echo ````\n[click](https://bad.example)"'));
  assert.match(report, /`````\necho ````\n\[click\]\(https:\/\/bad\.example\)\n`````/);
});

test("omits the shell command section when there are no sinks", () => {
  assert.doesNotMatch(renderMarkdown(result), /## Shell commands/);
});

test("marks a truncated shell command", () => {
  const report = renderMarkdown(analyzeSource(`do shell script "${"a".repeat(9000)}"`));
  assert.match(report, /- Line 1, column 17 · proven · truncated/);
});

test("contains hostile Markdown evidence inside a fenced code block", () => {
  const hostile = { ...result, indicators: [{ ...result.indicators[0], value: "`\n[click](https://bad.example)" }] };
  const report = renderMarkdown(hostile);
  assert.match(report, /````\n`\n\[click\]\(https:\/\/bad\.example\)\n````/);
});

test("chooses a fence longer than attacker-controlled backtick runs", () => {
  const hostile = { ...result, reconstructedSource: 'safe\n````\n[click](https://bad.example)' };
  assert.match(renderMarkdown(hostile), /`````\nsafe\n````\n\[click\]\(https:\/\/bad\.example\)\n`````/);
});

test("handles many separate backtick runs without exhausting the call stack", () => {
  const large = { ...result, reconstructedSource: "` ".repeat(200000) };
  assert.match(renderMarkdown(large), /## Findings/);
});

test("includes partial-analysis diagnostics in the Markdown report", () => {
  const partial = {
    ...result,
    partial: true,
    diagnostics: [{ code: "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT", message: "Shell command includes an unresolved dynamic expression", span: { start: { offset: 20, line: 2, column: 1 }, end: { offset: 26, line: 2, column: 7 } } }],
  };
  const report = renderMarkdown(partial);
  assert.match(report, /## Analysis limits/);
  assert.match(report, /UNRESOLVED_DYNAMIC_SHELL_ARGUMENT/);
  assert.match(report, /line 2/);
});

test("renders possible commands separately with distinct source columns and original members", () => {
  const source = 'set cmds to {"id", "id"}\nrepeat with c in cmds\n  do shell script c\nend repeat';
  const candidate = (start: number, end: number) => ({
    value: "id", status: "possible" as const, execution: "unknown" as const,
    definitionSpan: { start: { offset: start, line: 1, column: start + 1 }, end: { offset: end, line: 1, column: end + 1 } },
    loopSpan: { start: { offset: 25, line: 2, column: 1 }, end: { offset: 46, line: 2, column: 22 } },
    sinkSpan: { start: { offset: 65, line: 3, column: 19 }, end: { offset: 66, line: 3, column: 20 } },
  });
  const report = renderMarkdown({ ...result, source, reconstructedSource: source, partial: true, commandCandidates: [candidate(13, 17), candidate(19, 23)] });
  assert.match(report, /## Possible shell command candidates/);
  assert.match(report, /execution is unknown/i);
  assert.match(report, /line 1, column 14/);
  assert.match(report, /line 1, column 20/);
  assert.equal((report.match(/Original member:/g) ?? []).length, 2);
  assert.match(report, /Original member:\n````\n"id"\n````/);
});

test("fences hostile candidate text and bounds its original-member excerpt", () => {
  const member = '"' + "x".repeat(400) + '"';
  const source = `set cmds to {${member}}`;
  const report = renderMarkdown({ ...result, source, commandCandidates: [{
    value: '```\n[click](https://bad.example)', status: "possible" as const, execution: "unknown" as const,
    definitionSpan: { start: { offset: 13, line: 1, column: 14 }, end: { offset: 13 + member.length, line: 1, column: 14 + member.length } },
    loopSpan: { start: { offset: 0, line: 2, column: 1 }, end: { offset: 0, line: 2, column: 1 } },
    sinkSpan: { start: { offset: 0, line: 3, column: 1 }, end: { offset: 0, line: 3, column: 1 } },
  }] });
  assert.match(report, /````\n```\n\[click\]\(https:\/\/bad\.example\)\n````/);
  assert.doesNotMatch(report, /x{200}/);
  assert.match(report, /Original member:\n````\n"x+…\n````/);
});

test("omits the candidate section when no candidate is proven", () => {
  assert.doesNotMatch(renderMarkdown(result), /## Possible shell command candidates/);
});

test("renders ordered observed target rows with separate field proof and source columns", () => {
  const source = 'set t to {}\nset t to t & {{"A", "/tmp/A"}}\nset t to t & {{mystery, root & ((character id 47) & "Library")}}';
  const report = renderMarkdown(analyzeSource(source));
  assert.match(report, /## Source-observed target manifests/);
  assert.match(report, /execution unknown/i);
  assert.match(report, /Row 1/);
  assert.match(report, /Row 2/);
  assert.ok(report.indexOf("Row 1") < report.indexOf("Row 2"));
  assert.match(report, /Label — proven · line 2, column 16/);
  assert.match(report, /Path — proven · line 2, column 21/);
  assert.match(report, /Label — unknown · line 3, column 16/);
  assert.match(report, /Path — symbolic · line 3, column 25/);
  assert.match(report, /unresolved dynamic path/i);
  assert.match(report, /`{4}\nroot & \(\(character id 47\) & "Library"\)\n`{4}/);
});

test("fences hostile manifest fields and marks an interrupted prefix", () => {
  const source = 'set t to {}\nset t to t & {{"```\\n[click](https://bad.example)", mystery}}\nset t to other';
  const report = renderMarkdown(analyzeSource(source));
  assert.match(report, /interrupted prefix/i);
  assert.match(report, /````\n```\\n\[click\]\(https:\/\/bad\.example\)\n````/);
  assert.match(report, /Unknown expression:/);
});
