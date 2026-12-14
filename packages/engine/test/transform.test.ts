import assert from "node:assert/strict";
import test from "node:test";

import { transformSource } from "../src/transform.js";

test("reports possible loop shell commands only after a safe complete body", () => {
  const source = [
    'set cmds to {"id", (character id 119) & "hoami"}',
    'repeat with c in cmds',
    '  try',
    '    set out to do shell script c -- note',
    '    if length of out is 36 then',
    '      if out contains "-" then',
    '        return out',
    '      end if',
    '    end if',
    '  end try',
    'end repeat',
  ].join("\n");
  const result = transformSource(source);
  const candidates = result.commandCandidates;
  assert.deepEqual(candidates.map(item => [item.value, item.status, item.execution]), [
    ["id", "possible", "unknown"], ["whoami", "possible", "unknown"],
  ]);
  assert.deepEqual(candidates.map(item => source.slice(item.definitionSpan.start.offset, item.definitionSpan.end.offset)), ['"id"', '(character id 119) & "hoami"']);
  assert.ok(candidates.every(item => source.slice(item.sinkSpan.start.offset, item.sinkSpan.end.offset) === "c"));
  assert.ok(candidates.every(item => item.loopSpan.start.line === 2 && item.sinkSpan.start.line === 4));
  assert.match(result.text, /do shell script c -- note/);
  assert.equal(result.partial, true);
});

test("rejects a candidate set when a later iteration could see a mutation", () => {
  const source = 'set cmds to {"id", "whoami"}\nrepeat with c in cmds\n  do shell script c\n  set item 2 of cmds to "evil"\nend repeat';
  assert.deepEqual(transformSource(source).commandCandidates, []);
});

test("rejects an unconditional return that makes later list members unreachable", () => {
  const source = 'set cmds to {"id", "whoami"}\nrepeat with c in cmds\n  set out to do shell script c\n  return out\nend repeat';
  assert.deepEqual(transformSource(source).commandCandidates, []);
});

test("does not trust a loop after a skipped block-comment closing line", () => {
  const source = 'set cmds to {"id", "whoami"}\n(* note\n*) set item 2 of cmds to "evil"\nrepeat with c in cmds\n  do shell script c\nend repeat';
  assert.deepEqual(transformSource(source).commandCandidates, []);
});

test("rejects unsupported loop syntax and unknown statements", () => {
  for (const body of [
    '  set c to "evil"\n  do shell script c',
    '  do shell script c & suffix',
    '  do shell script c\n  my mutate(cmds)',
    '  repeat with d in cmds\n    do shell script d\n  end repeat',
  ]) {
    const source = `set cmds to {"id", "whoami"}\nrepeat with c in cmds\n${body}\nend repeat`;
    assert.deepEqual(transformSource(source).commandCandidates, [], body);
  }
});

test("preserves duplicate values, exact CRLF offsets, and contents-of syntax", () => {
  const source = 'set cmds to { "id", "id" }\r\nrepeat with c in cmds\r\n  do shell script contents of c\r\nend repeat';
  const candidates = transformSource(source).commandCandidates;
  assert.equal(candidates.length, 2);
  assert.deepEqual(candidates.map(item => item.definitionSpan.start.column), [15, 21]);
  assert.ok(candidates.every(item => source.slice(item.sinkSpan.start.offset, item.sinkSpan.end.offset) === "contents of c"));
});

test("does not claim candidates from incomplete, non-text, or oversized loops", () => {
  const loops = [
    'set cmds to {42}\nrepeat with c in cmds\n  do shell script c\nend repeat',
    'set cmds to {"id"}\nrepeat with c in cmds\n  do shell script c',
    `set cmds to {${Array(33).fill('"id"').join(",")}}\nrepeat with c in cmds\n  do shell script c\nend repeat`,
    `set cmds to {"id"}\nrepeat with c in cmds\n${"\n".repeat(101)}  do shell script c\nend repeat`,
  ];
  for (const source of loops) assert.deepEqual(transformSource(source).commandCandidates, []);
  assert.deepEqual(transformSource('set cmds to {"id"}\nrepeat with c in cmds\n  do shell script c\nend repeat', 0).commandCandidates, []);
});

test("caps decoded candidate characters and total candidate count", () => {
  const loop = (name: string, members: string[]) => `set ${name} to {${members.map(value => JSON.stringify(value)).join(",")}}\nrepeat with c in ${name}\n  do shell script c\nend repeat`;
  const withinChars = loop("cmds", ["x".repeat(50_000), "y".repeat(50_000)]);
  assert.equal(transformSource(withinChars).commandCandidates.length, 2);
  const beyondChars = loop("cmds", ["x".repeat(50_000), "y".repeat(50_001)]);
  assert.deepEqual(transformSource(beyondChars).commandCandidates, []);

  const source = Array.from({ length: 9 }, (_, index) => loop(`cmds${index}`, Array(32).fill("id"))).join("\n");
  const candidates = transformSource(source).commandCandidates;
  assert.equal(candidates.length, 256);
  assert.equal(candidates.at(-1)?.loopSpan.start.line, 30);
});

test("ignores loop-looking text inside a multiline string", () => {
  const source = 'set note to "set cmds to {\\"id\\"}\nrepeat with c in cmds\ndo shell script c\nend repeat"';
  assert.deepEqual(transformSource(source).commandCandidates, []);
});

test("propagates a proven assignment into a shell-sink reference", () => {
  const result = transformSource('set x to "cu" & "rl"\ndo shell script x');
  assert.match(result.text, /do shell script "curl"/);
  assert.equal(result.transformations.length, 2);
});

test("does not propagate a variable after an unresolved reassignment", () => {
  const result = transformSource('set x to "curl"\nset x to unknown\ndo shell script x');
  assert.match(result.text, /do shell script x/);
});

test("bounds recursively reconstructed values at three layers", () => {
  const result = transformSource('set a to base64 "VjFST1YyVlhTa0pRVkRBOQ=="\nset b to base64 a\nset c to base64 b\nset d to base64 c');
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_DEPTH"));
  assert.equal(result.partial, true);
});

test("does not substitute identifiers inside literals or decoder keywords", () => {
  const result = transformSource('set x to "curl"\nset y to "x"\nset base64 to "oops"\nset z to base64 "Y3VybA=="');
  assert.match(result.text, /set y to "x"/);
  assert.match(result.text, /set z to "curl"/);
  assert.equal(result.transformations.find(item => item.original === '"x"')?.decoded, "x");
});

test("allows a variable whose name is also a decoder keyword", () => {
  const result = transformSource('set hex to "curl"\nset cmd to hex\ndo shell script cmd');
  assert.match(result.text, /do shell script "curl"/);
});

test("uses a base64-named variable in a concatenation", () => {
  const result = transformSource('set base64 to "curl"\nset cmd to base64 & " https://x.test"\ndo shell script cmd');
  assert.match(result.text, /do shell script "curl https:\/\/x\.test"/);
});

test("stops variable expansion before reconstructed text becomes huge", () => {
  const source = `set a to "${"x".repeat(10_000)}"\nset b to ${Array(120).fill("a").join(" & ")}`;
  const result = transformSource(source);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_SIZE"));
  assert.ok(result.text.length < 100_000);
});

test("reveals a static shell fragment while preserving a dynamic operand", () => {
  const source = 'do shell script ((character id 99) & (ASCII character 97) & "t ") & quoted form of target';
  const result = transformSource(source);
  assert.match(result.text, /do shell script "cat " & quoted form of target/);
  assert.equal(result.transformations.filter(item => item.technique === "static-fragment").length, 1);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("records ordered target rows with exact original field spans and independent proof", () => {
  const source = 'set Targets to {}\r\nset targets to TARGETS & {{"A", "/tmp/A"}}\r\nset targets to targets & {{(string id {66}), root & ((character id 47) & "Library")}}';
  const result = transformSource(source);
  assert.equal(result.targetManifests.length, 1);
  const manifest = result.targetManifests[0];
  assert.equal(manifest.status, "observed");
  assert.equal(manifest.execution, "unknown");
  assert.equal(manifest.interrupted, false);
  assert.equal(manifest.rows.length, 2);
  assert.deepEqual(manifest.rows.map(row => [row.label.status, row.path.status]), [["proven", "proven"], ["proven", "symbolic"]]);
  assert.equal(manifest.rows[0].label.value, "A");
  assert.equal(manifest.rows[0].path.value, "/tmp/A");
  assert.equal(manifest.rows[1].label.value, "B");
  assert.equal(manifest.rows[1].path.expression, 'root & ((character id 47) & "Library")');
  assert.deepEqual(manifest.rows[1].path.fragments?.map(fragment => fragment.value), ["/Library"]);
  for (const row of manifest.rows) for (const field of [row.label, row.path]) {
    assert.equal(source.slice(field.span.start.offset, field.span.end.offset), field.expression);
  }
  assert.equal(manifest.rows[0].appendSpan.start.line, 2);
  assert.equal(manifest.rows[1].path.span.start.line, 3);
  assert.equal(result.partial, false);
});

test("keeps unknown and numeric-left fields from becoming proven paths", () => {
  const source = 'set t to {}\nset t to t & {{mystery, "/safe"}}\nset t to t & {{"n", 1 & "x"}}';
  const rows = transformSource(source).targetManifests[0].rows;
  assert.equal(rows[0].label.status, "unknown");
  assert.equal(rows[0].label.value, undefined);
  assert.equal(rows[0].label.fragments, undefined);
  assert.equal(rows[0].path.value, "/safe");
  assert.equal(rows[1].path.status, "symbolic");
  assert.equal(rows[1].path.value, undefined);
  assert.deepEqual(rows[1].path.fragments?.map(fragment => fragment.value), ["x"]);
});

test("interrupts accepted target prefixes and only a fresh initializer resumes", () => {
  const source = 'set t to {}\nset t to t & {{"a", "p"}}\nset t to other\nset t to t & {{"stale", "p"}}\nset t to {}\nset t to t & {{"b", "q"}}';
  const result = transformSource(source);
  assert.deepEqual(result.targetManifests.map(manifest => [manifest.interrupted, manifest.rows.map(row => row.label.value)]), [[true, ["a"]], [false, ["b"]]]);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_INTERRUPTED" && item.span?.start.line === 3));
});

test("does not report a benign zero-row initializer followed by unrelated code", () => {
  for (const source of ['set t to {}\nset x to "other"', 'set t to {}\n(* comment begins\ncomment ends *)\nset x to "other"']) {
    const result = transformSource(source);
    assert.deepEqual(result.targetManifests, []);
    assert.equal(result.diagnostics.some(item => item.code.startsWith("TARGET_MANIFEST")), false);
    assert.equal(result.partial, false);
  }
});

test("treats comment barriers and malformed appends conservatively", () => {
  for (const barrier of [
    'set t to t & {{"bad", "p", "extra"}}',
    'set item 1 of t to "bad"',
    'copy t to aliasT',
    'my handler()',
    'if flag then',
    '(* open',
    '(* hidden *) set t to other',
  ]) {
    const source = `set t to {}\nset t to t & {{"good", "p"}}\n${barrier}\nset t to t & {{"stale", "p"}}`;
    const result = transformSource(source);
    assert.deepEqual(result.targetManifests[0].rows.map(row => row.label.value), ["good"], barrier);
    assert.equal(result.targetManifests[0].interrupted, true, barrier);
    assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_INTERRUPTED"), barrier);
  }
  const quoted = transformSource('set note to "set t to {}"\n-- set t to {}\nset t to {}\n(* quiet *)\nset t to t & {{"ok", "p"}}');
  assert.deepEqual(quoted.targetManifests.map(item => item.rows[0].label.value), ["ok"]);
  assert.equal(quoted.partial, false);
});

test("caps rows and retains only the accepted prefix", () => {
  const rows = Array.from({ length: 65 }, (_, index) => `set t to t & {{"${index}", "p"}}`);
  const result = transformSource(['set t to {}', ...rows].join('\n'));
  assert.equal(result.targetManifests[0].rows.length, 64);
  assert.equal(result.targetManifests[0].interrupted, true);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT" && item.span?.start.line === 66));
});

test("caps decoded field text without publishing a partial row", () => {
  const source = `set t to {}\nset t to t & {{"good", "p"}}\nset t to t & {{"bad", "${"x".repeat(4097)}"}}`;
  const result = transformSource(source);
  assert.deepEqual(result.targetManifests[0].rows.map(row => row.label.value), ["good"]);
  assert.equal(result.targetManifests[0].interrupted, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT"));
});

test("caps a malformed oversized candidate even before a row was accepted", () => {
  const source = `set t to {}\nset t to t & {{"x", "${"x".repeat(16_385)}"}}`;
  const result = transformSource(source);
  assert.deepEqual(result.targetManifests, []);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT" && item.span?.start.line === 2));
});

test("caps fragments and delimiter depth without publishing unproved rows", () => {
  const manyFragments = Array.from({ length: 129 }, () => 'base & "x"').join(' & ');
  const deepField = `${"(".repeat(31)}"x"${")".repeat(31)}`;
  for (const field of [manyFragments, deepField]) {
    const result = transformSource(`set t to {}\nset t to t & {{"good", "p"}}\nset t to t & {{"bad", ${field}}}`);
    assert.deepEqual(result.targetManifests[0].rows.map(row => row.label.value), ["good"]);
    assert.equal(result.targetManifests[0].interrupted, true);
    assert.equal(result.partial, true);
    assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT" || item.code === "TARGET_MANIFEST_INTERRUPTED"));
  }
});

test("caps total rows across naturally closed manifests", () => {
  const chain = (name: string, count: number) => ['set t to {}', ...Array.from({ length: count }, (_, index) => `set t to t & {{"${name}${index}", "p"}}`)];
  const source = [...chain('a', 64), ...chain('b', 64), ...chain('c', 64), ...chain('d', 64), ...chain('e', 1)].join('\n');
  const result = transformSource(source);
  assert.deepEqual(result.targetManifests.map(item => item.rows.length), [64, 64, 64, 64]);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT"));
});

test("caps manifest count at sixteen", () => {
  const source = Array.from({ length: 17 }, (_, index) => `set t to {}\nset t to t & {{"${index}", "p"}}`).join('\n');
  const result = transformSource(source);
  assert.equal(result.targetManifests.length, 16);
  assert.equal(result.targetManifests[15].rows[0].label.value, "15");
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT"));
});

test("caps aggregate proven fragments before the next row", () => {
  const field = Array.from({ length: 32 }, () => 'base & "x"').join(' & ');
  const chain = (count: number) => ['set t to {}', ...Array.from({ length: count }, () => `set t to t & {{"a", ${field}}}`)];
  const result = transformSource([...chain(64), ...chain(64), ...chain(1)].join('\n'));
  assert.deepEqual(result.targetManifests.map(item => item.rows.length), [64, 64]);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT"));
});

test("caps combined emitted field text before the next row", () => {
  const row = `set t to t & {{"a", "${"x".repeat(4000)}"}}`;
  const result = transformSource(['set t to {}', ...Array(20).fill(row)].join('\n'));
  assert.ok(result.targetManifests[0].rows.length > 0);
  assert.ok(result.targetManifests[0].rows.length < 20);
  assert.equal(result.targetManifests[0].interrupted, true);
  assert.ok(result.diagnostics.some(item => item.code === "TARGET_MANIFEST_LIMIT"));
});

test("reveals non-overlapping literal groups inside a list", () => {
  const source = 'set commands to {((character id 99) & "url"), ((character id 105) & "d")}';
  const result = transformSource(source);
  assert.match(result.text, /\{"curl", "id"\}/);
  assert.deepEqual(result.transformations.map(item => item.decoded), ["curl", "id"]);
});

test("does not decode groups inside comments or strings", () => {
  const source = '-- (character id 99)\nset x to "(character id 98)"\n(* (character id 97) *)\ndo shell script (character id 100)';
  const result = transformSource(source);
  assert.match(result.text, /^-- \(character id 99\)/);
  assert.match(result.text, /\(\* \(character id 97\) \*\)/);
  assert.match(result.text, /set x to "\(character id 98\)"/);
  assert.match(result.text, /do shell script "d"/);
});

test("does not duplicate a whole assignment transformation with its inner group", () => {
  const result = transformSource('set x to ((character id 99) & "at")');
  assert.equal(result.text, 'set x to "cat"');
  assert.equal(result.transformations.length, 1);
});

test("decodes a grouped base64 literal inside a dynamic shell argument", () => {
  const result = transformSource('do shell script (base64 "Y3VybA==") & suffix');
  assert.match(result.text, /do shell script "curl" & suffix/);
  assert.equal(result.partial, true);
});

test("bounds scanning of deeply nested groups", () => {
  const source = `${"(".repeat(20_000)}character id 99${")".repeat(20_000)}`;
  const started = performance.now();
  const result = transformSource(source);
  assert.ok(performance.now() - started < 2_500, "deep nesting should not trigger quadratic evaluation");
  assert.ok(result.transformations.length <= 1);
  assert.ok(result.text.length < source.length);
});

test("does not treat decoder words inside a grouped string as code", () => {
  const source = 'do shell script ("character id 99") & suffix';
  const result = transformSource(source);
  assert.equal(result.text, source);
  assert.equal(result.transformations.length, 0);
  assert.equal(result.partial, true);
});

test("marks a multiline dynamic shell argument as partial", () => {
  const source = 'do shell script ((character id 99) &\n "at ") & target';
  const result = transformSource(source);
  assert.match(result.text, /do shell script "cat " & target/);
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("does not mark a static shell argument partial because of a trailing comment", () => {
  const result = transformSource('do shell script ((character id 99) & "at") -- note');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "cat" -- note/);
});

test("does not mark a static shell argument partial because of a block comment", () => {
  const result = transformSource('do shell script ((character id 99) & "at") (* note (* nested *) *)');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "cat" \(\* note/);
});

test("finds a dynamic shell argument after an AppleScript continuation", () => {
  const result = transformSource('do shell script ¬\n ((character id 99) & "at") & target');
  assert.equal(result.partial, true);
  assert.ok(result.diagnostics.some(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT"));
});

test("honors maxDepth for isolated static fragments", () => {
  const source = 'do shell script (character id 99) & target';
  const result = transformSource(source, 0);
  assert.equal(result.text, source);
  assert.equal(result.transformations.length, 0);
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_DEPTH"));
});

test("does not mistake shell text inside a string for a shell statement", () => {
  const result = transformSource('set note to "do shell script " & (character id 99) & target');
  assert.equal(result.partial, false);
  assert.match(result.text, /set note to "do shell script " & "c" & target/);
});

test("does not treat administrator privileges as part of a static shell command", () => {
  const result = transformSource('do shell script ((character id 99) & "at") with administrator privileges');
  assert.equal(result.partial, false);
  assert.match(result.text, /do shell script "c" & "at"|do shell script "cat" with administrator privileges/);
});

test("preserves call parentheses around a reconstructed argument", () => {
  const result = transformSource('my decode((character id 99))');
  assert.equal(result.text, 'my decode("c")');
});

test("ignores hash comments and resumes scanning on the next line", () => {
  const result = transformSource('# "\ndo shell script (character id 99) & target');
  assert.match(result.text, /^# "\ndo shell script "c" & target/);
  assert.equal(result.partial, true);
});

test("does not recheck a dense non-shell line for every fragment", () => {
  const source = `return {${Array(20_000).fill("(character id 99)").join(", ")}}`;
  const started = performance.now();
  const result = transformSource(source);
  assert.ok(performance.now() - started < 1_000, "dense non-shell lines should be scanned once");
  assert.equal(result.transformations.length, 20_000);
});

test("marks an entirely dynamic shell argument as partial", () => {
  const result = transformSource('do shell script target');
  assert.equal(result.text, 'do shell script target');
  assert.equal(result.partial, true);
  assert.equal(result.diagnostics.filter(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT").length, 1);
  assert.equal(result.diagnostics[0]?.span?.start.column, 17);
});

test("reveals a proven shell prefix without inventing a dynamic suffix", () => {
  const result = transformSource('set prefix to "curl "\ndo shell script prefix & target');
  assert.match(result.text, /do shell script "curl " & target/);
  assert.equal(result.partial, true);
  assert.ok(result.transformations.some(item => item.technique === "variable-propagation" && item.original === "prefix"));
});

test("resolves a shell concatenation when every operand is proven", () => {
  const result = transformSource('set prefix to "cu"\ndo shell script prefix & "rl"');
  assert.match(result.text, /do shell script "curl"/);
  assert.equal(result.partial, false);
});

test("does not reuse an invalidated shell variable or rewrite quoted text", () => {
  const result = transformSource('set prefix to "curl "\nset prefix to unknown\ndo shell script "prefix " & prefix -- prefix');
  assert.match(result.text, /do shell script "prefix " & prefix -- prefix/);
  assert.equal(result.partial, true);
});

test("does not substitute a variable name inside a shell modifier", () => {
  const result = transformSource('set administrator to "bad"\ndo shell script "echo ok" with administrator privileges');
  assert.match(result.text, /do shell script "echo ok" with administrator privileges/);
  assert.equal(result.partial, false);
});

test("keeps a shell modifier intact before a trailing comment", () => {
  const result = transformSource('set administrator to "bad"\ndo shell script "echo ok" with administrator privileges -- note');
  assert.match(result.text, /do shell script "echo ok" with administrator privileges -- note/);
  assert.equal(result.partial, false);
});

test("does not carry a proven value across conditional control flow", () => {
  const result = transformSource('set command to "curl "\nif flag then\n  set command to unknown\nend if\ndo shell script command & target');
  assert.match(result.text, /do shell script command & target/);
  assert.equal(result.partial, true);
});

test("propagates a proven variable named like a decoder when used as an operand", () => {
  const result = transformSource('set base64 to "curl "\ndo shell script base64 & target');
  assert.match(result.text, /do shell script "curl " & target/);
  assert.equal(result.partial, true);
});

test("does not rewrite a decoder operator as a variable", () => {
  const result = transformSource('set base64 to "bad"\ndo shell script base64 "Y3VybA==" & target');
  assert.match(result.text, /do shell script base64 "Y3VybA==" & target/);
  assert.equal(result.partial, true);
});

test("marks a dynamic shell argument on a continuation line as partial", () => {
  const result = transformSource('do shell script ¬\n target');
  assert.equal(result.partial, true);
  assert.equal(result.diagnostics.filter(item => item.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT").length, 1);
});

test("does not mark a literal continuation shell argument as partial", () => {
  const result = transformSource('do shell script ¬\n "echo ok"');
  assert.equal(result.partial, false);
});

test("ignores shell-looking text inside a multiline block comment", () => {
  const result = transformSource('(*\ndo shell script target\n*)');
  assert.equal(result.partial, false);
  assert.equal(result.diagnostics.length, 0);
});

test("does not replace an AppleScript coercion type with a variable", () => {
  const result = transformSource('set text to "curl"\ndo shell script target as text');
  assert.match(result.text, /do shell script target as text/);
  assert.equal(result.partial, true);
});

test("does not treat a line inside a multiline string as a shell statement", () => {
  const result = transformSource('set note to "first line\ndo shell script target\nlast line"');
  assert.equal(result.partial, false);
  assert.equal(result.diagnostics.length, 0);
});

test("bounds analysis time for a shell line padded with spaces", () => {
  const started = performance.now();
  const result = transformSource('do shell script target' + ' '.repeat(120_000));
  assert.ok(performance.now() - started < 2_000, "whitespace padding must not cause quadratic work");
  assert.equal(result.partial, true);
});

test("keeps administrator modifier when another shell parameter follows", () => {
  const result = transformSource('set administrator to "curl"\ndo shell script "echo ok" with administrator privileges without altering line endings');
  assert.match(result.text, /with administrator privileges without altering line endings/);
});

test("does not replace an object property as if it were a standalone variable", () => {
  const result = transformSource('set prefix to "curl"\ndo shell script prefix of config');
  assert.match(result.text, /do shell script prefix of config/);
  assert.equal(result.partial, true);
});

test("does not replace the object named after a property access", () => {
  const result = transformSource('set config to "curl"\ndo shell script prefix of config');
  assert.match(result.text, /do shell script prefix of config/);
  assert.equal(result.partial, true);
});

test("can still resolve quoted form of a proven variable", () => {
  const result = transformSource('set target to "hello"\ndo shell script quoted form of target');
  assert.match(result.text, /do shell script "'hello'"/);
  assert.equal(result.partial, false);
});

test("marks CRLF shell commands with unknown arguments as partial", () => {
  const result = transformSource('do shell script target\r\n');
  assert.equal(result.partial, true);
  assert.equal(result.diagnostics[0]?.code, "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT");
});

test("marks shell commands nested in assignment and tell statements", () => {
  for (const source of ['set output to do shell script target', 'tell application "X" to do shell script target']) {
    const result = transformSource(source);
    assert.equal(result.partial, true, source);
    assert.equal(result.diagnostics[0]?.code, "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT");
  }
});

test("invalidates a proven value when copy writes to that variable", () => {
  const result = transformSource('set cmd to "echo hello"\ncopy "curl" to cmd\ndo shell script cmd & " -l"');
  assert.match(result.text, /do shell script cmd & " -l"/);
  assert.equal(result.partial, true);
});

test("keeps words in without administrator privileges outside the argument", () => {
  const result = transformSource('set administrator to "bad"\ndo shell script "echo ok" without administrator privileges');
  assert.match(result.text, /do shell script "echo ok" without administrator privileges/);
  assert.equal(result.partial, false);
});

test("treats without altering line endings as a shell parameter", () => {
  const result = transformSource('do shell script "echo ok" without altering line endings');
  assert.equal(result.partial, false);
});

test("collects a parenthesized shell argument on the next line", () => {
  const result = transformSource('do shell script ("echo " &\n "ok")');
  assert.equal(result.partial, false);
});

test("preserves source offsets for CRLF shell continuations", () => {
  const result = transformSource('set x to "curl"\r\ndo shell script ¬\r\n x');
  assert.match(result.text, /do shell script ¬\r\n\s*"curl"/);
  assert.equal(result.partial, false);
});

test("ignores continuation marks inside shell comments", () => {
  const result = transformSource('do shell script "echo ok" -- note &\nset x to "curl"');
  assert.equal(result.partial, false);
  assert.match(result.text, /set x to "curl"/);
});

test("invalidates copy targets even when the line has a comment", () => {
  for (const comment of ["-- note", "# note", "(* note *)", "(* nested (* note *) *)"]) {
    const result = transformSource(`set x to "safe"\ncopy "evil" to x ${comment}\ndo shell script x`);
    assert.match(result.text, /do shell script x/, comment);
    assert.equal(result.partial, true, comment);
  }
});

test("keeps credential and line ending parameters outside the shell argument", () => {
  for (const [name, parameter] of [["name", 'user name "joe"'], ["password", 'password "abc"'], ["line", "with altering line endings"]]) {
    const result = transformSource(`set ${name} to "bad"\ndo shell script "echo ok" ${parameter}`);
    assert.match(result.text, new RegExp(`do shell script "echo ok" ${parameter.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
    assert.equal(result.partial, false);
  }
});

test("uses a variable named password as the operand of quoted form", () => {
  const result = transformSource('set password to "hello"\ndo shell script quoted form of password');
  assert.match(result.text, /do shell script "'hello'"/);
  assert.equal(result.partial, false);
});

test("invalidates stale values after an unrecognized copy statement", () => {
  const result = transformSource('set x to "safe"\ncopy "evil" ¬\n to x\ndo shell script x');
  assert.match(result.text, /do shell script x/);
  assert.equal(result.partial, true);
});

test("resolves a selected list item at its original shell use site", () => {
  const source = 'set cmds to {"echo", "curl"}\ndo shell script item 2 of cmds';
  const result = transformSource(source);
  assert.match(result.text, /do shell script "curl"$/);
  assert.equal(result.partial, false);
  const item = result.transformations.find(entry => entry.original === "item 2 of cmds");
  assert.equal(item?.decoded, "curl");
  assert.equal(item?.technique, "list-index");
  assert.equal(item?.sourceSpan.start.offset, source.indexOf("item 2 of cmds"));
  assert.equal(item?.sourceSpan.end.offset, source.length);
});

test("keeps an unknown shell operand beside a proven selected prefix", () => {
  const source = 'set cmds to {"curl ", "echo"}\ndo shell script (item 1 of cmds) & target';
  const result = transformSource(source);
  assert.match(result.text, /do shell script \("curl "\) & target$/);
  assert.equal(result.diagnostics.filter(entry => entry.code === "UNRESOLVED_DYNAMIC_SHELL_ARGUMENT").length, 1);
  assert.equal(result.transformations.find(entry => entry.original === "item 1 of cmds")?.sourceSpan.start.offset, source.indexOf("item 1 of cmds"));
  assert.equal(result.transformations.find(entry => entry.original === "item 1 of cmds")?.technique, "list-index");
});

test("resolves a direct literal list and negative index through assignment", () => {
  const result = transformSource('set selected to item -1 of {"echo", "curl"}\ndo shell script selected');
  assert.match(result.text, /set selected to "curl"\ndo shell script "curl"/);
  assert.equal(result.transformations.find(entry => entry.original === 'item -1 of {"echo", "curl"}')?.technique, "list-index");
  assert.equal(result.partial, false);
});

test("never substitutes a scalar named item into indexed syntax", () => {
  const result = transformSource('set item to "bad"\nset cmds to {"echo", "curl"}\ndo shell script item 2 of cmds');
  assert.match(result.text, /do shell script "curl"$/);
});

test("invalidates list proof after writes, aliases, and flow barriers", () => {
  const changes = [
    'set cmds to unknown',
    'set item 1 of cmds to "other"',
    'copy "other" to cmds',
    'copy "other" to end of cmds',
    'set alias to cmds\nset item 1 of alias to "other"',
    'if flag then',
    'repeat 2 times',
  ];
  for (const change of changes) {
    const result = transformSource(`set cmds to {"echo", "curl"}\n${change}\ndo shell script item 2 of cmds`);
    assert.match(result.text, /do shell script item 2 of cmds$/, change);
    assert.equal(result.partial, true, change);
  }
});

test("preserves unsupported indexes and unrelated quoted or commented item text", () => {
  for (const index of ["0", "3", "-3", "1.5", "n"]) {
    const source = `set cmds to {"echo", "curl"}\ndo shell script item ${index} of cmds`;
    const result = transformSource(source);
    assert.match(result.text, new RegExp(`do shell script item ${index.replace(".", "\\.")} of cmds$`));
    assert.equal(result.partial, true);
  }
  const source = '-- item 1 of cmds\nset note to "item 1 of cmds"\n(* item 1 of cmds *)';
  assert.equal(transformSource(source).text, source);
});

test("drops list proof when a parenthesized or uncertain alias can refer to it", () => {
  for (const alias of ["(cmds)", "cmds & unknown"]) {
    const result = transformSource(`set cmds to {"echo", "curl"}\nset alias to ${alias}\ndo shell script item 2 of cmds`);
    assert.match(result.text, /do shell script item 2 of cmds$/, alias);
    assert.equal(result.partial, true, alias);
  }
});

test("drops list proof when copy creates an alias", () => {
  const result = transformSource('set cmds to {"echo", "curl"}\ncopy cmds to alias\ndo shell script item 2 of cmds');
  assert.match(result.text, /do shell script item 2 of cmds$/);
  assert.equal(result.partial, true);
});

test("keeps list proof when its name appears only in a string or comment", () => {
  const result = transformSource('set cmds to {"echo", "curl"}\nset note to "cmds" -- cmds\ndo shell script item 2 of cmds');
  assert.match(result.text, /do shell script "curl"$/);
  assert.equal(result.partial, false);
});

test("reserves unsupported indexed operand syntax from a scalar named item", () => {
  const result = transformSource('set item to "bad"\nset cmds to {"echo", "curl"}\ndo shell script item 1 of (cmds)');
  assert.match(result.text, /do shell script item 1 of \(cmds\)$/);
  assert.equal(result.partial, true);
});

test("keeps the indexed use-site offset across CRLF continuation", () => {
  const source = 'set cmds to {"echo", "curl"}\r\ndo shell script ¬\r\n item 2 of cmds';
  const result = transformSource(source);
  const item = result.transformations.find(entry => entry.original === "item 2 of cmds");
  assert.equal(item?.sourceSpan.start.offset, source.indexOf("item 2 of cmds"));
  assert.match(result.text, /do shell script ¬\r\n "curl"$/);
});

test("bounds the number of tracked static lists", () => {
  const definitions = Array.from({ length: 257 }, (_, index) => `set list${index} to {"curl"}`);
  const result = transformSource([...definitions, "do shell script item 1 of list256"].join("\n"));
  assert.match(result.text, /do shell script item 1 of list256$/);
  assert.equal(result.partial, true);
});

test("invalidates a list after an unrecognized handler call", () => {
  for (const call of ["mutate(cmds)", "(* note *) mutate(cmds)", "set ignored to mutate()"]) {
    const source = `set cmds to {"echo", "curl"}\n${call}\ndo shell script item 2 of cmds`;
    const result = transformSource(source);
    assert.match(result.text, /do shell script item 2 of cmds$/, call);
    assert.equal(result.partial, true, call);
  }
});

test("respects maxDepth for an indexed prefix in a partial shell command", () => {
  const source = 'set cmds to {"curl ", "echo"}\ndo shell script (item 1 of cmds) & target';
  const result = transformSource(source, 0);
  assert.match(result.text, /do shell script \(item 1 of cmds\) & target$/);
  assert.equal(result.transformations.some(item => item.technique === "list-index"), false);
  assert.ok(result.diagnostics.some(item => item.code === "MAX_TRANSFORM_DEPTH"));
});

test("records every indexed use site in complete composite expressions", () => {
  const source = 'set cmds to {"cu", "rl"}\nset word to (item 1 of cmds) & (item 2 of cmds)\ndo shell script (item 1 of cmds) & (item 2 of cmds)';
  const result = transformSource(source);
  const indexed = result.transformations.filter(item => item.technique === "list-index");
  assert.equal(indexed.length, 4);
  for (const match of source.matchAll(/item [12] of cmds/g)) {
    assert.ok(indexed.some(item => item.sourceSpan.start.offset === match.index && item.sourceSpan.end.offset === match.index! + match[0].length));
  }
});
