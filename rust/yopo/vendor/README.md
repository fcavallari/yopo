# Vendored crates

## tree-sitter 0.25.10

The published crate with one change, in `src/stack.c`. The changed places are marked `Yopo:`. `.cargo-ok` and the crate's own `Cargo.lock` are left out.

**Why.** When the parser joins two readings of a text, it merges the same two stack nodes again for every path that leads to them. On an ambiguous text the number of paths grows exponentially, and the parser does not call the progress callback during a merge, so Yopo's two-second limit cannot end it. A 2.4 KB text of six-stage pipelines ran for more than 20 seconds. The change merges each pair of nodes once per call of `ts_stack_merge`.

The fault is reported as [tree-sitter/tree-sitter#6265](https://github.com/tree-sitter/tree-sitter/issues/6265). The change follows the patch that the issue proposes, which upstream has not reviewed as of December 2026. The test `six_stage_pipelines_that_the_grammar_reads_two_ways_are_read_quickly` in `tests/evasion.rs` fails without it.

**When to remove it.** Once a release fixes that issue: delete `vendor/tree-sitter`, remove `[patch.crates-io]` from `Cargo.toml` and `fuzz/Cargo.toml`, update both lockfiles and run that test.

**Advisories.** `cargo audit` and `cargo deny` match advisories only to crates from a registry, so they skip this copy. Look for tree-sitter advisories by hand before a release.

**To see the change**, compare the folder with the published crate, from `rust/yopo`:

~~~sh
curl -L https://static.crates.io/crates/tree-sitter/tree-sitter-0.25.10.crate | tar xz -C target
diff -r target/tree-sitter-0.25.10 vendor/tree-sitter
~~~
