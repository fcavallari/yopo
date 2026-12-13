# Yopo Bazaar and Local Web Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add opt-in MalwareBazaar hash lookup and ZIP retrieval plus an offline local web analyzer.

**Architecture:** Keep the shared `@yopo/engine` unchanged. CLI command handlers call a small Bazaar client and a loopback HTTP server; both consume existing analysis output.

**Tech Stack:** TypeScript, Node.js built-ins, fetch, node:test, static HTML/CSS/JS.

**Spec:** `docs/design/2026-12-13-yopo-bazaar-web.md`

## Global Constraints

- Never execute AppleScript or downloaded samples.
- Use `MALWAREBAZAAR_API_KEY`; do not log its value.
- Keep ZIPs encrypted, no auto-extraction, no overwrite.
- Bind HTTP only to `127.0.0.1`.

## Review Focus

- Invalid hashes must fail before a network call.
- Unexpected API responses and HTTP errors must not leak the Auth-Key.
- Downloaded JSON error bodies must never be saved as ZIPs.
- Oversized or malformed web requests must be rejected.
- Untrusted script text must render as text, never HTML.

---

### Task 1: MalwareBazaar client and CLI

**Files:** Create `packages/cli/src/bazaar.ts`; modify `packages/cli/src/main.ts`, `README.md`; create `packages/cli/test/bazaar.test.ts`, extend `packages/cli/test/main.test.ts`.

**Interfaces:** `querySample(hash, key, fetcher?)` returns selected metadata; `downloadSample(hash, key, directory, fetcher?)` returns archive path and digest. CLI `bazaar info|fetch <sha256> [--dir path]` consumes them.

- [ ] Write tests for hash validation, POST fields/header, status handling, ZIP validation, file mode and no overwrite, CLI dispatch.
- [ ] Run tests and confirm missing behavior fails.
- [ ] Implement client and CLI handlers with bounded responses and redacted errors.
- [ ] Run focused tests, full suite, typecheck and build.

### Task 2: Local web analyzer

**Files:** Create `packages/cli/src/web.ts`, `packages/cli/src/web-page.ts`, `packages/cli/test/web.test.ts`; modify `packages/cli/src/main.ts`, `README.md`.

**Interfaces:** `startWebServer(port?)` returns a closeable HTTP server and address. CLI `web [--port N]` starts it.

- [ ] Write tests for loopback bind, GET page, POST analysis, invalid UTF-8, invalid JSON and size limits.
- [ ] Run tests and confirm missing behavior fails.
- [ ] Implement HTTP server and static page with DOM text rendering.
- [ ] Run focused tests, full suite, typecheck, build, and a manual local smoke test.

### Task 3: Review and delivery

- [ ] Review complete diff and run all checks.
- [ ] Update docs and fix review findings.
- [ ] Prepare a separate draft PR after the CLI PR has a suitable remote base.
