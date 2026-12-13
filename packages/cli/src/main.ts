#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { analyzeSource } from "@yopo/engine";
import { downloadSample, querySample } from "./bazaar.js";
import { renderJson, renderMarkdown } from "./format.js";
import { startWebServer } from "./web.js";

export interface CliIo {
  readFile(path: string): Promise<Uint8Array>;
  readStdin(): Promise<string>;
  writeFile(path: string, content: string): Promise<void>;
  writeOut(text: string): void;
  writeErr(text: string): void;
}

export interface CliServices { apiKey?: string; fetcher?: typeof fetch; }

const realIo: CliIo = {
  readFile,
  readStdin: async () => { let text = ""; for await (const chunk of process.stdin) text += chunk; return text; },
  writeFile,
  writeOut: text => process.stdout.write(text),
  writeErr: text => process.stderr.write(text),
};

const usage = "usage: yopo analyze <file>|--stdin [--format json|markdown] [--output file]\n       yopo bazaar info <sha256>\n       yopo bazaar fetch <sha256> --dir <quarantine-directory>\n       yopo web [--port 8787]\n";
const isBinary = (bytes: Uint8Array) => bytes.some(byte => byte === 0 || byte < 9 || (byte > 13 && byte < 32));

async function runAnalyze(argv: string[], io: CliIo): Promise<number> {
  const stdin = argv.includes("--stdin");
  const file = argv[1];
  const format = argv.includes("--format") ? argv[argv.indexOf("--format") + 1] : "markdown";
  const output = argv.includes("--output") ? argv[argv.indexOf("--output") + 1] : undefined;
  if ((!stdin && !file) || (format !== "json" && format !== "markdown") || (argv.includes("--output") && !output)) {
    io.writeErr("unsupported arguments\n");
    return 2;
  }
  let source: string;
  try {
    const bytes = stdin ? new TextEncoder().encode(await io.readStdin()) : await io.readFile(file);
    if (isBinary(bytes)) { io.writeErr("unsupported binary or compiled input\n"); return 2; }
    source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch { io.writeErr("unsupported or unreadable input\n"); return 2; }
  const result = analyzeSource(source);
  const report = format === "json" ? renderJson(result) : renderMarkdown(result);
  try {
    if (output) await io.writeFile(output, report);
    else io.writeOut(report);
  } catch { io.writeErr("unable to write output\n"); return 2; }
  return result.partial ? 20 : result.findings.some(f => f.severity === "high" || f.severity === "critical") ? 10 : 0;
}

async function runBazaar(argv: string[], io: CliIo, services: CliServices): Promise<number> {
  const [, action, hash, ...rest] = argv;
  if (!hash || !["info", "fetch"].includes(action) || (action === "info" && rest.length) || (action === "fetch" && (rest.length !== 2 || rest[0] !== "--dir" || !rest[1]))) {
    io.writeErr("usage: yopo bazaar info <sha256> | yopo bazaar fetch <sha256> --dir <quarantine-directory>\n");
    return 2;
  }
  try {
    const key = services.apiKey ?? process.env.MALWAREBAZAAR_API_KEY ?? "";
    const fetcher = services.fetcher ?? fetch;
    if (action === "info") io.writeOut(`${JSON.stringify(await querySample(hash, key, fetcher), null, 2)}\n`);
    else io.writeOut(`${JSON.stringify(await downloadSample(hash, key, rest[1], fetcher), null, 2)}\n`);
    return 0;
  } catch (error) {
    io.writeErr(`${(error as Error).message}\n`);
    return 2;
  }
}

async function runWeb(argv: string[], io: CliIo): Promise<number> {
  if (argv.length !== 1 && (argv.length !== 3 || argv[1] !== "--port")) {
    io.writeErr("usage: yopo web [--port 8787]\n");
    return 2;
  }
  const value = argv.length === 3 ? argv[2] : "8787";
  const port = /^\d+$/.test(value) ? Number(value) : NaN;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    io.writeErr("invalid web port\n");
    return 2;
  }
  try {
    const app = await startWebServer(port);
    io.writeOut(`Yopo web: ${app.url}\n`);
    return 0;
  } catch {
    io.writeErr("unable to start local web server\n");
    return 2;
  }
}

export async function run(argv: string[], io: CliIo = realIo, services: CliServices = {}): Promise<number> {
  if (argv[0] === "analyze") return runAnalyze(argv, io);
  if (argv[0] === "bazaar") return runBazaar(argv, io, services);
  if (argv[0] === "web") return runWeb(argv, io);
  io.writeErr(usage);
  return 2;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void run(process.argv.slice(2)).then(code => { process.exitCode = code; });
}
