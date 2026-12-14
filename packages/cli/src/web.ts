import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { analyzeSource } from "@yopo/engine";
import { page, script, styles } from "./web-page.js";

import { InstallerService, type InstallerOptions } from "./installer-service.js";
import { installerPage, installerScript, installerStyles } from "./installer-page.js";

const maxRequestBytes = 262_144;

class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

function send(response: ServerResponse, status: number, body: string, type: string): void {
  response.writeHead(status, {
    "Content-Type": type,
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
  });
  response.end(body);
}

function json(response: ServerResponse, status: number, value: unknown): void {
  send(response, status, JSON.stringify(value), "application/json; charset=utf-8");
}

function readBody(request: IncomingMessage): Promise<Uint8Array> {
  if (Number(request.headers["content-length"]) > maxRequestBytes) {
    request.resume();
    throw new HttpError(413, "Requisição acima de 256 KB");
  }
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    request.on("data", (chunk: Buffer) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > maxRequestBytes) {
        tooLarge = true;
        reject(new HttpError(413, "Requisição acima de 256 KB"));
      } else chunks.push(chunk);
    });
    request.on("end", () => { if (!tooLarge) resolve(Buffer.concat(chunks, size)); });
    request.on("error", () => reject(new HttpError(400, "Falha ao ler requisição")));
  });
}

async function handle(request: IncomingMessage, response: ServerResponse, url: string, installers: InstallerService): Promise<void> {
  if (request.headers.host !== new URL(url).host) { json(response, 403, { error: "Host inválido" }); return; }
  if (request.headers.origin && request.headers.origin !== url) { json(response, 403, { error: "Origem não permitida" }); return; }
  if (request.method === "GET" && request.url === "/") { send(response, 200, page, "text/html; charset=utf-8"); return; }
  if (request.method === "GET" && request.url === "/app.css") { send(response, 200, styles, "text/css; charset=utf-8"); return; }
  if (request.method === "GET" && request.url === "/app.js") { send(response, 200, script, "text/javascript; charset=utf-8"); return; }
  if (request.method === "GET") {
    if (request.url === "/installer") return send(response, 200, installerPage, "text/html; charset=utf-8");
    if (request.url === "/installer.js") return send(response, 200, installerScript, "text/javascript; charset=utf-8");
    if (request.url === "/installer.css") return send(response, 200, installerStyles, "text/css; charset=utf-8");
    const id = request.url?.match(/^\/api\/installer\/save\/([a-zA-Z0-9-]+)$/)?.[1];
    if (id) {
      try {
        const file = installers.store.get(id);
        response.writeHead(200, {"Content-Type":"application/octet-stream","Content-Disposition":'attachment; filename="yopo-' + file.sha256.slice(0,16) + '.bin"', "Content-Length":file.bytes.length,"X-Content-Type-Options":"nosniff","Cache-Control":"no-store"});
        response.end(file.bytes);
      } catch { json(response, 404, {error:"Cópia expirada ou desconhecida."}); }
      return;
    }
  }
  const action = request.url?.match(/^\/api\/installer\/(parse|root|child|version|manifest|reputation)$/)?.[1];
  if (request.method !== "POST" || (request.url !== "/api/analyze" && !action)) { json(response, 404, { error: "Rota não encontrada" }); return; }
  if (request.headers["content-type"]?.split(";")[0].trim().toLowerCase() !== "application/json") {
    json(response, 415, { error: "Envie JSON" }); return;
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(await readBody(request));
    const input: unknown = JSON.parse(text);
    if (action) {
      try { json(response, 200, await installers.run(action, input)); }
      catch (error) { json(response, 400, {error: error instanceof Error ? error.message : "Falha na inspeção"}); }
      return;
    }
    if (!input || typeof input !== "object" || !("source" in input) || typeof input.source !== "string" || !input.source.trim() || /[\x00-\x08\x0e-\x1f]/.test(input.source)) {
      throw new HttpError(400, "AppleScript de texto é obrigatório");
    }
    json(response, 200, analyzeSource(input.source));
  } catch (error) {
    json(response, error instanceof HttpError ? error.status : 400, { error: error instanceof HttpError ? error.message : "JSON ou UTF-8 inválido" });
  }
}

export interface WebApp { server: Server; url: string; close(): Promise<void>; }

export async function startWebServer(port = 0, options: InstallerOptions = {}): Promise<WebApp> {
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("Porta inválida");
  const installers = new InstallerService(options);
  const server = createServer((request, response) => {
    const address = server.address();
    if (!address || typeof address === "string") { response.end(); return; }
    const url = `http://127.0.0.1:${address.port}`;
    void handle(request, response, url, installers).catch(() => {
      if (!response.headersSent) json(response, 500, { error: "Falha na análise" });
    });
  });
  server.once("close", () => installers.store.close());
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => { server.off("error", reject); resolve(); });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Servidor sem endereço local");
  return { server, url: `http://127.0.0.1:${address.port}`, close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}
