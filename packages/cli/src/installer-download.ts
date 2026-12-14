import { createHash, randomUUID } from "node:crypto";
import type { CurlTransport } from "@yopo/engine/installer-command";
import { DEFAULT_MIN_VERSION } from "node:tls";
import { Resolver } from "node:dns/promises";
import { get as httpGet, type IncomingHttpHeaders } from "node:http";
import { get as httpsGet, type RequestOptions } from "node:https";
import { BlockList, isIP } from "node:net";
import type { Readable } from "node:stream";

export interface InstallerDownload { finalUrl: string; bytes: Buffer }
export interface Artifact extends InstallerDownload { id: string; requestedUrl: string; sha256: string }

const reserved = new BlockList();
for (const [network, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15],
  ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) reserved.addSubnet(network, bits, "ipv4");
for (const [network, bits] of [
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20], ["3ffe::", 16],
] as const) reserved.addSubnet(network, bits, "ipv6");
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");

function isPublic(address: string): boolean {
  if (isIP(address) === 4) return !reserved.check(address, "ipv4");
  return isIP(address) === 6 && globalV6.check(address, "ipv6") && !reserved.check(address, "ipv6");
}

async function resolveHost(host: string, signal: AbortSignal): Promise<string[]> {
  const resolver = new Resolver();
  const cancel = () => resolver.cancel();
  signal.throwIfAborted();
  signal.addEventListener("abort", cancel, { once: true });
  try {
    const results = await Promise.allSettled([resolver.resolve4(host), resolver.resolve6(host)]);
    return results.flatMap(result => {
      if (result.status === "fulfilled") return result.value;
      if (["ENODATA", "ENOTFOUND"].includes(result.reason?.code)) return [];
      throw new Error("Falha ao resolver o destino");
    });
  } finally {
    signal.removeEventListener("abort", cancel);
  }
}

type Response = Readable & { statusCode?: number; headers: IncomingHttpHeaders; complete: boolean };
interface DownloadOptions {
  open?: (options: RequestOptions) => Promise<Response>;
  resolve?: typeof resolveHost;
  maxBytes?: number;
  timeoutMs?: number;
  maxActive?: number;
}

function connectionOptions(url: URL, address: string, signal: AbortSignal, policy: CurlTransport): RequestOptions {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  return {
    protocol: url.protocol, hostname: address, port: url.port || undefined, path: url.pathname + url.search,
    ...(url.protocol === "https:" && policy.minVersion && {
      minVersion: DEFAULT_MIN_VERSION === "TLSv1.3" ? DEFAULT_MIN_VERSION : policy.minVersion
    }),
    headers: { Host: url.host, "Accept-Encoding": "identity" },
    servername: isIP(host) ? "" : host, agent: false, signal,
  };
}

function openConnection(options: RequestOptions): Promise<Response> {
  const get = options.protocol === "https:" ? httpsGet : httpGet;
  return new Promise((resolve, reject) => {
    const request = get(options, resolve);
    request.on("error", reject);
  });
}

async function transfer(initial: string, follow: boolean, signal: AbortSignal, options: DownloadOptions, policy: CurlTransport): Promise<InstallerDownload> {
  const maxBytes = options.maxBytes ?? 32 * 1024 * 1024;
  let url = new URL(initial);
  for (let redirects = 0; ; redirects++) {
    if (policy.httpsOnly && url.protocol !== "https:") throw new Error("O comando permite apenas HTTPS.");
    if (url.href.length > 8192 || !["http:", "https:"].includes(url.protocol) || url.username || url.password)
      throw new Error("URL HTTP(S) pública sem credenciais é obrigatória");
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const addresses = isIP(host) ? [host] : await (options.resolve ?? resolveHost)(host, signal);
    signal.throwIfAborted();
    if (!addresses.length || !addresses.every(isPublic)) throw new Error("Destino sem endereço público permitido");
    const response = await (options.open ?? openConnection)(connectionOptions(url, addresses[0], signal, policy));
    try {
      const status = response.statusCode;
      if (status && [301, 302, 303, 307, 308].includes(status)) {
        if (!follow || redirects >= 5 || !response.headers.location) throw new Error("Redirecionamento não permitido");
        url = new URL(response.headers.location, url);
        continue;
      }
      if (status !== 200 || response.headers["content-range"]) throw new Error("Download incompleto ou indisponível");
      if (response.headers["content-encoding"] && response.headers["content-encoding"].toLowerCase() !== "identity")
        throw new Error("Codificação da resposta não suportada");
      const length = response.headers["content-length"];
      if (length !== undefined && (!/^\d+$/.test(length) || Number(length) > maxBytes)) throw new Error("Tamanho da resposta inválido");
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of response) {
        size += chunk.length;
        if (size > maxBytes) throw new Error("Download acima do limite");
        chunks.push(chunk);
      }
      if (!response.complete || (length !== undefined && size !== Number(length))) throw new Error("Download incompleto");
      return { finalUrl: url.href, bytes: Buffer.concat(chunks, size) };
    } finally { response.destroy(); }
  }
}

export function createInstallerDownloader(options: DownloadOptions = {}) {
  let active = 0;
  return async (url: string, follow: boolean, policy: CurlTransport = {}): Promise<InstallerDownload> => {
    if (active >= (options.maxActive ?? 4)) throw new Error("Limite de downloads simultâneos");
    active++;
    const controller = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const error = new Error("Tempo limite do download excedido");
        controller.abort(error);
        reject(error);
      }, options.timeoutMs ?? 20_000);
    });
    try {
      return await Promise.race([transfer(url, follow, controller.signal, options, policy), deadline]);
    } finally {
      clearTimeout(timer);
      active--;
    }
  };
}

export const downloadInstaller = createInstallerDownloader();

export class ArtifactStore {
  private readonly entries = new Map<string, { artifact: Artifact; expires: number; timer: NodeJS.Timeout }>();
  private used = 0;
  private closed = false;

  constructor(private readonly limits: { maxBytes?: number; ttlMs?: number } = {}) {}

  put(requestedUrl: string, download: InstallerDownload): Artifact {
    if (this.closed) throw new Error("Sessão encerrada");
    if (this.used + download.bytes.length > (this.limits.maxBytes ?? 64 * 1024 * 1024) || this.entries.size >= 128)
      throw new Error("Limite de cópias da sessão atingido");
    const id = randomUUID();
    const artifact = { ...download, requestedUrl, id, sha256: createHash("sha256").update(download.bytes).digest("hex") };
    const ttl = this.limits.ttlMs ?? 15 * 60_000;
    const timer = setTimeout(() => this.remove(id), ttl);
    timer.unref();
    this.entries.set(id, { artifact, expires: Date.now() + ttl, timer });
    this.used += download.bytes.length;
    return artifact;
  }

  get(id: string): Artifact {
    const entry = this.entries.get(id);
    if (entry && entry.expires > Date.now()) return entry.artifact;
    this.remove(id);
    throw new Error("Cópia ausente ou expirada");
  }

  private remove(id: string): void {
    const entry = this.entries.get(id);
    if (!entry) return;
    clearTimeout(entry.timer);
    this.used -= entry.artifact.bytes.length;
    this.entries.delete(id);
  }

  close(): void {
    this.closed = true;
    for (const id of this.entries.keys()) this.remove(id);
  }
}
