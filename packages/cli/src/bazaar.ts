import { createHash, randomBytes } from "node:crypto";
import { link, open, unlink } from "node:fs/promises";
import { join } from "node:path";
import { isEncryptedAesZip } from "./zip.js";

const endpoint = "https://mb-api.abuse.ch/api/v1/";
const hashPattern = /^[a-fA-F0-9]{64}$/;

export interface SampleInfo {
  sha256: string;
  fileName: string | null;
  fileType: string | null;
  fileSize: number | null;
  signature: string | null;
  firstSeen: string | null;
  tags: string[];
}

function checkedHash(hash: string): string {
  if (!hashPattern.test(hash)) throw new Error("A SHA-256 hash with 64 hex characters is required");
  return hash.toLowerCase();
}

async function request(fields: Record<string, string>, key: string, fetcher: typeof fetch): Promise<Response> {
  if (!key.trim()) throw new Error("MALWAREBAZAAR_API_KEY is required");
  let response: Response;
  try {
    response = await fetcher(endpoint, {
      method: "POST",
      headers: { "Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields),
      redirect: "error",
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    throw new Error("MalwareBazaar request failed");
  }
  if (!response.ok) throw new Error(`MalwareBazaar HTTP ${response.status}`);
  return response;
}

async function readLimited(response: Response, maxBytes: number): Promise<Uint8Array> {
  if (!response.body) throw new Error("Empty MalwareBazaar response");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) throw new Error("MalwareBazaar response exceeds size limit");
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    throw error;
  }
  return Buffer.concat(chunks, size);
}

function apiJson(bytes: Uint8Array): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, unknown>;
  } catch { /* handled below */ }
  throw new Error("Invalid MalwareBazaar response");
}

class SampleNotFound extends Error {}

function statusError(status: unknown): Error {
  if (status === "hash_not_found" || status === "file_not_found") return new SampleNotFound("MalwareBazaar sample not found");
  return new Error("MalwareBazaar query failed");
}

const stringOrNull = (value: unknown) => typeof value === "string" ? value : null;

export async function querySample(hash: string, key: string, fetcher: typeof fetch = fetch): Promise<SampleInfo> {
  const sha256 = checkedHash(hash);
  const response = await request({ query: "get_info", hash: sha256 }, key, fetcher);
  const result = apiJson(await readLimited(response, 1_000_000));
  if (result.query_status !== "ok") throw statusError(result.query_status);
  const row = Array.isArray(result.data) ? result.data[0] as Record<string, unknown> | undefined : undefined;
  if (!row || row.sha256_hash !== sha256) throw new Error("Invalid MalwareBazaar sample metadata");
  return {
    sha256,
    fileName: stringOrNull(row.file_name),
    fileType: stringOrNull(row.file_type),
    fileSize: typeof row.file_size === "number" && Number.isFinite(row.file_size) ? row.file_size : null,
    signature: stringOrNull(row.signature),
    firstSeen: stringOrNull(row.first_seen),
    tags: Array.isArray(row.tags) ? row.tags.filter((tag): tag is string => typeof tag === "string") : [],
  };
}

export type ReputationResult =
  | { state: "found"; url: string }
  | { state: "unknown" | "unavailable" | "unconfigured" };

export async function lookupReputation(hash: string, key?: string, fetcher: typeof fetch = fetch): Promise<ReputationResult> {
  const sha256 = checkedHash(hash);
  if (!key?.trim()) return { state: "unconfigured" };
  try {
    await querySample(sha256, key, fetcher);
    return { state: "found", url: `https://bazaar.abuse.ch/sample/${sha256}/` };
  } catch (error) {
    return { state: error instanceof SampleNotFound ? "unknown" : "unavailable" };
  }
}

export async function downloadSample(hash: string, key: string, directory: string, fetcher: typeof fetch = fetch): Promise<{ path: string; archiveSha256: string }> {
  const sha256 = checkedHash(hash);
  const response = await request({ query: "get_file", sha256_hash: sha256 }, key, fetcher);
  const bytes = await readLimited(response, 100_000_000);
  if (!isEncryptedAesZip(bytes)) {
    if (response.headers.get("Content-Type")?.includes("json")) {
      const result = apiJson(bytes);
      throw statusError(result.query_status);
    }
    throw new Error("MalwareBazaar did not return a protected ZIP archive");
  }
  const path = join(directory, `${sha256}.zip`);
  const temporary = join(directory, `.${sha256}.${randomBytes(8).toString("hex")}.part`);
  let file: Awaited<ReturnType<typeof open>> | undefined;
  try {
    file = await open(temporary, "wx", 0o600);
    await file.writeFile(bytes);
    await file.sync();
    await file.close();
    file = undefined;
    await link(temporary, path);
  } catch (error) {
    if (file) await file.close().catch(() => {});
    if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new Error("Archive already exists");
    throw new Error("Unable to save archive in quarantine directory");
  } finally {
    await unlink(temporary).catch(() => {});
  }
  return { path, archiveSha256: createHash("sha256").update(bytes).digest("hex") };
}
