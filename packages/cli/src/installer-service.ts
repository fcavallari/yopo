import { parseInstallerCommand, type CurlTransport } from "@yopo/engine/installer-command";
import { analyzeInstallerScript, isInstallerVersion } from "@yopo/engine/installer-script";
import { compareReference, inspectBinary } from "@yopo/engine/installer-binary";
import { ArtifactStore, downloadInstaller, type Artifact } from "./installer-download.js";
import { lookupReputation } from "./bazaar.js";

export interface InstallerOptions {
  download?: typeof downloadInstaller;
  key?: string;
  reputationFetch?: typeof fetch;
}
type Analysis = ReturnType<typeof analyzeInstallerScript>;
type Effect = Analysis["platforms"][number]["effects"][number];

interface Context {
  ancestors: string[];
  source?: string;
  analysis?: Analysis;
  versions: Record<string, string>;
  parent?: { id: string; platform: string; effect: Effect };
}
const textLimit = 256 * 1024;
function readable(bytes: Uint8Array) {
  if (bytes.length > textLimit) return;
  try {
    const source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!/[\x00-\x08\x0b\x0e-\x1f\x7f]/.test(source)) return source;
  } catch { /* A non-text artifact still has a digest and can be saved. */ }
}

export class InstallerService {
  readonly store = new ArtifactStore();
  private readonly contexts = new WeakMap<Artifact, Context>();
  constructor(private readonly options: InstallerOptions) {}

  private async acquire(url: string, follow: boolean, context: Context, policy?: CurlTransport) {
    if (context.ancestors.includes(url) || context.ancestors.length >= 16) {
      throw new Error("Ciclo ou limite de profundidade da inspeção.");
    }
    const download = await (this.options.download ?? downloadInstaller)(url, follow, policy);
    if (context.ancestors.includes(download.finalUrl)) throw new Error("Ciclo de redirecionamento na cadeia.");
    const artifact = this.store.put(url, download);
    this.contexts.set(artifact, context);
    const binary = inspectBinary(artifact.bytes);
    const source = binary.format === "unknown" ? readable(artifact.bytes) : undefined;
    const shell = source !== undefined && (!context.parent || /^#![^\n]*\b(?:ba|da|k|z)?sh\b/.test(source) ||
      /^(?:curl |if |case |[a-zA-Z_]\w*=)/m.test(source));
    if (shell) {
      context.source = source;
      context.analysis = analyzeInstallerScript(source);
    }
    const ref = context.parent?.effect;
    const reference = ref?.referenceAmbiguous ? {state:"ambiguous"} :
      compareReference(artifact.sha256, ref?.sha256 ? {kind:"literal",hash:ref.sha256} : undefined);
    return {
      id:artifact.id, requestedUrl:url, finalUrl:artifact.finalUrl, sha256:artifact.sha256,
      size:artifact.bytes.length, parent:context.parent, binary, source:context.source, analysis:context.analysis, reference
    };
  }

  async run(action: string, body: unknown) {
    if (!body || typeof body !== "object") throw new Error("Entrada inválida.");
    const args = body as Record<string, unknown>;
    if (action === "parse" || action === "root") {
      if (typeof args.source !== "string" || args.source.length > 8192) throw new Error("Comando inválido ou muito longo.");
      const parsed = parseInstallerCommand(args.source);
      if (action === "parse") return parsed;
      if (!parsed.supported || !parsed.url) throw new Error("O comando contém sintaxe não suportada.");
      return this.acquire(parsed.url, parsed.followRedirects, {ancestors:[],versions:Object.create(null)}, parsed.transport);
    }
    if (typeof args.id !== "string") throw new Error("Selecione uma cópia inspecionada.");
    const file = this.store.get(args.id);
    const context = this.contexts.get(file);
    if (!context) throw new Error("Inspeção expirada.");
    if (action === "reputation") {
      return lookupReputation(file.sha256, this.options.key ?? process.env.MALWAREBAZAAR_API_KEY, this.options.reputationFetch);
    }
    const download = this.options.download ?? downloadInstaller;
    if (action === "manifest") {
      const effect = context.parent?.effect;
      if (effect?.referenceAmbiguous || !effect?.manifestUrl || args.url !== effect.manifestUrl) throw new Error("Manifesto indeterminado.");
      const result = await download(effect.manifestUrl, effect.manifestFollowRedirects === true);
      const text = readable(result.bytes);
      if (!text) throw new Error("Manifesto de texto inválido.");
      const filename = effect.manifestFilename ?? "";
      return {reference: compareReference(file.sha256,{kind:"manifest",text,filename}),origin:result.finalUrl};
    }
    const platform = context.analysis?.platforms.find(p => p.id === args.platform);
    const effect = platform?.effects.find(e => e.line === args.line && (action === "version" ? e.kind === "version" && e.versionUrl === args.url : e.kind === "download" && e.url === args.url));
    if (!platform || !effect) throw new Error("Seleção desatualizada ou destino indeterminado.");
    if (action === "version" && effect.versionUrl && context.source !== undefined) {
      const result = await download(effect.versionUrl, effect.followRedirects === true);
      const value = readable(result.bytes)?.trim();
      if (!value || !isInstallerVersion(value)) throw new Error("Versão ambígua ou inválida.");
      const versions = {...context.versions, [effect.versionUrl]:value};
      const analysis = analyzeInstallerScript(context.source, versions);
      const snapshot = this.store.put(file.requestedUrl, file);
      this.contexts.set(snapshot, {...context, versions, analysis});
      return {id:snapshot.id, value, analysis};
    }
    if (action === "child" && effect.url) {
      return this.acquire(effect.url, effect.followRedirects === true, {
        ancestors:[...context.ancestors,file.requestedUrl,file.finalUrl],
        versions:Object.create(null), parent:{id:file.id,platform:platform.id,effect}
      }, effect.transport);
    }
    throw new Error("Ação de inspeção desconhecida.");
  }
}
