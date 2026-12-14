import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { resolve, join } from "node:path";
import ts from "typescript";
import { page, script, styles } from "../packages/cli/src/web-page.js";

const output = resolve(process.argv[2] ?? "site-dist");
const engineSource = resolve("packages/engine/src");
await mkdir(join(output, "engine"), { recursive: true });
for (const file of await readdir(engineSource)) {
  if (!file.endsWith(".ts") || file.startsWith("installer-")) continue;
  const source = await readFile(join(engineSource, file), "utf8");
  const result = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022 } });
  await writeFile(join(output, "engine", file.replace(/\.ts$/, ".js")), result.outputText);
}
const request = `    const response = await fetch("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body });
    if (!response.ok) { const error = await response.json(); throw new Error(t("failed")); }
    const result = await response.json();`;
if (!script.includes(request)) throw new Error("Web analysis request changed; update static build");
const staticScript = 'import { analyzeSource } from "./engine/analyze.js";\n' + script.replace(request, '    if (/[\\x00-\\x08\\x0e-\\x1f]/.test(source.value)) throw new Error(t("failed"));\n    const result = analyzeSource(source.value);');
const installerLink = '    <nav class="tools" aria-label="Ferramentas"><a href="/installer" data-i18n="installer">Inspecionar instalador</a></nav>\n';
if (!page.includes(installerLink)) throw new Error("Installer link changed; update static build");
const html = page.replace(installerLink, "").replace('<meta charset="utf-8">', `<meta charset="utf-8">\n  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'">`).replace('href="/app.css"', 'href="./app.css"').replace('<script src="/app.js" defer></script>', '<script type="module" src="./app.js"></script>');
await Promise.all([
  writeFile(join(output, "index.html"), html),
  writeFile(join(output, "app.css"), styles),
  writeFile(join(output, "app.js"), staticScript),
  writeFile(join(output, ".nojekyll"), ""),
]);
