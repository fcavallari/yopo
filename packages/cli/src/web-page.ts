export const page = `<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Yopo — análise de AppleScript</title>
  <link rel="stylesheet" href="/app.css">
  <script src="/app.js" defer></script>
</head>
<body>
  <header class="masthead">
    <div class="brand"><span class="brand-mark">Y</span><div><strong>YOPO</strong><small>AppleScript deobfuscator</small></div></div>
    <div class="local-tag"><span class="pulse"></span> Análise local · sem execução</div>
  </header>
  <main>
    <nav aria-label="Ferramentas"><a href="/installer">Inspecionar instalador</a></nav>
    <section class="intro">
      <p class="eyebrow">ATRAVÉS DA OFUSCAÇÃO</p>
      <h1>Veja o que o script <em>esconde.</em></h1>
      <p>Reconstrua trechos ofuscados, identifique indicadores e examine pontos de atenção sem executar a amostra.</p>
    </section>
    <div class="workspace">
      <section class="panel source-panel" aria-labelledby="source-title">
        <div class="panel-head"><div><span class="step">01</span><h2 id="source-title">Código de entrada</h2></div><span class="panel-note">.applescript · texto UTF-8</span></div>
        <label class="file-control">Abrir arquivo <input id="file" type="file" accept=".applescript,.osascript,.txt,text/plain"></label>
        <textarea id="source" spellcheck="false" aria-label="Código AppleScript" placeholder="Cole aqui o AppleScript que deseja analisar…"></textarea>
        <div class="panel-foot"><span id="count">0 caracteres</span><button id="analyze" type="button">Analisar script <span aria-hidden="true">↗</span></button></div>
      </section>
      <section class="panel result-panel" aria-labelledby="result-title">
        <div class="panel-head"><div><span class="step">02</span><h2 id="result-title">Resultado</h2></div><span id="status" class="status">Aguardando análise</span></div>
        <div id="empty" class="empty"><div class="eye" aria-hidden="true">◉</div><strong>O véu ainda está fechado.</strong><p>Cole ou abra um script e inicie a análise.</p></div>
        <div id="report" class="report" hidden>
          <div class="stats"><div><strong id="transform-count">0</strong><span>transformações</span></div><div><strong id="finding-count">0</strong><span>pontos de atenção</span></div><div><strong id="indicator-count">0</strong><span>indicadores</span></div></div>
          <div class="report-section"><h3>Código reconstruído</h3><pre id="reconstructed"></pre></div>
          <div id="diagnostic-section" class="report-section" hidden><h3>Limites da análise</h3><div id="diagnostics"></div></div>
          <div id="candidate-section" class="report-section" hidden><h3>Comandos possíveis</h3><p class="none">São valores possíveis; a execução é desconhecida. O Yopo nunca executa a amostra.</p><div id="candidates"></div></div>
          <div id="manifest-section" class="report-section" hidden><h3>Alvos observados no código</h3><p class="none">Linhas em ordem de origem. A execução é desconhecida; caminhos dinâmicos não são indicadores completos.</p><div id="manifests"></div></div>
          <div class="report-section"><h3>Transformações</h3><div id="transformations"></div></div>
          <div class="report-section"><h3>Pontos de atenção</h3><div id="findings"></div></div>
          <div class="report-section"><h3>Indicadores</h3><div id="indicators"></div></div>
        </div>
      </section>
    </div>
    <footer>Yopo analisa texto estaticamente. Conteúdo reconstruído continua não confiável. Nenhum script é executado.</footer>
  </main>
</body>
</html>`;

export const styles = `[hidden]{display:none!important}:root{color-scheme:dark;--bg:#0d1312;--panel:#161e1b;--line:#34443b;--text:#e5e9dc;--muted:#9da99a;--acid:#b9f071;--warn:#ffc17b}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% -20%,#293d2a 0,transparent 32%),var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.masthead{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:18px max(28px,calc((100vw - 1440px)/2));gap:16px}.brand{display:flex;align-items:center;gap:12px}.brand-mark{display:grid;place-items:center;width:40px;height:40px;background:var(--acid);color:#172015;font-weight:900;font-size:25px;clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%)}.brand strong{display:block;letter-spacing:.19em;font-size:18px}.brand small{display:block;color:var(--muted);font-size:11px;letter-spacing:.1em}.local-tag{border:1px solid var(--line);border-radius:30px;padding:8px 13px;color:var(--muted);font-size:12px}.pulse{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--acid);margin-right:6px;box-shadow:0 0 10px var(--acid)}main{max-width:1440px;margin:auto;padding:42px 28px}.intro{max-width:760px;margin-bottom:36px}.eyebrow,.step{font-family:ui-monospace,SFMono-Regular,monospace;color:var(--acid);font-size:11px;letter-spacing:.16em}.intro h1{font-size:clamp(36px,5vw,68px);line-height:1.02;letter-spacing:-.055em;margin:12px 0 18px;font-weight:700}.intro h1 em{font-family:Georgia,serif;color:var(--acid);font-weight:400}.intro>p:last-child{color:var(--muted);max-width:650px;line-height:1.55;margin:0}.workspace{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px;align-items:start}.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;min-width:0;overflow:hidden}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:19px 22px;border-bottom:1px solid var(--line)}.panel-head>div{display:flex;align-items:center;gap:12px}.panel h2{font-size:15px;margin:0;font-weight:600}.panel-note,.status{font-size:11px;color:var(--muted)}.file-control{display:inline-block;margin:18px 22px 14px;color:var(--acid);font-size:12px;cursor:pointer;border:1px dashed var(--line);border-radius:8px;padding:9px 12px}.file-control:hover{border-color:var(--acid)}.file-control input{display:none}textarea{display:block;width:calc(100% - 44px);margin:0 22px;min-height:385px;resize:vertical;border:1px solid #3d4d42;border-radius:8px;background:#0d1411;color:#d7e5d0;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;padding:17px;outline:none}textarea:focus{border-color:var(--acid)}textarea::placeholder{color:#778578}.panel-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:17px 22px;color:var(--muted);font-size:11px}button{border:0;background:var(--acid);color:#14200f;border-radius:7px;padding:12px 17px;font-weight:700;cursor:pointer}button:hover{background:#d1ffa0}button:disabled{opacity:.55;cursor:wait}.empty{min-height:524px;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;color:var(--muted);padding:30px}.empty .eye{font-size:48px;color:var(--acid);margin-bottom:18px}.empty strong{color:var(--text);font-size:16px}.empty p{font-size:13px}.report{padding:22px;max-height:640px;overflow:auto}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:24px}.stats div{background:#202b23;border:1px solid var(--line);padding:14px;border-radius:8px}.stats strong{display:block;color:var(--acid);font-size:26px}.stats span{color:var(--muted);font-size:11px}.report-section{margin-top:22px}.report-section h3{font-size:12px;text-transform:uppercase;letter-spacing:.12em;color:var(--muted);margin:0 0 10px}.report-section pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0d1411;border:1px solid var(--line);border-radius:8px;padding:14px;font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;max-height:280px;overflow:auto}.item{border:1px solid var(--line);border-radius:8px;padding:12px;margin:7px 0;overflow-wrap:anywhere}.item strong{display:block;font-size:13px}.item small{display:block;margin-top:5px;color:var(--muted);font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}.severity{color:var(--warn);font-size:10px;letter-spacing:.1em;text-transform:uppercase;margin-right:6px}.none{font-size:12px;color:var(--muted)}footer{color:#849184;font-size:11px;margin-top:24px;text-align:center}@media(max-width:900px){.workspace{grid-template-columns:1fr}.empty{min-height:280px}.report{max-height:none}}.manifest-field{margin-top:12px;padding-top:10px;border-top:1px solid var(--line)}.manifest-field pre{margin:6px 0;max-height:160px}.manifest-field button{margin-top:8px;padding:8px 10px;font-size:11px}@media(max-width:560px){.masthead{padding:14px 18px}.local-tag{font-size:0;padding:9px}.local-tag .pulse{margin:0}main{padding:30px 16px}.panel-head{padding:16px}.panel-note{display:none}.file-control{margin-left:16px}textarea{width:calc(100% - 32px);margin:0 16px}.panel-foot{padding:16px}}`;

export const script = `const source = document.getElementById("source");
const file = document.getElementById("file");
const button = document.getElementById("analyze");
const count = document.getElementById("count");
const status = document.getElementById("status");
const empty = document.getElementById("empty");
const report = document.getElementById("report");
let revision = 0;
let fileLoad = 0;
source.addEventListener("input", () => {
  revision++;
  count.textContent = source.value.length + " caracteres";
  report.hidden = true; empty.hidden = false;
  document.getElementById("manifests").replaceChildren();
  document.getElementById("manifest-section").hidden = true;
  status.textContent = "Entrada alterada";
});
file.addEventListener("change", async () => {
  const selected = file.files[0];
  if (!selected) return;
  const load = ++fileLoad;
  const version = ++revision;
  report.hidden = true; empty.hidden = false;
  status.textContent = "Carregando arquivo…";
  try {
    if (selected.size > 250000) throw new Error("Arquivo maior que 250 KB");
    const content = new TextDecoder("utf-8", { fatal: true }).decode(await selected.arrayBuffer());
    if (load !== fileLoad || version !== revision) return;
    if (new TextEncoder().encode(JSON.stringify({ source: content })).length > 262144) throw new Error("Texto excede o limite de análise de 256 KB");
    source.value = content;
    source.dispatchEvent(new Event("input"));
    status.textContent = selected.name + " carregado";
  } catch (error) { if (load === fileLoad && version === revision) status.textContent = error.message; }
});
function addItem(container, title, detail, severity) {
  const item = document.createElement("div");
  item.className = "item";
  const heading = document.createElement("strong");
  if (severity) { const badge = document.createElement("span"); badge.className = "severity"; badge.textContent = severity; heading.append(badge); }
  heading.append(document.createTextNode(title));
  const small = document.createElement("small"); small.textContent = detail;
  item.append(heading, small); container.append(item);
}
function showList(id, items, render) {
  const container = document.getElementById(id); container.replaceChildren();
  if (!items.length) { const none = document.createElement("p"); none.className = "none"; none.textContent = "Nenhum identificado."; container.append(none); return; }
  for (const item of items) render(container, item);
}
function showCandidates(items) {
  const section = document.getElementById("candidate-section");
  const container = document.getElementById("candidates");
  container.replaceChildren();
  section.hidden = !items.length;
  for (const item of items) {
    const card = document.createElement("div"); card.className = "item";
    const heading = document.createElement("strong"); heading.textContent = "Comando possível · execução desconhecida";
    const value = document.createElement("pre"); value.textContent = item.value;
    const detail = document.createElement("small");
    detail.textContent = "Definição: linha " + item.definitionSpan.start.line + ", coluna " + item.definitionSpan.start.column + " · loop: linha " + item.loopSpan.start.line + ", coluna " + item.loopSpan.start.column + " · argumento: linha " + item.sinkSpan.start.line + ", coluna " + item.sinkSpan.start.column;
    const select = document.createElement("button"); select.type = "button";
    select.textContent = "Ver definição na linha " + item.definitionSpan.start.line + ", coluna " + item.definitionSpan.start.column;
    select.addEventListener("click", () => { source.focus(); source.setSelectionRange(item.definitionSpan.start.offset, item.definitionSpan.end.offset); });
    card.append(heading, value, detail, select); container.append(card);
  }
}
function showManifests(items) {
  const section = document.getElementById("manifest-section");
  const container = document.getElementById("manifests");
  container.replaceChildren();
  section.hidden = !items.length;
  for (const [manifestIndex, manifest] of items.entries()) {
    const heading = document.createElement("div"); heading.className = "item";
    const title = document.createElement("strong");
    title.textContent = "Manifesto " + (manifestIndex + 1) + " · observado no código · execução desconhecida" + (manifest.interrupted ? " · prefixo interrompido" : "");
    const origin = document.createElement("small");
    origin.textContent = "Acumulador: " + manifest.accumulator + " · início: linha " + manifest.initializerSpan.start.line + ", coluna " + manifest.initializerSpan.start.column;
    heading.append(title, origin); container.append(heading);
    for (const [rowIndex, row] of manifest.rows.entries()) {
      const card = document.createElement("div"); card.className = "item";
      const rowTitle = document.createElement("strong");
      rowTitle.textContent = "Linha " + (rowIndex + 1) + " · acréscimo na linha " + row.appendSpan.start.line + ", coluna " + row.appendSpan.start.column;
      card.append(rowTitle);
      for (const [name, field] of [["Rótulo", row.label], ["Caminho", row.path]]) {
        const fieldBox = document.createElement("div"); fieldBox.className = "manifest-field";
        const proof = field.status === "proven" ? "comprovado" : field.status === "symbolic" ? "simbólico" : "desconhecido";
        const detail = document.createElement("small");
        detail.textContent = name + " · " + proof + " · linha " + field.span.start.line + ", coluna " + field.span.start.column;
        const value = document.createElement("pre");
        value.textContent = field.status === "proven" ? field.value : field.expression;
        fieldBox.append(detail, value);
        if (field.status !== "proven" && name === "Caminho") {
          const warning = document.createElement("small"); warning.textContent = "caminho dinâmico não resolvido"; fieldBox.append(warning);
        }
        if (field.status === "symbolic") for (const fragment of field.fragments) {
          const fragmentText = document.createElement("small");
          fragmentText.textContent = "Trecho comprovado: " + fragment.value + " · linha " + fragment.span.start.line + ", coluna " + fragment.span.start.column;
          fieldBox.append(fragmentText);
        }
        const select = document.createElement("button"); select.type = "button";
        select.textContent = "Ver " + name.toLowerCase() + " na linha " + field.span.start.line + ", coluna " + field.span.start.column;
        select.addEventListener("click", () => { source.focus(); source.setSelectionRange(field.span.start.offset, field.span.end.offset); });
        fieldBox.append(select); card.append(fieldBox);
      }
      container.append(card);
    }
  }
}
function origin(item) { return (item.sourceKind === "decoded" ? "Reconstruído" : "Original") + " · linha " + item.span.start.line; }
const diagnosticCopy = {
  UNRESOLVED_DYNAMIC_SHELL_ARGUMENT: ["Comando de shell parcialmente dinâmico", "Parte do comando depende de um valor que não pôde ser determinado."],
  MAX_TRANSFORM_SIZE: ["Limite de tamanho atingido", "A reconstrução foi interrompida para limitar o tamanho do resultado."],
  MAX_TRANSFORM_DEPTH: ["Limite de camadas atingido", "A reconstrução foi interrompida após o limite de camadas."],
};
button.addEventListener("click", async () => {
  if (!source.value.trim()) { status.textContent = "Cole ou abra um script primeiro"; return; }
  const version = revision;
  const body = JSON.stringify({ source: source.value });
  if (new TextEncoder().encode(body).length > 262144) { status.textContent = "Texto excede o limite de análise de 256 KB"; return; }
  report.hidden = true; empty.hidden = false;
  button.disabled = true; status.textContent = "Analisando…";
  try {
    const response = await fetch("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body });
    if (!response.ok) { const error = await response.json(); throw new Error(error.error || "Falha na análise"); }
    const result = await response.json();
    if (version !== revision) return;
    document.getElementById("transform-count").textContent = String(result.transformations.length);
    document.getElementById("finding-count").textContent = String(result.findings.length);
    document.getElementById("indicator-count").textContent = String(result.indicators.length);
    document.getElementById("reconstructed").textContent = result.reconstructedSource;
    document.getElementById("diagnostic-section").hidden = !result.diagnostics.length;
    showList("diagnostics", result.diagnostics, (container, item) => {
      const copy = diagnosticCopy[item.code];
      addItem(container, copy ? copy[0] : item.code, item.code + " · " + (copy ? copy[1] : item.message) + (item.span ? " · linha " + item.span.start.line : ""));
    });
    showCandidates(result.commandCandidates);
    showManifests(result.targetManifests);
    showList("transformations", result.transformations, (container, item) => addItem(container, item.technique, item.original + " → " + item.decoded));
    showList("findings", result.findings, (container, item) => addItem(container, item.title, origin(item) + " · " + item.evidence, item.severity));
    showList("indicators", result.indicators, (container, item) => addItem(container, item.type, origin(item) + " · " + item.value));
    empty.hidden = true; report.hidden = false;
    status.textContent = result.partial ? "Análise parcial" : "Análise concluída";
  } catch (error) { if (version === revision) status.textContent = error.message; }
  finally { button.disabled = false; }
});`;
