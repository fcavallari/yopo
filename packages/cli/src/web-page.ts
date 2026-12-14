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
    <div class="header-controls"><div class="local-tag"><span class="pulse"></span> <span data-i18n="local">Análise local · sem execução</span></div><label class="language-control"><span data-i18n="language">Idioma</span> <select id="language" aria-label="Idioma"><option value="pt">Português</option><option value="en">English</option></select></label></div>
  </header>
  <main>
    <section class="intro">
      <p class="eyebrow" data-i18n="eyebrow">ATRAVÉS DA OFUSCAÇÃO</p>
      <h1><span data-i18n="headline">Veja o que o script</span> <em data-i18n="headlineEm">esconde.</em></h1>
      <p data-i18n="intro">Reconstrua trechos ofuscados, identifique indicadores e examine pontos de atenção sem executar a amostra.</p>
    </section>
    <div class="workspace">
      <section class="panel source-panel" aria-labelledby="source-title">
        <div class="panel-head"><div><span class="step">01</span><h2 id="source-title" data-i18n="sourceTitle">Código de entrada</h2></div><span class="panel-note" data-i18n="sourceNote">.applescript · texto UTF-8</span></div>
        <label class="file-control"><span data-i18n="open">Abrir arquivo</span> <input id="file" type="file" accept=".applescript,.osascript,.txt,text/plain"></label>
        <textarea id="source" spellcheck="false" aria-label="Código AppleScript" placeholder="Cole aqui o AppleScript que deseja analisar…"></textarea>
        <div class="panel-foot"><span id="count">0 caracteres</span><button id="analyze" type="button"> <span data-i18n="analyze">Analisar script</span> <span aria-hidden="true">↗</span></button></div>
      </section>
      <section class="panel result-panel" aria-labelledby="result-title">
        <div class="panel-head"><div><span class="step">02</span><h2 id="result-title" data-i18n="resultTitle">Resultado</h2></div><span id="status" class="status">Aguardando análise</span></div>
        <div id="empty" class="empty"><div class="eye" aria-hidden="true">◉</div><strong data-i18n="emptyTitle">O véu ainda está fechado.</strong><p data-i18n="emptyText">Cole ou abra um script e inicie a análise.</p></div>
        <div id="report" class="report" hidden>
          <div class="stats"><div><strong id="transform-count">0</strong><span data-i18n="transformations">transformações</span></div><div><strong id="finding-count">0</strong><span data-i18n="findings">pontos de atenção</span></div><div><strong id="indicator-count">0</strong><span data-i18n="indicators">indicadores</span></div></div>
          <div id="sink-section" class="report-section" hidden><h3 data-i18n="sinkTitle">Comandos shell</h3><p class="none" data-i18n="sinkText">Em ordem de origem; a execução é desconhecida. ⟨…⟩ marca o que o Yopo não conseguiu provar.</p><div id="sinks"></div></div>
          <div class="report-section"><h3 data-i18n="reconstructed">Código reconstruído</h3><pre id="reconstructed"></pre></div>
          <div id="diagnostic-section" class="report-section" hidden><h3 data-i18n="limitsTitle">Limites da análise</h3><div id="diagnostics"></div></div>
          <div id="candidate-section" class="report-section" hidden><h3 data-i18n="candidateTitle">Comandos possíveis</h3><p class="none" data-i18n="candidateText">São valores possíveis; a execução é desconhecida. O Yopo nunca executa a amostra.</p><div id="candidates"></div></div>
          <div id="manifest-section" class="report-section" hidden><h3 data-i18n="manifestTitle">Alvos observados no código</h3><p class="none" data-i18n="manifestText">Linhas em ordem de origem. A execução é desconhecida; caminhos dinâmicos não são indicadores completos.</p><div id="manifests"></div></div>
          <div class="report-section"><h3 data-i18n="transformationsTitle">Transformações</h3><div id="transformations"></div></div>
          <div class="report-section"><h3 data-i18n="findingsTitle">Pontos de atenção</h3><div id="findings"></div></div>
          <div class="report-section"><h3 data-i18n="indicatorsTitle">Indicadores</h3><div id="indicators"></div></div>
        </div>
      </section>
    </div>
    <footer data-i18n="footer">Yopo analisa texto estaticamente. Conteúdo reconstruído continua não confiável. Nenhum script é executado.</footer>
  </main>
</body>
</html>`;

export const styles = `[hidden]{display:none!important}:root{color-scheme:dark;--bg:#0d1312;--panel:#161e1b;--line:#34443b;--text:#e5e9dc;--muted:#9da99a;--acid:#b9f071;--warn:#ffc17b}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% -20%,#293d2a 0,transparent 32%),var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}.masthead{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:18px max(28px,calc((100vw - 1440px)/2));gap:16px}.brand{display:flex;align-items:center;gap:12px}.brand-mark{display:grid;place-items:center;width:40px;height:40px;background:var(--acid);color:#172015;font-weight:900;font-size:25px;clip-path:polygon(50% 0,100% 25%,100% 75%,50% 100%,0 75%,0 25%)}.brand strong{display:block;letter-spacing:.19em;font-size:18px}.brand small{display:block;color:var(--muted);font-size:11px;letter-spacing:.1em}.local-tag{border:1px solid var(--line);border-radius:30px;padding:8px 13px;color:var(--muted);font-size:12px}.pulse{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--acid);margin-right:6px;box-shadow:0 0 10px var(--acid)}.header-controls{display:flex;align-items:center;gap:14px}.language-control{font-size:12px;color:var(--muted);white-space:nowrap}.language-control select{margin-left:5px;background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:7px}main{max-width:1440px;margin:auto;padding:42px 28px}.intro{max-width:760px;margin-bottom:36px}.eyebrow,.step{font-family:ui-monospace,SFMono-Regular,monospace;color:var(--acid);font-size:11px;letter-spacing:.16em}.intro h1{font-size:clamp(36px,5vw,68px);line-height:1.02;letter-spacing:-.055em;margin:12px 0 18px;font-weight:700}.intro h1 em{font-family:Georgia,serif;color:var(--acid);font-weight:400}.intro>p:last-child{color:var(--muted);max-width:650px;line-height:1.55;margin:0}.workspace{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:16px;align-items:start}.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;min-width:0;overflow:hidden}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:19px 22px;border-bottom:1px solid var(--line)}.panel-head>div{display:flex;align-items:center;gap:12px}.panel h2{font-size:15px;margin:0;font-weight:600}.panel-note,.status{font-size:11px;color:var(--muted)}.file-control{display:inline-block;margin:18px 22px 14px;color:var(--acid);font-size:12px;cursor:pointer;border:1px dashed var(--line);border-radius:8px;padding:9px 12px}.file-control:hover{border-color:var(--acid)}.file-control input{display:none}textarea{display:block;width:calc(100% - 44px);margin:0 22px;min-height:385px;resize:vertical;border:1px solid #3d4d42;border-radius:8px;background:#0d1411;color:#d7e5d0;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;padding:17px;outline:none}textarea:focus{border-color:var(--acid)}textarea::placeholder{color:#778578}.panel-foot{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:17px 22px;color:var(--muted);font-size:11px}button{border:0;background:var(--acid);color:#14200f;border-radius:7px;padding:12px 17px;font-weight:700;cursor:pointer}button:hover{background:#d1ffa0}button:disabled{opacity:.55;cursor:wait}.empty{min-height:524px;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;color:var(--muted);padding:30px}.empty .eye{font-size:48px;color:var(--acid);margin-bottom:18px}.empty strong{color:var(--text);font-size:16px}.empty p{font-size:13px}.report{padding:22px;max-height:640px;overflow:auto}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:24px}.stats div{background:#202b23;border:1px solid var(--line);padding:14px;border-radius:8px}.stats strong{display:block;color:var(--acid);font-size:26px}.stats span{color:var(--muted);font-size:11px}.report-section{margin-top:22px}.report-section h3{font-size:12px;text-transform:uppercase;letter-spacing:.12em;color:var(--muted);margin:0 0 10px}.report-section pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0d1411;border:1px solid var(--line);border-radius:8px;padding:14px;font:12px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;max-height:280px;overflow:auto}.item{border:1px solid var(--line);border-radius:8px;padding:12px;margin:7px 0;overflow-wrap:anywhere}.item strong{display:block;font-size:13px}.item small{display:block;margin-top:5px;color:var(--muted);font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}.severity{color:var(--warn);font-size:10px;letter-spacing:.1em;text-transform:uppercase;margin-right:6px}.none{font-size:12px;color:var(--muted)}footer{color:#849184;font-size:11px;margin-top:24px;text-align:center}@media(max-width:900px){.workspace{grid-template-columns:1fr}.empty{min-height:280px}.report{max-height:none}}.sink{display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 12px;align-items:start}.sink button{padding:6px 9px;font:11px ui-monospace,SFMono-Regular,monospace}.sink small{margin:0;align-self:center}.sink pre{grid-column:1/-1;margin:2px 0 0;max-height:200px}.dyn{color:var(--warn);background:#2b2416;border-radius:3px;padding:0 2px}.manifest-field{margin-top:12px;padding-top:10px;border-top:1px solid var(--line)}.manifest-field pre{margin:6px 0;max-height:160px}.manifest-field button{margin-top:8px;padding:8px 10px;font-size:11px}@media(max-width:560px){.masthead{padding:14px 18px}.local-tag{font-size:0;padding:9px}.local-tag .pulse{margin:0}main{padding:30px 16px}.panel-head{padding:16px}.panel-note{display:none}.file-control{margin-left:16px}textarea{width:calc(100% - 32px);margin:0 16px}.panel-foot{padding:16px}}`;

export const script = `const source = document.getElementById("source");
const file = document.getElementById("file");
const button = document.getElementById("analyze");
const count = document.getElementById("count");
const status = document.getElementById("status");
const empty = document.getElementById("empty");
const report = document.getElementById("report");
const language = document.getElementById("language");
const L = (pt, en) => locale === "pt" ? pt : en;
const translations = {
  pt: { passwordValidation:"Validação de senha local", tccTampering:"Adulteração de permissões de privacidade (TCC)", remoteExecution:"Código baixado executado por interpretador", detachedExecution:"Processo desvinculado em segundo plano", blockchainLookup:"Consulta a contrato inteligente (possível resolução de C2)", cryptoAddress:"endereço de carteira ou contrato", sinkTitle:"Comandos shell", sinkText:"Em ordem de origem; a execução é desconhecida. ⟨…⟩ marca o que o Yopo não conseguiu provar.", limitsTitle:"Limites da análise", candidateTitle:"Comandos possíveis", candidateText:"São valores possíveis; a execução é desconhecida. O Yopo nunca executa a amostra.", manifestTitle:"Alvos observados no código", manifestText:"Linhas em ordem de origem. A execução é desconhecida; caminhos dinâmicos não são indicadores completos.", local:"Análise local · sem execução", language:"Idioma", eyebrow:"ATRAVÉS DA OFUSCAÇÃO", headline:"Veja o que o script", headlineEm:"esconde.", intro:"Reconstrua trechos ofuscados, identifique indicadores e examine pontos de atenção sem executar a amostra.", sourceTitle:"Código de entrada", sourceNote:".applescript · texto UTF-8", open:"Abrir arquivo", analyze:"Analisar script", resultTitle:"Resultado", emptyTitle:"O véu ainda está fechado.", emptyText:"Cole ou abra um script e inicie a análise.", transformations:"transformações", findings:"pontos de atenção", indicators:"indicadores", reconstructed:"Código reconstruído", transformationsTitle:"Transformações", findingsTitle:"Pontos de atenção", indicatorsTitle:"Indicadores", footer:"Yopo analisa texto estaticamente. Conteúdo reconstruído continua não confiável. Nenhum script é executado.", placeholder:"Cole aqui o AppleScript que deseja analisar…", sourceLabel:"Código AppleScript", title:"Yopo — análise de AppleScript", waiting:"Aguardando análise", changed:"Entrada alterada", loading:"Carregando arquivo…", loaded:"carregado", tooLarge:"Arquivo maior que 250 KB", limit:"Texto excede o limite de análise de 256 KB", emptyInput:"Cole ou abra um script primeiro", analyzing:"Analisando…", failed:"Falha na análise", fileFailed:"Falha ao ler arquivo de texto UTF-8", concatenation:"concatenação", none:"Nenhum identificado.", partial:"Análise parcial", complete:"Análise concluída", chars:"caracteres", shellExecution:"Execução de comando shell", credentialPrompt:"Solicitação de credenciais", browserCollection:"Coleta de dados de navegador ou carteira", persistence:"Possível local de persistência", profiling:"Coleta de identidade do sistema", exfiltration:"Possível exfiltração de dados", info:"informativo", low:"baixo", medium:"médio", high:"alto", critical:"crítico", url:"URL", domain:"domínio", path:"caminho", command:"comando", blob:"conteúdo codificado", literal:"literal", variable:"propagação de variável", fragment:"fragmento estático" },
  en: { passwordValidation:"Local password validation", tccTampering:"Privacy permission (TCC) tampering", remoteExecution:"Downloaded code piped to an interpreter", detachedExecution:"Detached background process", blockchainLookup:"Smart-contract lookup (possible C2 resolution)", cryptoAddress:"wallet or contract address", sinkTitle:"Shell commands", sinkText:"In source order; execution unknown. ⟨…⟩ marks what Yopo could not prove.", limitsTitle:"Analysis limitations", candidateTitle:"Possible commands", candidateText:"These are possible values; execution is unknown. Yopo never executes the sample.", manifestTitle:"Targets observed in code", manifestText:"Rows appear in source order. Execution is unknown; dynamic paths are not complete indicators.", local:"Local analysis · no execution", language:"Language", eyebrow:"THROUGH THE OBFUSCATION", headline:"See what the script", headlineEm:"hides.", intro:"Reconstruct obfuscated fragments, identify indicators, and examine findings without executing the sample.", sourceTitle:"Input code", sourceNote:".applescript · UTF-8 text", open:"Open file", analyze:"Analyze script", resultTitle:"Result", emptyTitle:"The veil is still closed.", emptyText:"Paste or open a script and start the analysis.", transformations:"transformations", findings:"findings", indicators:"indicators", reconstructed:"Reconstructed code", transformationsTitle:"Transformations", findingsTitle:"Findings", indicatorsTitle:"Indicators", footer:"Yopo analyzes text statically. Reconstructed content remains untrusted. No scripts are executed.", placeholder:"Paste the AppleScript you want to analyze…", sourceLabel:"AppleScript code", title:"Yopo — AppleScript analysis", waiting:"Waiting for analysis", changed:"Input changed", loading:"Loading file…", loaded:"loaded", tooLarge:"File exceeds 250 KB", limit:"Text exceeds the 256 KB analysis limit", emptyInput:"Paste or open a script first", analyzing:"Analyzing…", failed:"Analysis failed", fileFailed:"Unable to read UTF-8 text file", concatenation:"concatenation", none:"None identified.", partial:"Partial analysis", complete:"Analysis complete", chars:"characters", shellExecution:"Shell command execution", credentialPrompt:"Credential prompt", browserCollection:"Browser or wallet data collection", persistence:"Potential persistence location", profiling:"Host identity collection", exfiltration:"Potential network exfiltration", info:"info", low:"low", medium:"medium", high:"high", critical:"critical", url:"URL", domain:"domain", path:"path", command:"command", blob:"encoded content", literal:"literal", variable:"variable propagation", fragment:"static fragment" }
};
let locale = "pt";
let statusKey = "waiting";
let statusDetail = "";
let currentResult = null;
const t = key => translations[locale][key] || key;
function setStatus(key, detail = "") { statusKey = key; statusDetail = detail; status.textContent = detail ? detail + " " + t(key) : t(key); }
function updateLanguage() {
  if (document.documentElement) document.documentElement.lang = locale === "pt" ? "pt-BR" : "en";
  if (document.querySelectorAll) document.querySelectorAll("[data-i18n]").forEach(element => { element.textContent = t(element.getAttribute("data-i18n")); });
  if (source.setAttribute) { source.setAttribute("placeholder", t("placeholder")); source.setAttribute("aria-label", t("sourceLabel")); language.setAttribute("aria-label", t("language")); }
  document.title = t("title");
  count.textContent = source.value.length + " " + t("chars");
  setStatus(statusKey, statusDetail);
  if (currentResult && !report.hidden) renderResult(currentResult);
}
language.value = locale;
language.addEventListener("change", () => { locale = language.value === "en" ? "en" : "pt"; updateLanguage(); });
let revision = 0;
let fileLoad = 0;
source.addEventListener("input", () => {
  revision++;
  count.textContent = source.value.length + " " + t("chars");
  report.hidden = true; empty.hidden = false;
  document.getElementById("manifests").replaceChildren();
  document.getElementById("manifest-section").hidden = true;
  document.getElementById("sinks").replaceChildren();
  document.getElementById("sink-section").hidden = true;
  setStatus("changed");
});
file.addEventListener("change", async () => {
  const selected = file.files[0];
  if (!selected) return;
  const load = ++fileLoad;
  const version = ++revision;
  report.hidden = true; empty.hidden = false;
  setStatus("loading");
  try {
    if (selected.size > 250000) throw new Error(t("tooLarge"));
    const content = new TextDecoder("utf-8", { fatal: true }).decode(await selected.arrayBuffer());
    if (load !== fileLoad || version !== revision) return;
    if (new TextEncoder().encode(JSON.stringify({ source: content })).length > 262144) throw new Error(t("limit"));
    source.value = content;
    source.dispatchEvent(new Event("input"));
    setStatus("loaded", selected.name);
  } catch (error) { if (load === fileLoad && version === revision) setStatus(error.message === t("tooLarge") ? "tooLarge" : error.message === t("limit") ? "limit" : "fileFailed"); }
});
function addItem(container, title, detail, severity) {
  const item = document.createElement("div");
  item.className = "item";
  const heading = document.createElement("strong");
  if (severity) { const badge = document.createElement("span"); badge.className = "severity"; badge.textContent = severity; heading.append(badge); }
  heading.append(document.createTextNode(title));
  item.append(heading);
  for (const row of Array.isArray(detail) ? detail : [detail]) { const small = document.createElement("small"); small.textContent = row; item.append(small); }
  container.append(item);
}
function showList(id, items, render) {
  const container = document.getElementById(id); container.replaceChildren();
  if (!items.length) { const none = document.createElement("p"); none.className = "none"; none.textContent = t("none"); container.append(none); return; }
  for (const item of items) render(container, item);
}
function showCandidates(items) {
  const section = document.getElementById("candidate-section");
  const container = document.getElementById("candidates");
  container.replaceChildren();
  section.hidden = !items.length;
  for (const item of items) {
    const card = document.createElement("div"); card.className = "item";
    const heading = document.createElement("strong"); heading.textContent = L("Comando possível · execução desconhecida", "Possible command · execution unknown");
    const value = document.createElement("pre"); value.textContent = item.value;
    const detail = document.createElement("small");
    detail.textContent = L("Definição: linha ", "Definition: line ") + item.definitionSpan.start.line + L(", coluna ", ", column ") + item.definitionSpan.start.column + L(" · loop: linha ", " · loop: line ") + item.loopSpan.start.line + L(", coluna ", ", column ") + item.loopSpan.start.column + L(" · argumento: linha ", " · argument: line ") + item.sinkSpan.start.line + L(", coluna ", ", column ") + item.sinkSpan.start.column;
    const select = document.createElement("button"); select.type = "button";
    select.textContent = L("Ver definição na linha ", "View definition at line ") + item.definitionSpan.start.line + L(", coluna ", ", column ") + item.definitionSpan.start.column;
    select.addEventListener("click", () => { source.focus(); source.setSelectionRange(item.definitionSpan.start.offset, item.definitionSpan.end.offset); });
    card.append(heading, value, detail, select); container.append(card);
  }
}
function showSinks(items) {
  const section = document.getElementById("sink-section");
  const container = document.getElementById("sinks");
  container.replaceChildren();
  section.hidden = !items.length;
  for (const item of items) {
    const card = document.createElement("div"); card.className = "item sink";
    const select = document.createElement("button"); select.type = "button";
    select.textContent = L("linha ", "line ") + item.span.start.line + L(", coluna ", ", column ") + item.span.start.column;
    select.addEventListener("click", () => { source.focus(); source.setSelectionRange(item.span.start.offset, item.span.end.offset); });
    const proof = document.createElement("small");
    proof.textContent = (item.status === "proven" ? L("comprovado", "proven") : item.status === "symbolic" ? L("simbólico", "symbolic") : L("desconhecido", "unknown")) + L(" · execução desconhecida", " · execution unknown") + (item.truncated ? L(" · truncado", " · truncated") : "");
    const pre = document.createElement("pre"); const code = document.createElement("code");
    for (const part of item.parts) {
      if (part.kind === "text") code.append(document.createTextNode(part.value));
      else { const dyn = document.createElement("span"); dyn.className = "dyn"; dyn.textContent = "⟨" + part.expression + "⟩"; code.append(dyn); }
    }
    pre.append(code); card.append(select, proof, pre); container.append(card);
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
    title.textContent = L("Manifesto ", "Manifest ") + (manifestIndex + 1) + L(" · observado no código · execução desconhecida", " · observed in code · execution unknown") + (manifest.interrupted ? L(" · prefixo interrompido", " · interrupted prefix") : "");
    const origin = document.createElement("small");
    origin.textContent = L("Acumulador: ", "Accumulator: ") + manifest.accumulator + L(" · início: linha ", " · start: line ") + manifest.initializerSpan.start.line + L(", coluna ", ", column ") + manifest.initializerSpan.start.column;
    heading.append(title, origin); container.append(heading);
    for (const [rowIndex, row] of manifest.rows.entries()) {
      const card = document.createElement("div"); card.className = "item";
      const rowTitle = document.createElement("strong");
      rowTitle.textContent = L("Linha ", "Row ") + (rowIndex + 1) + L(" · acréscimo na linha ", " · append at line ") + row.appendSpan.start.line + L(", coluna ", ", column ") + row.appendSpan.start.column;
      card.append(rowTitle);
      for (const [name, field] of [[L("Rótulo", "Label"), row.label], [L("Caminho", "Path"), row.path]]) {
        const fieldBox = document.createElement("div"); fieldBox.className = "manifest-field";
        const proof = field.status === "proven" ? L("comprovado", "proven") : field.status === "symbolic" ? L("simbólico", "symbolic") : L("desconhecido", "unknown");
        const detail = document.createElement("small");
        detail.textContent = name + " · " + proof + L(" · linha ", " · line ") + field.span.start.line + L(", coluna ", ", column ") + field.span.start.column;
        const value = document.createElement("pre");
        value.textContent = field.status === "proven" ? field.value : field.expression;
        fieldBox.append(detail, value);
        if (field.status !== "proven" && name === L("Caminho", "Path")) {
          const warning = document.createElement("small"); warning.textContent = L("caminho dinâmico não resolvido", "unresolved dynamic path"); fieldBox.append(warning);
        }
        if (field.status === "symbolic") for (const fragment of field.fragments) {
          const fragmentText = document.createElement("small");
          fragmentText.textContent = L("Trecho comprovado: ", "Proven fragment: ") + fragment.value + L(" · linha ", " · line ") + fragment.span.start.line + L(", coluna ", ", column ") + fragment.span.start.column;
          fieldBox.append(fragmentText);
        }
        const select = document.createElement("button"); select.type = "button";
        select.textContent = L("Ver ", "View ") + name.toLowerCase() + L(" na linha ", " at line ") + field.span.start.line + L(", coluna ", ", column ") + field.span.start.column;
        select.addEventListener("click", () => { source.focus(); source.setSelectionRange(field.span.start.offset, field.span.end.offset); });
        fieldBox.append(select); card.append(fieldBox);
      }
      container.append(card);
    }
  }
}
const sourceRank = { original: 0, decoded: 1, "shell-sink": 2 };
const severityRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
function sourceLabel(kind) { return kind === "decoded" ? L("Reconstruído", "Reconstructed") : kind === "shell-sink" ? L("Comando shell", "Shell command") : L("Original", "Original"); }
function lineList(lines) { return (lines.length > 1 ? L("linhas ", "lines ") : L("linha ", "line ")) + lines.join(", "); }
function firstLine(items) { return items.reduce((least, item) => Math.min(least, item.span.start.line), Infinity); }
function groupBy(items, key) {
  const groups = new Map();
  for (const item of items) { const name = key(item); if (groups.has(name)) groups.get(name).push(item); else groups.set(name, [item]); }
  return [...groups.values()];
}
// One row per source and text, with its lines; exact repeats collapse, and sources with the same text on the same lines share a row.
function placeRows(items, text) {
  const bySource = new Map();
  for (const item of items) {
    const name = JSON.stringify([item.sourceKind, text(item)]);
    if (!bySource.has(name)) bySource.set(name, { kind: item.sourceKind, text: text(item), lines: new Set() });
    bySource.get(name).lines.add(item.span.start.line);
  }
  const merged = new Map();
  for (const row of bySource.values()) {
    const lines = [...row.lines].sort((a, b) => a - b);
    const name = JSON.stringify([row.text, lines]);
    if (merged.has(name)) merged.get(name).kinds.push(row.kind); else merged.set(name, { kinds: [row.kind], text: row.text, lines });
  }
  const rows = [...merged.values()];
  for (const row of rows) row.kinds.sort((a, b) => sourceRank[a] - sourceRank[b]);
  return rows.sort((a, b) => a.lines[0] - b.lines[0] || sourceRank[a.kinds[0]] - sourceRank[b.kinds[0]]);
}
function placeLabel(row) { return row.kinds.map(sourceLabel).join(", ") + " · " + lineList(row.lines); }
const getDiagnosticCopy = () => locale === "pt" ? {
  UNRESOLVED_DYNAMIC_SHELL_ARGUMENT: ["Comando de shell parcialmente dinâmico", "Parte do comando depende de um valor que não pôde ser determinado."],
  MAX_TRANSFORM_SIZE: ["Limite de tamanho atingido", "A reconstrução foi interrompida para limitar o tamanho do resultado."],
  MAX_TRANSFORM_DEPTH: ["Limite de camadas atingido", "A reconstrução foi interrompida após o limite de camadas."],
} : {
  UNRESOLVED_DYNAMIC_SHELL_ARGUMENT: ["Partially dynamic shell command", "Part of the command depends on a value that could not be determined."],
  MAX_TRANSFORM_SIZE: ["Size limit reached", "Reconstruction stopped to limit the result size."],
  MAX_TRANSFORM_DEPTH: ["Layer limit reached", "Reconstruction stopped after reaching the layer limit."],
};
const findingKeys = { "shell-execution":"shellExecution", "credential-prompt":"credentialPrompt", "browser-collection":"browserCollection", "persistence":"persistence", "host-profiling":"profiling", "network-exfiltration":"exfiltration", "password-validation":"passwordValidation", "tcc-tampering":"tccTampering", "remote-code-execution":"remoteExecution", "detached-execution":"detachedExecution", "blockchain-lookup":"blockchainLookup" };
const indicatorKeys = { "encoded-blob":"blob", "crypto-address":"cryptoAddress" };
const techniqueKeys = { "variable-propagation":"variable", "static-fragment":"fragment" };
function renderResult(result) {
  document.getElementById("transform-count").textContent = String(result.transformations.length);
  const findingGroups = groupBy(result.findings, item => item.id).sort((a, b) => severityRank[a[0].severity] - severityRank[b[0].severity] || firstLine(a) - firstLine(b));
  const indicatorGroups = groupBy(result.indicators, item => JSON.stringify([item.type, item.value])).sort((a, b) => firstLine(a) - firstLine(b));
  document.getElementById("finding-count").textContent = String(findingGroups.length);
  document.getElementById("indicator-count").textContent = String(indicatorGroups.length);
  document.getElementById("reconstructed").textContent = result.reconstructedSource;
  document.getElementById("diagnostic-section").hidden = !(result.diagnostics || []).length;
  showList("diagnostics", result.diagnostics || [], (container, item) => {
    const copy = getDiagnosticCopy()[item.code];
    addItem(container, copy ? copy[0] : item.code, item.code + " · " + (copy ? copy[1] : item.message) + (item.span ? " · " + L("linha ", "line ") + item.span.start.line : ""));
  });
  showSinks(result.shellSinks || []);
  showCandidates(result.commandCandidates || []);
  showManifests(result.targetManifests || []);
  showList("transformations", result.transformations, (container, item) => addItem(container, t(techniqueKeys[item.technique] || item.technique), item.original + " → " + item.decoded));
  showList("findings", findingGroups, (container, group) => addItem(container, findingKeys[group[0].id] ? t(findingKeys[group[0].id]) : group[0].title,
    placeRows(group, item => item.evidence).map(row => placeLabel(row) + " · " + row.text), t(group[0].severity)));
  showList("indicators", indicatorGroups, (container, group) => addItem(container, t(indicatorKeys[group[0].type] || group[0].type),
    [placeRows(group, () => "").map(placeLabel).join("; ") + " · " + group[0].value]));
}
button.addEventListener("click", async () => {
  if (!source.value.trim()) { setStatus("emptyInput"); return; }
  const version = revision;
  const body = JSON.stringify({ source: source.value });
  if (new TextEncoder().encode(body).length > 262144) { setStatus("limit"); return; }
  report.hidden = true; empty.hidden = false;
  button.disabled = true; setStatus("analyzing");
  try {
    const response = await fetch("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body });
    if (!response.ok) { const error = await response.json(); throw new Error(t("failed")); }
    const result = await response.json();
    if (version !== revision) return;
    currentResult = result;
    renderResult(result);
    empty.hidden = true; report.hidden = false;
    setStatus(result.partial ? "partial" : "complete");
  } catch (error) { if (version === revision) setStatus("failed"); }
  finally { button.disabled = false; }
});`;
