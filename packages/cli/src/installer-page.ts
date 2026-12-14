export const installerPage = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Inspecionar instalador · Yopo</title><link rel="stylesheet" href="/app.css"><link rel="stylesheet" href="/installer.css">
<script src="/installer.js" defer></script></head><body>
<header class="masthead"><strong>YOPO</strong><nav><a href="/">Análise de AppleScript</a></nav></header>
<main><section class="intro"><h1>Inspecionar instalador</h1><p>Cole o comando para entender o que ele baixa e como o shell usaria o conteúdo.</p></section>
<label for="command">Comando de instalação</label><textarea id="command" rows="2" spellcheck="false" placeholder="curl -fsSL https://exemplo.invalid/install.sh | sh"></textarea>
<section id="parsed" aria-live="polite"></section><div id="chain"></div></main></body></html>`;

export const installerStyles = `main{max-width:980px}.intro{margin-bottom:24px}#command{margin:8px 0;width:100%;min-height:72px}
a{color:var(--acid)}section,article{overflow-wrap:anywhere}article{margin:18px 0;padding:18px;border:1px solid var(--line);border-radius:10px}
h2,h3,p,pre,select,button,details{margin:10px 0}p,summary,label{line-height:1.45}pre{white-space:pre-wrap;max-height:300px;overflow:auto;background:#0d1411;padding:12px}
button{margin-right:8px}select{display:block;max-width:100%;padding:8px}.notice{color:var(--warn)}.actions a{display:inline-block;margin-right:16px}summary{cursor:pointer}code{overflow-wrap:anywhere}`;

export const installerScript = String.raw`
const command = document.getElementById("command");
const parsed = document.getElementById("parsed");
const chain = document.getElementById("chain");
let revision = 0;
function add(parent, tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  parent.append(node);
  return node;
}
function notice(parent,text) { add(parent,"p",text).className="notice"; }
function link(parent,label,url,external) {
  const a=add(parent,"a",label); a.href=url;
  if(external){ a.target="_blank"; a.rel="noopener noreferrer"; }
  return a;
}
function details(parent,label,text) {
  const box=add(parent,"details"); add(box,"summary",label); add(box,"pre",text);
}
async function post(action,body) {
  const response=await fetch("/api/installer/"+action,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
  const data=await response.json();
  if(!response.ok) throw new Error(data.error || "Falha na consulta.");
  return data;
}
function button(parent,label,task) {
  const b=add(parent,"button",label); b.type="button";
  let message;
  b.onclick=async()=>{
    if(message)message.remove();
    b.disabled=true;
    try{ await task(); }catch(e){message=add(parent,"p",e.message);message.className="notice";}
    finally{b.disabled=false;}
  };
}
command.addEventListener("input", async()=>{
  const current=++revision, source=command.value;
  parsed.replaceChildren();chain.replaceChildren();
  if(!source.trim())return;
  try {
    const p=await post("parse",{source});
    if(current!==revision)return;
    if(!p.supported){
      notice(parsed,p.diagnostic.message);add(parsed,"code",source.slice(p.diagnostic.start,p.diagnostic.end));return;
    }
    if(p.windows){
      const w=p.windows;
      add(parsed,"h2",w.program+" · análise parcial");
      const descriptions={
        missing:"A linha identifica o programa. Faltam argumentos para determinar uma ação ou destino.",
        command:"Os argumentos indicam que o interpretador receberia um comando.",
        interactive:"A opção /K solicita executar o comando e manter a sessão aberta.",
        file:"A opção -File indica um arquivo de script. Seu conteúdo exige inspeção separada.",
        encoded:"A opção -EncodedCommand indica texto codificado. O conteúdo permanece sem interpretação.",
        resource:"O argumento indica o recurso que mshta.exe tentaria abrir. Seu conteúdo permanece desconhecido.",
        partial:"Programa reconhecido. O efeito destes argumentos permanece indeterminado."
      };
      add(parsed,"p",descriptions[w.mode]);
      if(w.arguments){add(parsed,"h3","Argumentos visíveis");add(parsed,"pre",w.arguments);}
      return;
    }
    if(p.literalOutput !== undefined){
      add(parsed,"h2","Texto exibido por echo");
      add(parsed,"p","Neste comando, o pipe entre aspas faz parte do texto quando presente. O echo apenas escreve o argumento na saída.");
      add(parsed,"pre",p.literalOutput);
      return;
    }
    if(p.encodedShell){
      const report=p.encodedShell;
      add(parsed,"h2","Base64 entregue ao shell");
      notice(parsed,"No terminal, o "+report.shell+" executaria o texto decodificado abaixo.");
      add(parsed,"pre",report.text);
      for(const finding of report.findings)add(parsed,"p",finding);
      if(!report.findings.length)add(parsed,"p","O comportamento do texto decodificado exige revisão manual.");
      add(parsed,"p","Inspeção local. Nenhum endereço do conteúdo foi consultado.");
      return;
    }
    add(parsed,"p","O curl "+(p.followRedirects?"segue redirecionamentos e ":"")+(p.immediateShell ? "envia o conteúdo para "+p.shell+". O shell pode começar a executá-lo durante o download." : "baixa o script. Ao executar esse comando no terminal, o Bash recebe a saída do curl como argumento de -c depois que o curl termina."));
    for(const note of p.executionNotes || [])add(parsed,"p",note);
    add(parsed,"pre",p.url);
    button(parsed,"Inspecionar script",async()=>{
      const file=await post("root",{source});
      if(current!==revision)return;
      chain.replaceChildren();renderFile(chain,file);
    });
  }catch(e){if(current===revision)notice(parsed,e.message);}
});
const refMessages={
  absent:"Sem hash de referência.", ambiguous:"Referência ambígua.",invalid:"Referência inválida.",
  match:"O SHA-256 coincide com a referência.",mismatch:"O SHA-256 diverge da referência.",
  "signature-unverified":"Assinatura não verificada."
};
function renderFile(parent,file,context) {
  const card=add(parent,"article");
  add(card,"h2",file.analysis?"Script inspecionado":file.binary.format==="unknown"?"Arquivo de formato desconhecido":"Binário "+file.binary.format);
  if(context){
    add(card,"p","Origem no instalador · "+context.platform.label+" · linha "+context.effect.line);
    add(card,"code",context.effect.text);
  }
  add(card,"p","URL solicitada · "+file.requestedUrl);
  add(card,"p","Destino final · "+file.finalUrl);
  add(card,"p",file.size+" bytes · SHA-256 "+file.sha256);
  if(file.analysis){
    details(card,"Ver script completo",file.source);
    link(card,"Salvar cópia inspecionada","/api/installer/save/"+file.id,false);
    renderPlatforms(card,file);return;
  }
  const arches=file.binary.architectures;
  if(arches.length)add(card,"p","Arquitetura do arquivo · "+arches.join(", "));
  if(context){
    const p=context.platform,e=context.effect;
    if((p.arch && arches.length && !arches.includes(p.arch==="aarch64"?"arm64":p.arch)) ||
       (p.os==="Linux" && file.binary.format==="Mach-O") || (p.os==="Darwin" && file.binary.format==="ELF"))
      notice(card,"Plataforma incompatível com o arquivo recebido.");
    if(e.path)add(card,"p","Caminho no instalador · "+e.path);
    for(const call of e.invocations || []){
      details(card,"Execução na linha "+call.line+" · "+(call.sudo?"com sudo":"sem sudo explícito"),call.text);
    }
    if(e.referenceLine)add(card,"p","Referência de integridade · linha "+e.referenceLine);
    if(e.signature)notice(card,"Assinatura indicada no instalador. Verificação pendente.");
  }
  notice(card,"O comportamento interno e a autoria desta cópia continuam sem confirmação.");
  const reference=add(card,"p",refMessages[file.reference.state]);
  if(context && !context.effect.referenceAmbiguous && context.effect.manifestUrl){
    const url=context.effect.manifestUrl;
    add(card,"code",url);
    button(card,"Consultar manifesto",async()=>{
      const result=await post("manifest",{id:file.id,url});
      reference.textContent=refMessages[result.reference.state]+" Origem · "+result.origin;
    });
  }
  const reputation=add(card,"section");add(reputation,"h3","Reputação da cópia");
  const status=add(reputation,"p","MalwareBazaar ainda não consultado.");
  button(reputation,"Consultar SHA-256 no MalwareBazaar",async()=>{
    const r=await post("reputation",{id:file.id});
    status.textContent=({found:"Amostra catalogada. Recomendamos interromper a instalação. ",
      unknown:"Hash desconhecido no momento da consulta. Uma amostra maliciosa ainda não catalogada teria o mesmo resultado.",
      unavailable:"Consulta indisponível.",unconfigured:"Não consultado. Chave do MalwareBazaar ausente."})[r.state];
    if(r.state==="found")link(status,"Ver registro",r.url,true);
  });
  button(reputation,"Copiar SHA-256",()=>navigator.clipboard.writeText(file.sha256));
  const actions=add(reputation,"p");actions.className="actions";
  link(actions,"Busca manual no MalwareBazaar","https://bazaar.abuse.ch/browse/",true);
  link(actions,"Procurar relatório no VirusTotal","https://www.virustotal.com/gui/file/"+file.sha256,true);
  add(reputation,"p","Confira a data do relatório. Zero detecções descreve o resultado dos mecanismos naquela análise.");
  link(card,"Salvar cópia inspecionada","/api/installer/save/"+file.id,false);
  const upload=add(card,"details");add(upload,"summary","Enviar manualmente ao VirusTotal");
  add(upload,"p","O envio público pode compartilhar esta cópia com parceiros e tornar o relatório público. Envie somente arquivos que você pode compartilhar.");
  link(upload,"Abrir página de envio","https://www.virustotal.com/gui/home/upload",true);
}
function renderPlatforms(card,file,selected){
  const box=add(card,"section"), platforms=file.analysis.platforms;
  let choice;
  if(platforms.length>1 || platforms.some(p=>p.effects.some(e=>e.evidence))){
    const label=add(box,"label","Plataforma de destino");choice=add(label,"select");
    add(choice,"option","Selecione a plataforma").value="";
    for(const p of platforms)add(choice,"option",p.label).value=p.id;
    choice.value=selected||"";
  }
  const slot=add(box,"div");
  function show(){
    slot.replaceChildren();
    const platform=choice?platforms.find(p=>p.id===choice.value):platforms[0];
    if(!platform)return;
    const group=add(slot,"div");
    if(!platform.effects.length)notice(group,"Nenhum efeito reconhecido neste trecho.");
    for(const effect of platform.effects){
      const row=add(group,"section");
      const labels={download:"Download",execute:"Execução",mkdir:"Criação de diretório",profile:"Escrita em perfil",unknown:"Trecho não interpretado",version:"Consulta de versão",checksum:"Referência de integridade"};
      add(row,"h3",(labels[effect.kind]||effect.kind)+" · linha "+effect.line);
      add(row,"code",effect.text);
      if(effect.condition)add(row,"p",effect.condition);
      if(effect.evidence){
        details(row,"Ver linhas que justificam a URL",effect.evidence.map(e=>e.line+" · "+e.text).join("\n"));
        add(row,"p","Análise parcial até este download. O restante do script exige revisão.");
      }
      const input={id:file.id,platform:platform.id,line:effect.line};
      if(effect.kind==="version" && effect.versionUrl){
        add(row,"p",effect.versionUrl);
        button(row,"Consultar versão",async()=>{
          const result=await post("version",{...input,url:effect.versionUrl});
          if(!row.isConnected)return;
          file={...file,id:result.id,analysis:result.analysis};box.remove();
          add(card,"p","Versão recebida · "+result.value);renderPlatforms(card,file,platform.id);
        });
      }
      if(effect.kind==="download"){
        if(!effect.url){notice(row,"Destino indeterminado · "+(effect.expression||effect.text));continue;}
        add(row,"pre",effect.url);
        const child=add(row,"div");
        button(row,"Inspecionar este arquivo também",async()=>{
          const result=await post("child",{...input,url:effect.url});
          if(!row.isConnected)return;
          child.replaceChildren();renderFile(child,result,{effect,platform});
        });
      }
    }
  }
  if(choice)choice.onchange=show;
  show();
}
`;
