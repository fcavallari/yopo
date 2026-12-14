# Plano de implementação da inspeção de instaladores no Yopo

**Objetivo.** Permitir que um desenvolvedor inspecione um comando copiado, siga os downloads da plataforma escolhida e decida se executaria aquela cópia do binário. [Proposta de MVP](../../design/2026-12-14-inspecao-de-instaladores.md)

**Arquitetura.** O motor TypeScript em `packages/engine` interpreta texto e bytes em memória. O servidor Node em `packages/cli` faz as consultas autorizadas e guarda as cópias inspecionadas durante a sessão. A interface local apresenta cada resultado junto à linha que o originou. Usar o executor de testes existente, `tsx --test`, com transporte simulado e arquivos de exemplo inertes.

**Execução do plano.** Implementar na ordem abaixo. Em cada etapa, escrever primeiro o teste de aceite, observar a falha, implementar e verificar o resultado antes de seguir. Para execução assistida, usar a habilidade de execução de planos ou de desenvolvimento com subagentes conforme o método escolhido.

## 1. Explicar o comando colado

- [x] Criar `packages/engine/src/installer-command.ts` com a função pura `parseInstallerCommand(source)`. Reconhecer uma URL HTTP(S) literal, aspas, as opções curtas f, s, S e L, isoladas ou agrupadas, e um único pipe para sh. Registrar se o comando segue redirecionamentos. Marcar o primeiro trecho não suportado quando a interpretação depender de outra construção.
- [x] Expor o módulo por um subcaminho de `@yopo/engine`, preservando a exportação atual. Adicionar o modo “Instalador” em `packages/cli/src/web-page.ts` e uma rota local de interpretação em `web.ts`. Manter o texto original disponível no resultado.

**Aceite.** Em `packages/engine/test/installer-command.test.ts`, o exemplo da proposta identifica URL, redirecionamento e execução imediata pelo shell. Uma opção desconhecida ou um comando adicional produz diagnóstico com posição e impede o download. Em `packages/cli/test/web.test.ts`, interpretar o exemplo gera zero chamadas externas, e a rota de AppleScript continua atendendo seu contrato.

## 2. Baixar uma cópia para leitura

- [x] Criar `packages/cli/src/installer-download.ts` e ligar **Inspecionar script** a um POST local explícito. Registrar URL solicitada, destino final e bytes completos sob um identificador opaco. Respeitar a opção de redirecionamento identificada na etapa 1.
- [x] Aplicar as verificações existentes de Host, Origin, tipo e tamanho da requisição. Validar o destino público HTTP(S) a cada conexão e redirecionamento, inclusive na resolução do endereço efetivamente usado. Limitar tempo, bytes por transferência, redirecionamentos e memória total das inspeções. Liberar cópias expiradas ou encerradas. Exibir o texto como conteúdo inerte.

**Aceite.** Em `packages/cli/test/installer-download.test.ts`, um clique busca o script e registra as duas URLs. Com redirecionamento desabilitado, o próximo destino permanece sem acesso. Timeout, conteúdo acima do limite, resposta truncada e redirecionamento para endereço privado falham sem registrar uma cópia parcial. A interface mantém a explicação do comando e permite tentar novamente.

## 3. Explicar o script e identificar os destinos por plataforma

- [x] Criar `packages/engine/src/installer-script.ts` com `analyzeInstallerScript(source)`. Modelar atribuições literais, interpolações simples e ramos reconhecíveis de if/case sobre sistema e arquitetura. Representar cada efeito com trecho, linha, condição e valores conhecidos. Registrar criação de diretórios, escrita em perfil, download, destino em disco e invocação associada, inclusive argumentos e sudo.
- [x] Em `web-page.ts`, mostrar os efeitos com acesso à linha original. Exibir opções de plataforma derivadas do script. Colapsar URLs iguais para o download e manter condições distintas quando os efeitos posteriores diferirem.

**Aceite.** Em `packages/engine/test/installer-script.test.ts`, um script de exemplo com macOS arm64 e Linux x86-64 produz duas URLs e associa sudo somente ao ramo que o utiliza. Uma variável desconhecida mantém visíveis sua expressão e a linha correspondente. A interface permite escolher Linux independentemente da máquina que hospeda o Yopo.

## 4. Seguir a cadeia de arquivos

- [x] Em `web.ts` e `web-page.ts`, associar cada arquivo à cópia do script pai, à linha e à plataforma selecionada. **Inspecionar este arquivo também** apresenta o destino completo e usa o mecanismo da etapa 2. Para outro script suportado, repetir a etapa 3.
- [x] Suportar **Consultar versão** quando a origem for uma URL literal e a resposta esperada for uma única versão textual. Validar a resposta como componente da URL, apresentar o valor e exigir outro clique para baixar o destino resolvido. Rejeitar respostas ambíguas. Detectar ciclos no caminho e descartar resultados atrasados de seleções anteriores.

**Aceite.** Em `packages/cli/test/installer-flow.test.ts`, selecionar Linux não gera tráfego externo. Com versão pendente, o primeiro clique busca apenas a versão e o segundo busca o arquivo exibido. Uma versão inválida mantém o destino pendente. Trocar de plataforma durante a transferência não mistura resultados. Um script filho aponta para o pai e para a linha exata.

## 5. Identificar o binário e conferir a cópia

- [x] Criar `packages/engine/src/installer-binary.ts` com `inspectBinary(bytes)` para reconhecer ELF e Mach-O e extrair arquiteturas do cabeçalho, incluindo múltiplas arquiteturas quando presentes. Em `installer-download.ts`, calcular SHA-256 sobre os bytes completos. Habilitar “Salvar cópia inspecionada” usando os bytes retidos, servidos como anexo.
- [x] Relacionar o binário à plataforma, caminho, argumentos e privilégios da etapa 3. Mostrar tamanho e URLs. Comparar um SHA-256 literal associado ao arquivo ou uma entrada inequívoca de manifesto identificado pelo script. Buscar o manifesto somente por ação explícita e mostrar a origem da referência. Exibir ausência, ambiguidade e assinatura sem verificação como estados próprios.

**Aceite.** Em `packages/engine/test/installer-binary.test.ts`, usar cabeçalhos sintéticos válidos, desconhecidos e truncados. Em `installer-flow.test.ts`, verificar que arquitetura incompatível e hash divergente produzem avisos distintos. Uma correspondência de hash não confirma autoria. Sem manifesto, a consulta de reputação segue disponível. Salvar devolve bytes idênticos aos examinados mesmo se a origem tiver mudado.

## 6. Consultar reputação e apresentar a decisão

- [x] Adaptar `packages/cli/src/bazaar.ts` para distinguir ausência de registro e falha de consulta com resultados ou erros tipados. Preservar as mensagens e o comportamento do CLI existente. O servidor obtém o SHA-256 da cópia retida e usa a chave apenas no servidor. A interface oferece consulta manual quando faltar a chave ou o serviço estiver indisponível.
- [x] Oferecer busca manual pelo hash no VirusTotal e acesso separado ao envio manual da cópia, com aviso sobre compartilhamento antes de abrir a página de envio. Explicar como ler a data e zero detecções. Reunir origem, plataforma, integridade, reputação e contexto de execução em um resumo com acesso à linha do instalador.

**Aceite.** Em `packages/cli/test/bazaar.test.ts` e `installer-flow.test.ts`, cobrir correspondência com link e recomendação de interromper, hash desconhecido com explicação, consulta indisponível e consulta não realizada por falta de chave. Verificar que a requisição de reputação contém apenas a identificação da consulta e o hash da cópia, que a chave não chega ao navegador e que abrir a busca no VirusTotal não transmite o arquivo.

## 7. Validar o percurso completo

- [x] Acrescentar o fluxo ao `README.md`. Executar na raiz `npm run build`, `npm run typecheck` e `npm test`. Exercitar a interface com transporte controlado e amostras inertes desde a colagem até o salvamento. Usar o mesmo roteiro para conferir o comportamento com uma consulta indisponível e com um binário sem hash publicado.
- [ ] Pedir a um desenvolvedor que escolha a plataforma e decida se executaria o arquivo. Solicitar que mostre, na interface, os elementos que justificam a decisão.

**Aceite técnico.** Build, checagem de tipos e testes passam, inclusive os de AppleScript e do CLI. O percurso preserva a associação entre comando, script, linha e cópia salva. Nenhuma amostra é executada e cada consulta externa corresponde a uma ação visível.

**Aceite de produto.** A pessoa identifica qual arquivo receberia, localiza a linha que o executaria, explica com quais privilégios e reconhece a incerteza sobre autoria ou comportamento. O teste aceita tanto prosseguir quanto interromper, desde que a decisão seja sustentada pelas evidências exibidas.
