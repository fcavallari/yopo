# MVP do Yopo para inspecionar instaladores

Proposta para a interface web local. Antes de executar uma linha copiada de um tutorial, o desenvolvedor deve conseguir responder a três perguntas. Qual arquivo chegaria à minha máquina? O que o instalador faria com ele? Que evidências tenho para confiar nessa cópia?

## Da linha copiada ao arquivo executável

1. **Colar o comando.** Ao receber `curl -fsSL https://exemplo.invalid/install.sh | sh`, o Yopo explica que o comando segue redirecionamentos e entrega o conteúdo ao shell, que pode começar a executá-lo durante a transferência. Colar o texto dispara apenas a leitura local. Se a sintaxe estiver fora do escopo, o Yopo destaca o trecho que impediu a interpretação.
2. **Inspecionar o script.** O botão informa que baixará o conteúdo para leitura. O relatório mostra a URL solicitada, o destino após redirecionamentos e o texto recebido. Cada efeito identificado aponta para uma linha do script e preserva a condição em que ocorreria. Exemplos incluem escrever no perfil do shell, criar um diretório e chamar outro programa com privilégios de administrador.
3. **Confirmar a plataforma de destino.** Quando o script escolhe um arquivo conforme o sistema ou a arquitetura, a tela lista as combinações dedutíveis e as respectivas URLs. O desenvolvedor pode estar em um Mac inspecionando uma instalação para Linux. A seleção determina qual ramo aparece no relatório. Se todos os ramos apontam para o mesmo arquivo, basta uma opção.
4. **Inspecionar este arquivo também.** A pessoa vê a URL completa antes de autorizar cada download. Se faltar a versão e ela puder ser obtida de uma URL conhecida, a ação “Consultar versão” mostra o destino da consulta e apresenta o valor recebido antes de oferecer o download. Diante de lógica que o Yopo não consegue interpretar estaticamente, a tela preserva a expressão original e marca o destino como indeterminado. Cada novo arquivo permanece ligado à linha que o solicita. Outro script suportado recebe a mesma análise.
5. **Examinar o binário.** Para um executável reconhecido, a tela mostra o formato e a arquitetura lidos do cabeçalho, o tamanho, a origem e o SHA-256 dos bytes recebidos. Mostra também onde o instalador gravaria o arquivo, quais argumentos passaria e se usaria `sudo`, quando essas informações forem dedutíveis. Uma divergência entre o cabeçalho e a plataforma escolhida aparece no topo. O comportamento interno do binário permanece desconhecido.

## Evidências para decidir

Quando houver um hash de referência identificável, o Yopo mostra sua origem e o resultado da comparação. Se houver um manifesto assinado, a tela distingue a presença da assinatura de uma verificação efetiva da identidade do publicador. Para o MVP, proponho comparar SHA-256 e marcar a assinatura como “não verificada” enquanto não houver suporte ao seu formato. Sem referência publicada, o hash local ainda identifica a cópia para as consultas abaixo. A autoria permanece sem confirmação.

| Ação | Resultado apresentado ao desenvolvedor |
|---|---|
| Consultar o SHA-256 no MalwareBazaar | Com a chave configurada, o Yopo envia apenas o hash. Uma correspondência gera um alerta com link para o registro e recomendação de interromper a instalação. |
| Ler uma resposta sem correspondência | “Este SHA-256 era desconhecido pelo MalwareBazaar no momento da consulta. Uma amostra maliciosa ainda não catalogada também teria esse resultado.” |
| Consultar sem chave ou durante uma falha | Mostrar “Não consultado” ou “Consulta indisponível”, conforme o caso, e oferecer “Copiar SHA-256” e a busca manual. |
| Procurar relatório no VirusTotal | Abrir a busca pelo hash no navegador, sem chave de API do VirusTotal. Orientar a conferir a data do relatório. Zero detecções descreve o resultado dos mecanismos naquela análise. |
| Enviar a cópia manualmente ao VirusTotal | Se o desenvolvedor não encontrar um relatório, oferecer salvar a cópia e abrir a página de envio. Antes disso, explicar que a amostra pode ser compartilhada com parceiros e que o relatório pode ser público. A pessoa escolhe o arquivo no site. |

O resumo final mantém a evidência de reputação ao lado da ação pretendida pelo instalador. Um exemplo seria **“Linux x86-64 · autoria sem confirmação · hash desconhecido pelo MalwareBazaar · o instalador chamaria este arquivo com sudo”**. A pessoa pode voltar ao trecho relevante, encerrar a inspeção ou salvar os bytes examinados. A decisão de executar fica fora do Yopo. Rodar novamente o comando original faria outra requisição e poderia trazer conteúdo diferente.

## Recorte e validação do MVP

A interface local e a consulta por hash do CLI já existem. O reconhecimento de comandos shell, o acompanhamento dos downloads e a leitura dos cabeçalhos seriam capacidades novas. O primeiro recorte proposto cobre pipelines simples de curl para sh, condições reconhecíveis de sistema e arquitetura e binários ELF e Mach-O. Formatos ou expressões desconhecidos aparecem com a limitação explícita. Toda a inspeção ocorre sem executar comandos, scripts ou binários recebidos.

O MVP está pronto para um teste com desenvolvedores quando estes cenários puderem ser demonstrados:

- Colar o comando de exemplo explica o pipeline sem gerar requisição. Um erro ao baixar o script preserva a explicação local.
- Em um instalador com dois destinos, selecionar Linux em um Mac revela a URL Linux e permite inspecionar exatamente o arquivo escolhido. Uma URL parcialmente conhecida permanece pendente.
- Um binário com arquitetura incompatível ou hash divergente gera um aviso específico. Um binário sem assinatura nem hash publicado continua até a consulta de reputação.
- Uma correspondência, um hash desconhecido e uma consulta indisponível geram três resultados distintos. A busca por hash e o envio manual do arquivo ao VirusTotal são ações separadas.
- Ao final, o desenvolvedor consegue identificar o arquivo, localizar a linha que o executaria, explicar com quais privilégios e dizer o que continua desconhecido.

Referências para as consultas externas. [API do MalwareBazaar](https://bazaar.abuse.ch/api/) · [Busca manual do MalwareBazaar](https://bazaar.abuse.ch/browse/) · [Busca por hash no VirusTotal](https://docs.virustotal.com/docs/virustotal-intelligence-introduction) · [Compartilhamento no VirusTotal](https://docs.virustotal.com/docs/how-it-works)
