# Yopo: MalwareBazaar e interface web local

## Intenção

Permitir que pesquisadores consultem a procedência de uma amostra por hash e analisem AppleScript ofuscado em uma interface local, reutilizando o motor estático do Yopo. A palestra deve funcionar sem rede quando o pesquisador já tiver o script.

## Abordagem

O CLI mantém a análise atual e ganha `bazaar info`, `bazaar fetch` e `web`. A consulta usa a API oficial com `Auth-Key` obtido da variável `MALWAREBAZAAR_API_KEY`. O download é explícito e salva o ZIP protegido em um diretório indicado pelo usuário, sem extraí-lo. Um servidor HTTP em `127.0.0.1` recebe texto AppleScript e chama o mesmo `analyzeSource`; a página mostra código reconstruído, transformações, achados e indicadores.

## Limites

- Análise estática: nenhuma execução de script ou amostra.
- Sem conta, nuvem, envio automático de código ou busca automática de malware.
- A chave nunca aparece em logs, relatórios ou respostas HTTP.
- A interface limita tamanho de requisição, valida UTF-8 e usa conteúdo textual seguro no DOM.
- Downloads mantêm o ZIP criptografado, sem sobrescrever arquivos e com permissões restritas.

## Alternativas consideradas

- Serviço remoto: facilita compartilhamento, mas enviaria código suspeito pela rede e exigiria hospedagem.
- SPA com motor empacotado para browser: evita servidor, mas duplicaria a configuração do motor Node e complicaria importação de arquivos.
- Servidor local e motor compartilhado: menor alteração e preserva a análise offline. Escolha para esta fase.

## Critérios de aceite

O CLI consulta hash SHA-256 e exibe metadados sem mostrar a chave; pode salvar o ZIP apenas por comando explícito. O servidor escuta apenas loopback, analisa texto por POST, rejeita entrada excessiva ou inválida e apresenta um relatório legível. Testes usam respostas falsas da API e não baixam malware real.
