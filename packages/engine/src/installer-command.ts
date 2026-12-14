interface WindowsCommand {
  program: 'PowerShell' | 'cmd.exe' | 'mshta.exe'
  mode: 'missing' | 'command' | 'file' | 'encoded' | 'interactive' | 'resource' | 'partial'
  arguments: string
}

export interface CurlTransport {
  httpsOnly?: true
  minVersion?: 'TLSv1.2'
}

export interface InstallerCommand {
  transport?: CurlTransport
  source: string
  supported: boolean
  url: string | null
  followRedirects: boolean
  shell?: string
  windows?: WindowsCommand
  literalOutput?: string
  executionNotes?: string[]
  immediateShell: boolean
  encodedShell?: { shell: string; text: string; findings: string[] }
  diagnostic: { start: number, end: number, message: string } | null
}

export function literalHttpUrl(value: string): boolean {
  if (!/^https?:\/\//i.test(value) || /[\s\x00-\x1f\x7f\\{}\[\]`$]/.test(value)) return false
  try {
    const url = new URL(value)
    return Boolean(url.hostname && !url.username && !url.password)
  } catch {
    return false
  }
}

// Recognize the complete literal producer, decoder and interpreter before reading the payload.
const encodedPipeline = /^[ \t]*echo[ \t]+(?:"([^"$\x60\r\n]*)"|'([^'\r\n]*)'|([A-Za-z0-9+/=]+))[ \t]*\|[ \t]*base64[ \t]+(?:-d|-D|--decode)[ \t]*\|[ \t]*((?:\/bin\/)?(?:bash|sh))[ \t]*$/

function inspectEncodedPipeline(source: string, result: InstallerCommand): InstallerCommand | undefined {
  const match = encodedPipeline.exec(source)
  if (!match) return
  const [, doubleQuoted, singleQuoted, bare, shell] = match
  const literal = doubleQuoted ?? singleQuoted ?? bare
  const start = source.indexOf(literal, source.indexOf('echo') + 4)
  const invalid = (message: string) => ({
    ...result, diagnostic: { start, end: start + literal.length, message }
  })
  if (/[^A-Za-z0-9+/=]/.test(literal)) {
    return invalid('Base64 inválido. O echo fornece o texto destacado ao decodificador. O shell receberia apenas a saída do decodificador, que pode emitir bytes parciais antes de falhar.')
  }
  if (literal.length > 8192) return invalid('Base64 acima do limite de inspeção.')
  const bytes = Buffer.from(literal, 'base64')
  if (bytes.toString('base64') !== literal) return invalid('Literal Base64 inválido ou incompleto.')
  let text: string
  try {
    text = new TextDecoder('utf-8', {fatal:true}).decode(bytes)
  } catch {
    return invalid('O conteúdo decodificado não é texto UTF-8.')
  }
  if (/[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/.test(text)) {
    return invalid('O conteúdo decodificado inclui controles que impedem a leitura fiel.')
  }
  const findings: string[] = []
  const direct = parseCurlCommand(text, { ...result, source: text })
  if (direct.supported && direct.immediateShell) {
    findings.push('O curl entrega o conteúdo baixado ao ' + direct.shell + '.')
    findings.push(...direct.executionNotes ?? [])
  }
  return { ...result, supported:true, encodedShell:{shell, text, findings} }
}

// Only the leading invocation is classified. Arguments remain inert source text.
function inspectWindowsCommand(source: string): WindowsCommand | undefined {
  const entry = /^[ \t]*(powershell|pwsh|cmd|mshta)(?:\.exe)?(?=[ \t]|$)[ \t]*([^\r\n]*)$/i.exec(source)
  if (!entry) return
  const name = entry[1].toLowerCase()
  const program = name === 'cmd' ? 'cmd.exe' : name === 'mshta' ? 'mshta.exe' : 'PowerShell'
  const args = entry[2].trim()
  let mode: WindowsCommand['mode'] = args ? 'partial' : 'missing'
  if (program === 'PowerShell') {
    const flag = /^(?:(?:-noprofile|-nologo|-noninteractive)[ \t]+)*-(command|file|encodedcommand)[ \t]+\S/i.exec(args)
    if (flag) {
      const option = flag[1].toLowerCase()
      mode = option === 'file' ? 'file' : option === 'encodedcommand' ? 'encoded' : 'command'
    }
  } else if (program === 'cmd.exe') {
    const flag = /^\/([ck])[ \t]+\S/i.exec(args)
    if (flag) mode = flag[1].toLowerCase() === 'k' ? 'interactive' : 'command'
  } else if (/^(?:https?:\/\/|[A-Za-z]:\\|\.\\)[^\s"%!^&|<>]+$/i.test(args)) {
    mode = 'resource'
  }
  return { program, mode, arguments: args }
}

export function parseInstallerCommand(source: string): InstallerCommand {
  const result: InstallerCommand = { source, supported: false, url: null, followRedirects: false, immediateShell: false, diagnostic: null }
  const windows = inspectWindowsCommand(source)
  if (windows) return { ...result, supported:true, windows }
  const encoded = inspectEncodedPipeline(source, result)
  if (encoded) return encoded
  const printed = /^[ \t]*echo[ \t]+(?:"([^"$\x60\\\r\n]*)"|'([^'\\\r\n]*)')[ \t]*$/.exec(source)
  if (printed) {
    const literal = printed[1] ?? printed[2]
    if (!literal.startsWith('-')) return { ...result, supported:true, literalOutput:literal }
  }
  return parseCurlCommand(source, result)
}

function parseCurlCommand(source: string, result: InstallerCommand): InstallerCommand {
  const wrapper = /^([ \t]*\/bin\/bash[ \t]+-c[ \t]+"\$\()([^()\r\n]*)\)"[ \t]*$/.exec(source)
  const command = wrapper ? wrapper[2] : source
  const offset = wrapper ? wrapper[1].length : 0
  const tokens = /[ \t]+|'[^'\r\n]*'|"[^"\r\n]*"|\||(?:[^\s'"|;&<>()\\`]|\\:)+|[\s\S]/g
  let stage: 'curl'|'arguments'|'protocol'|'sh'|'done' = 'curl'
  let url: string | null = null
  let shell: string | undefined = wrapper ? "/bin/bash" : undefined
  const transport: CurlTransport = {}
  let redirects = false
  let silent = false
  let protectCurl = false
  let protectShell = false
  let backgroundStart: number | undefined
  let previousEnd = -1
  let previousPipe = false
  for (const token of command.matchAll(tokens)) {
    const raw = token[0]
    if (/^[ \t]+$/.test(raw)) continue
    const start = offset + token.index!
    const quoted = /^(['"]).*\1$/.test(raw)
    const word = quoted ? raw.slice(1, -1) : raw.replace(/^(https?)\\:(?=\/\/)/i, '$1:')
    const pipe = raw === '|'
    const adjacent = start === previousEnd && !previousPipe && !pipe
    previousEnd = start + raw.length
    previousPipe = pipe
    if (backgroundStart !== undefined && pipe) {
      result.diagnostic = {
        start: backgroundStart, end: previousEnd,
        message: 'Sintaxe inválida. O & encerra o pipeline em segundo plano. O | seguinte fica sem comando à esquerda.'
      }
      return result
    }
    if (stage === 'done' && raw === '&' && backgroundStart === undefined) {
      backgroundStart = start
      continue
    }
    if (!adjacent) {
      if (!wrapper && word === 'nohup') {
        if (stage === 'curl' && !protectCurl) { protectCurl = true; continue }
        if (stage === 'sh' && !protectShell) { protectShell = true; continue }
      }
      if (stage === 'curl' && word === 'curl') { stage = 'arguments'; continue }
      if (stage === 'protocol' && word === '=https') {
        transport.httpsOnly = true
        stage = 'arguments'
        continue
      }
      if (stage === 'arguments') {
        if (word === '--proto') { stage = 'protocol'; continue }
        if (word === '--tlsv1.2') { transport.minVersion = 'TLSv1.2'; continue }
        if (/^-[fsSL]+$/.test(word)) { redirects ||= word.includes('L'); silent ||= word.includes('s'); continue }
        if (!url && literalHttpUrl(word) && (quoted || !/[?*]/.test(word))) { url = word; continue }
        if (!wrapper && url && pipe) { stage = 'sh'; continue }
      }
      if (stage === 'sh' && /^(?:\/bin\/)?(?:sh|bash)$/.test(word)) {
        shell = word
        stage = 'done'
        continue
      }
    }
    result.diagnostic = { start, end: previousEnd, message: 'Trecho fora da sintaxe de instalação suportada.' }
    return result
  }
  if (wrapper ? stage !== 'arguments' || !url : stage !== 'done') {
    result.diagnostic = { start: source.length, end: source.length, message: wrapper ? 'Esperado curl com uma URL HTTP(S) literal.' : 'Esperado curl com pipe para sh ou bash, ou uma substituição de curl em /bin/bash -c.' }
    return result
  }
  const executionNotes: string[] = []
  if (transport.httpsOnly) executionNotes.push('O download permite apenas HTTPS.')
  if (transport.minVersion) executionNotes.push('As conexões HTTPS exigem TLS 1.2 ou superior.')
  if (silent) executionNotes.push('A opção -s oculta o indicador de progresso do curl.')
  if (protectCurl) executionNotes.push('Com nohup, o curl ignoraria o sinal de encerramento do terminal (SIGHUP).')
  if (protectShell) executionNotes.push('Com nohup, o ' + shell + ' ignoraria o sinal de encerramento do terminal (SIGHUP).')
  if (backgroundStart !== undefined) executionNotes.push('O & final colocaria o pipeline em segundo plano.')
  return { ...result, supported: true, url, shell, executionNotes, transport, followRedirects: redirects, immediateShell: !wrapper }
}
