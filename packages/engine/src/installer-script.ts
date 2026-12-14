import { analyzeFunctionDownload } from './installer-functions.js'
import { literalHttpUrl, type CurlTransport } from './installer-command.js'

export interface InstallerEffect {
  kind: 'download' | 'execute' | 'mkdir' | 'profile' | 'unknown' | 'version' | 'checksum'
  line: number
  text: string
  condition: string
  url?: string
  path?: string
  args?: string[]
  sudo?: boolean
  expression?: string
  invocations?: {line: number, text: string, args: string[], sudo: boolean}[]
  versionUrl?: string
  followRedirects?: boolean
  evidence?: {line:number; text:string}[]
  transport?: CurlTransport
  sha256?: string
  manifestUrl?: string
  manifestFilename?: string
  manifestFollowRedirects?: boolean
  signature?: boolean
  referenceLine?: number
  referenceAmbiguous?: boolean
}

export interface InstallerPlatform {
  id: string
  label: string
  os: string | null
  arch: string | null
  effects: InstallerEffect[]
}

export function isInstallerVersion(value: string): boolean {
  return value.length <= 100 && /^v?\d+(?:[.]\d+)*(?:[-+][0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$/.test(value)
}

interface Value { value?: string; versionUrl?: string }
type Variables = Map<string, Value>

function evaluate(word: string, env: Variables, platform: InstallerPlatform): Value {
  if (/^'[^']*'$/.test(word)) return { value: word.slice(1,-1) }
  const quoted = /^"[^"]*"$/.test(word)
  const input = quoted ? word.slice(1,-1) : word
  let output = ''
  let versionUrl: string | undefined
  let unresolved = false
  let missing = false
  let cursor = 0
  const pieces = /\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)|\$\(uname -([sm])\)|[^$]+/gy
  for (const match of input.matchAll(pieces)) {
    if (match.index !== cursor) return {}
    cursor += match[0].length
    if (match[0][0] !== '$') {
      if (/["'\\\x60]/.test(match[0]) || (!quoted && /[\s;|&<>()*?{}[\]~]/.test(match[0]))) return {}
      output += match[0]
    } else {
      const variable = match[3] ? {value: (match[3] === 's' ? platform.os : platform.arch) ?? undefined} : env.get(match[1] ?? match[2])
      if (variable?.value === undefined) {
        unresolved = true
        if (!variable?.versionUrl || versionUrl && versionUrl !== variable.versionUrl) missing = true
        else versionUrl = variable.versionUrl
      } else {
        if (!quoted && /[\s*?[\]]/.test(variable.value)) return {}
        output += variable.value
      }
    }
    if (output.length > 8192) return {}
  }
  if (cursor !== input.length) return {}
  return unresolved ? { versionUrl: missing ? undefined : versionUrl } : { value: output }
}

// Keep complete shell words so unsupported concatenation cannot become two arguments.
function words(command: string): string[] | null {
  const tokens: string[] = []
  const re = /[ \t]+|"[^"]*"|'[^']*'|[^\s"';&|<>()\\\x60]+/gy
  let end = 0
  let prevWord = false
  for (const match of command.matchAll(re)) {
    end += match[0].length
    const space = /^[ \t]/.test(match[0])
    if (!space && prevWord) return null
    if (!space) tokens.push(match[0])
    prevWord = !space
  }
  return end === command.length ? tokens : null
}

function parseCurl(args: string[]) {
  let url: string | undefined
  let path: string | undefined
  let followRedirects = false
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]
    if (arg === '-o' || arg === '--output') {
      if (path !== undefined || !args[i+1]) return null
      path = args[++i]
    } else if (/^-[fsSL]+o$/.test(arg)) {
      if (path !== undefined || !args[i+1]) return null
      path = args[++i]
      followRedirects ||= arg.includes('L')
    } else if (/^-[fsSL]+$/.test(arg) || arg === '--location') {
      followRedirects ||= arg.includes('L') || arg === '--location'
    } else if (arg.startsWith('-') || url !== undefined) return null
    else url = arg
  }
  return url ? { url, path, followRedirects } : null
}

function testCondition(input: string, env: Variables, platform: InstallerPlatform): boolean | undefined {
  const tests = input.split(/\s+&&\s+/)
  let result = true
  for (const test of tests) {
    const parts = /^(?:\[\s+(.+?)\s+\]|\[\[\s+(.+?)\s+\]\]|test\s+(.+))$/.exec(test)
    if (!parts) return undefined
    const cmp = /^(.+?)\s+(==|=|!=)\s+(.+)$/.exec(parts[1] ?? parts[2] ?? parts[3])
    if (!cmp) return undefined
    const left = evaluate(cmp[1],env,platform).value
    const right = evaluate(cmp[3],env,platform).value
    if (left === undefined || right === undefined) return undefined
    result &&= cmp[2] === '!=' ? left !== right : left === right
  }
  return result
}

interface Frame {
  kind: 'if' | 'case'
  active: boolean
  selected: boolean
  condition: string
  subject?: string
}

// Bound expanded evidence as well as input size. One variable can be reused on many lines.
class EvidenceLimit extends Error {}

function trace(source: {line: number, text: string, command: string}[], platform: InstallerPlatform, versions: Readonly<Record<string,string>>) {
  const env: Variables = new Map()
  const files = new Map<string, InstallerEffect>()
  const frames: Frame[] = []
  const effects = platform.effects
  let remaining = 160 * 1024
  let pendingThen = false
  for (let i = 0; i < source.length; i++) {
    const {line, text, command} = source[i]
    if (!command || command.startsWith('#')) continue
    const condition = frames.map(f=>f.condition).filter(Boolean).join(' && ')
    function charge(size: number) {
      remaining -= size
      if (remaining < 0) {
        effects.push({kind:'unknown',line,text:'',condition:'',expression:'Limite de tamanho do relatório'})
        throw new EvidenceLimit()
      }
    }
    function add(kind: InstallerEffect['kind'], fields: Partial<InstallerEffect> = {}) {
      const effect: InstallerEffect = {kind, line, text, condition, ...fields}
      charge(JSON.stringify(effect).length)
      effects.push(effect)
      return effect
    }
    function unknown() { add('unknown', {expression: command}) }
    if (command.length > 16384 || frames.length > 32 || effects.length >= 2000) { unknown(); break }
    // A continuation or a here-document can make later lines data instead of commands.
    if (command.includes('<<') || command.endsWith('\\') || !/^(?:[^'"]|'[^']*'|"[^"]*")*$/.test(command)) { unknown(); break }
    if (pendingThen) {
      if (command !== 'then') { unknown(); break }
      pendingThen = false
      continue
    }
    const top = frames.at(-1)
    if (command === 'fi' || command === 'esac') {
      if (!top || top.kind !== (command === 'fi' ? 'if' : 'case')) { unknown(); break }
      frames.pop()
      continue
    }
    const active = frames.every(f => f.active)
    const parentActive = frames.slice(0,-1).every(f=>f.active)
    const branch = /^(if|elif)\s+(.+?)(;\s*then)?$/.exec(command)
    if (branch || command === 'else') {
      const first = branch?.[1] === 'if'
      if (!first && top?.kind !== 'if') { unknown(); break }
      const frame: Frame = first ? {kind:'if',active:false,selected:false,condition:''} : top!
      const eligible = (first ? active : parentActive) && !frame.selected
      const decision = eligible && (branch ? testCondition(branch[2],env,platform) : true)
      if (decision === undefined) { unknown(); break }
      frame.active = decision
      frame.selected ||= decision
      frame.condition = command
      if (first) frames.push(frame)
      pendingThen = Boolean(branch && !branch[3])
      continue
    }
    const caseStart = /^case\s+(.+)\s+in$/.exec(command)
    if (caseStart) {
      const subject = evaluate(caseStart[1], env, platform).value
      if (active && subject === undefined) { unknown(); break }
      frames.push({kind:'case',active:false,selected:false,condition:command,subject})
      continue
    }
    if (top?.kind === 'case') {
      if (command === ';;') { top.active = false; continue }
      const pattern = /^([\w:.,|*-]+)\)$/.exec(command)
      if (pattern) {
        const choices = pattern[1].split('|')
        if (choices.some(p => p.includes('*') && p !== '*')) { unknown(); break }
        top.active = parentActive && !top.selected && choices.some(p=>p==='*' || p===top.subject)
        top.selected ||= top.active
        top.condition = command
        continue
      }
      if (command.includes(')') && !active && /\)\s+\S/.test(command)) { unknown(); break }
    }
    if (!active) continue
    if (/^exit(?: [0-9]+)?$/.test(command)) break
    if (/^set -[eu]+$/.test(command) || command === 'set -euo pipefail') continue
    const assignment = /^(?:export\s+)?([A-Za-z_]\w*)=(.*)$/.exec(command)
    if (assignment) {
      const [,name,raw] = assignment
      const subshell = /^"\$\([^"]+\)"$/.test(raw) ? raw.slice(1,-1) : raw
      const lookup = /^\$\((curl [^()]+)\)$/.exec(subshell)
      if (lookup) {
        const args = words(lookup[1])
        const curl = args && parseCurl(args)
        const url = curl && evaluate(curl.url,new Map(),platform).value
        if (curl && !curl.path && url && literalHttpUrl(url)) {
          const value = Object.hasOwn(versions,url) && isInstallerVersion(versions[url]) ? versions[url] : undefined
          env.set(name, {value,versionUrl:url})
          add('version',{url,versionUrl:url,followRedirects:curl.followRedirects})
          continue
        }
      }
      const value = evaluate(raw,env,platform)
      env.set(name,value)
      if (value.value === undefined && !value.versionUrl) {
        unknown()
        if (/[;&|\x60\\]|<<|\$\(/.test(raw) && !/^\$\(uname -[sm]\)$/.test(raw)) break
      }
      continue
    }
    const sum = /^echo\s+(.+?)\s*\|\s*(?:sha256sum|shasum -a 256)\s+-c\s+-$/.exec(command)
    if (sum) {
      const entry = evaluate(sum[1],env,platform).value?.match(/^([a-fA-F0-9]{64}) [ *](.+)$/)
      const file = entry && files.get(entry[2].replace(/^\.\//,''))
      if (!entry || !file) { unknown(); continue }
      if (file.sha256 && file.sha256 !== entry[1].toLowerCase()) file.referenceAmbiguous = true
      file.sha256 = entry[1].toLowerCase()
      file.referenceLine = line
      add('checksum',{sha256:file.sha256,path:entry[2]})
      continue
    }
    const profile = /^(?:echo|printf)\s+(.+?)\s*(>>?)\s*([^\s]+)$/.exec(command)
    if (profile && words(profile[1]) && !/[;&|\x60]|\$\(/.test(profile[1])) {
      const path = evaluate(profile[3],env,platform).value ?? profile[3]
      add('profile',{path})
      files.delete(path.replace(/^\.\//,''))
      continue
    }
    const args = words(command)
    if (!args?.length) { unknown(); break }
    if ((args[0] === 'echo' || args[0] === 'printf') && args.slice(1).every(arg=>evaluate(arg,env,platform).value !== undefined)) continue
    if (args[0] === 'curl') {
      const curl = parseCurl(args)
      if (!curl) { unknown(); break }
      const target = evaluate(curl.url,env,platform)
      const url = target.value && literalHttpUrl(target.value) ? target.value : undefined
      const path = curl.path && evaluate(curl.path,env,platform).value
      const effect = add('download',{url,path,expression:curl.url,versionUrl:target.versionUrl,followRedirects:curl.followRedirects})
      if (path) files.set(path.replace(/^\.\//,''),effect)
      else if (curl.path) files.clear()
      continue
    }
    const check = /^(?:sha256sum|shasum -a 256) -c (.+)$/.exec(command)
    if (check) {
      const path = evaluate(check[1],env,platform).value
      const manifest = path && files.get(path.replace(/^\.\//,''))
      if (!manifest || !manifest.url) { unknown(); continue }
      for (const file of files.values()) {
        if (file === manifest) continue
        if (file.manifestUrl && file.manifestUrl !== manifest.url) file.referenceAmbiguous = true
        charge(manifest.url.length + (file.path?.length ?? 0) + 128)
        file.manifestUrl = manifest.url
        file.manifestFilename = file.path?.replace(/^\.\//,'')
        file.manifestFollowRedirects = manifest.followRedirects
        if (manifest.signature) file.signature = true
        file.referenceLine = line
      }
      add('checksum',{manifestUrl:manifest.url,path})
      continue
    }
    if (args[0] === 'gpg' && args[1] === '--verify' && args.length === 4) {
      const signaturePath = evaluate(args[2],env,platform).value
      const signedPath = evaluate(args[3],env,platform).value
      const signed = signedPath && files.get(signedPath.replace(/^\.\//,''))
      if (signaturePath && files.get(signaturePath.replace(/^\.\//,'')) && signed) {
        signed.signature = true
        for (const file of files.values()) {
          if (signed.url && file.manifestUrl === signed.url) file.signature = true
        }
        add('checksum',{path:signedPath,signature:true})
      } else unknown()
      continue
    }
    const sudo = args[0] === 'sudo'
    const exe = sudo ? args[1] : args[0]
    if (!exe) { unknown(); break }
    const path = evaluate(exe,env,platform).value
    const argv = args.slice(sudo?2:1)
    if (path === 'mkdir' && argv.length) {
      for (const arg of argv.filter(arg=>arg !== '-p')) add('mkdir',{path:evaluate(arg,env,platform).value,expression:arg,sudo})
      continue
    }
    if (path === 'chmod' && argv.length === 2 && /^[+]x$|^[0-7]{3,4}$/.test(argv[0])) continue
    const shell = path === 'sh' || path === 'bash'
    const invokedPath = shell && argv[0] ? evaluate(argv[0],env,platform).value : path
    const file = invokedPath && files.get(invokedPath.replace(/^\.\//,''))
    if (file && (shell || invokedPath.includes('/'))) {
      const values = (shell ? argv.slice(1) : argv).map(arg => evaluate(arg,env,platform).value ?? arg)
      file.invocations ??= []
      charge(text.length + JSON.stringify(values).length * 2 + 128)
      file.invocations.push({line,text,args:values,sudo})
      if (file.invocations.length === 1) {
        file.sudo = sudo
        file.args = values
      } else {
        delete file.sudo
        delete file.args
      }
      add('execute',{path:invokedPath,args:values,sudo})
      continue
    }
    unknown()
    break
  }
}

export function analyzeInstallerScript(source: string, versions: Readonly<Record<string,string>> = {}): {platforms: InstallerPlatform[]} {
  const lines = source.split(/\r?\n/, 16001)
  if (lines.length === 16001) lines[16000] = '# Limite de análise'
  // Recognize a single command in a compact case arm, retaining its original evidence.
  const statements = lines.flatMap((text,index) => {
    const line = index+1
    const command = text.trim()
    const arm = /^([\w:.,|*-]+\))\s*(.+?)\s*;;$/.exec(command)
    const pieces = arm ? [arm[1],arm[2],';;'] : [command]
    return pieces.map(command => ({line,text,command}))
  })
  const osValues = /\buname -s\b/.test(source) ? ['Darwin','Linux'] : [null]
  const archValues = /\buname -m\b/.test(source) ? ['arm64','x86_64','aarch64'] : [null]
  const platforms: InstallerPlatform[] = []
  for (const os of osValues) {
    for (const arch of archValues) {
      if (os === 'Darwin' && arch === 'aarch64' || os === 'Linux' && arch === 'arm64') continue
      const parts = [os,arch].filter(Boolean)
      const platform: InstallerPlatform = {id:parts.join('-') || 'all', label:parts.join(' ') || 'Todas',os,arch,effects:[]}
      try {
        trace(statements,platform,versions)
      } catch (error) {
        if (!(error instanceof EvidenceLimit)) throw error
      }
      if (lines.length === 16001) platform.effects.push({kind:'unknown',line:16001,text:'',condition:'',expression:'Limite de linhas para análise'})
      platforms.push(platform)
    }
  }
  const distinct = new Map<string, InstallerPlatform>()
  for (const platform of platforms) {
    if (!platform.effects.length && platforms.some(p=>p.effects.length)) continue
    const key = JSON.stringify(platform.effects)
    const same = distinct.get(key)
    if (!same) distinct.set(key,platform)
    else {
      same.label += ' / ' + platform.label
      if (same.arch !== platform.arch) same.arch = null
      if (same.os !== platform.os) same.os = null
    }
  }
  if (platforms.every(p => p.effects.every(e => e.kind === 'unknown'))) {
    const traced = analyzeFunctionDownload(source)
    if (traced) return { platforms: [traced] }
  }
  return { platforms: [...distinct.values()] }
}
