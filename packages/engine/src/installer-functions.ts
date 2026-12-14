import { createHash } from 'node:crypto'
import {
  parse,
  ShSyntaxError,
  BinCmdOperator,
  CaseOperator,
  type Stmt,
  type FuncDecl,
  type Assign,
  type Word,
} from 'sh-syntax/sync'
import { literalHttpUrl } from './installer-command.js'
import type { InstallerEffect, InstallerPlatform } from './installer-script.js'

interface Value {
  text: string
  lines: number[]
}
type Frame = Map<string, Value | undefined>
const value = (text: string, lines: number[] = []): Value => ({
  text,
  lines: [...new Set(lines)],
})
class Indeterminate extends Error {}
function unknown(): never {
  throw new Indeterminate()
}

// These reviewed helpers include checks for external tools and multiple curl/wget backends.
// Only their call contracts are modeled. Recheck the bodies before accepting a new summary.
const rustupHelpers =
  '8265815667e93f26c23308071ad6e56ba03db69391deef4fb601bb6d6f80048b'

class FunctionTrace {
  private readonly frames: Frame[] = [new Map()]
  private readonly functions = new Map<string, FuncDecl>()
  private steps = 0
  download?: InstallerEffect

  constructor(
    private readonly bytes: Buffer,
    private readonly lines: string[],
    private readonly rustup: boolean,
    private readonly platform: InstallerPlatform,
  ) {}

  private raw(node: { start: number; end: number }) {
    return this.bytes.toString('utf8', node.start, node.end)
  }
  private lookup(name: string) {
    if (/^[1-9]$/.test(name)) return this.frames.at(-1)!.get(name)
    for (const frame of [...this.frames].reverse())
      if (frame.has(name)) return frame.get(name)
  }
  private word(node: Word | null): Value {
    if (!node) return value('')
    const raw = this.raw(node)
    if (/^'[^']*'$/.test(raw)) return value(raw.slice(1, -1))
    const quoted = /^"[^"]*"$/.test(raw)
    const expr = quoted ? raw.slice(1, -1) : raw
    if (expr === '$(uname -s)' || expr === '$(uname -m)') {
      if (this.functions.has('uname')) unknown()
      return value(
        (expr.endsWith('-s)') ? this.platform.os : this.platform.arch) ??
          unknown(),
      )
    }
    if (expr.length > 8192) unknown()
    const lines: number[] = []
    const name = '[a-zA-Z_][a-zA-Z_0-9]*|[1-9]'
    const expansion = new RegExp(
      '^\\$\\{(' +
        name +
        ')(?:(:-|\\+)([a-zA-Z0-9:/._-]+))?\\}|^\\$(' +
        name +
        ')',
    )
    let out = ''
    for (let i = 0; i < expr.length; ) {
      const rest = expr.slice(i)
      const literal = /^[a-zA-Z0-9:/._=,+%-]+/.exec(rest)
      if (literal) {
        out += literal[0]
        i += literal[0].length
        continue
      }
      const match = expansion.exec(rest)
      if (!match) unknown()
      const key = match[1] ?? match[4]
      const binding = this.lookup(key)
      if (!binding && this.frames.some((f) => f.has(key))) unknown()
      if (binding) lines.push(...binding.lines)
      if (match[2] === ':-') out += binding?.text || match[3]
      else if (match[2] === '+') out += binding ? match[3] : ''
      else if (binding) out += binding.text
      else if (!(this.rustup && ['RUSTUP_INIT_SH_PRINT', 'TERM'].includes(key)))
        unknown()
      i += match[0].length
      if (out.length > 8192 || lines.length > 1024) unknown()
    }
    return value(out, lines)
  }
  private assign(a: Assign, local: boolean, line: number, path: number[]) {
    if (!a.name || a.append || a.array || a.index) unknown()
    const key = a.name.value
    const target = local
      ? this.frames.at(-1)!
      : ([...this.frames].reverse().find((f) => f.has(key)) ?? this.frames[0])
    let v: Value | undefined
    try {
      v = this.word(a.value)
    } catch (e) {
      if (!(e instanceof Indeterminate)) throw e
    }
    target.set(key, v ? value(v.text, [...path, ...v.lines, line]) : undefined)
  }
  private condition(stmt: Stmt): Value {
    const c = stmt.cmd
    if (
      c?.type === 'BinaryCmd' &&
      c.op === BinCmdOperator.AndStmt &&
      c.x &&
      c.y
    ) {
      const left = this.condition(c.x)
      if (!left.text) return left
      const right = this.condition(c.y)
      return value(right.text, [...left.lines, ...right.lines])
    }
    if (
      c?.type !== 'CallExpr' ||
      stmt.negated ||
      c.assigns.length ||
      stmt.redirs.length
    )
      unknown()
    const args = c.args
    if (
      this.raw(args[0]) === '[' &&
      args.length === 5 &&
      this.raw(args[4]) === ']' &&
      this.raw(args[2]) === '='
    ) {
      const a = this.word(args[1]),
        b = this.word(args[3])
      return value(a.text === b.text ? 'yes' : '', [
        ...a.lines,
        ...b.lines,
        stmt.position.line,
      ])
    }
    unknown()
  }
  private emit(
    url: Value,
    line: number,
    path: number[],
    follow: boolean,
    nativeDownloader: boolean,
  ) {
    if (!literalHttpUrl(url.text)) unknown()
    const refs = [...new Set([...path, ...url.lines, line])].sort(
      (a, b) => a - b,
    )
    this.download = {
      kind: 'download',
      line,
      text: this.lines[line - 1],
      url: url.text,
      followRedirects: follow,
      condition: this.rustup
        ? 'Simulação em macOS nativo, sem argumentos e com ferramentas disponíveis. RUSTUP_UPDATE_ROOT, RUSTUP_VERSION e RUSTUP_INIT_SH_PRINT não definidos.'
        : 'Destino deduzido sob as condições das linhas indicadas.',
      evidence: refs.map((n) => ({ line: n, text: this.lines[n - 1].trim() })),
    }
    if (nativeDownloader)
      this.download.transport = { httpsOnly: true, minVersion: 'TLSv1.2' }
  }
  private call(name: string, args: Value[], line: number, path: number[]) {
    const fn = this.functions.get(name)
    if (this.rustup && fn) {
      if (['need_cmd', 'say', 'assert_nz'].includes(name)) return
      if (name === 'ensure') {
        if (!args.length) unknown()
        this.call(args[0].text, args.slice(1), line, [
          ...path,
          fn.position.line,
        ])
        return
      }
      if (name === 'downloader') {
        if (args.length === 1 && args[0].text === '--check') return
        if (args.length !== 3) unknown()
        this.emit(args[0], line, [...path, fn.position.line], true, true)
        return
      }
    }
    if (fn && this.frames.length >= 12) unknown()
    if (fn?.body) {
      const locals: Frame = new Map(
        args.map((v, i) => [String(i + 1), value(v.text, [...v.lines, line])]),
      )
      this.frames.push(locals)
      try {
        this.run([fn.body], [...path, line, fn.position.line])
      } finally {
        this.frames.pop()
      }
      return
    }
    if (this.rustup && name === 'mkdir' && args[0]?.text === '-p') return
    if (name === 'curl') {
      let url: Value | undefined,
        follow = false
      for (let i = 0; i < args.length; i++) {
        const arg = args[i].text
        if (arg === '-o' && args[i + 1]) i++
        else if (/^-[fsSL]+$/.test(arg)) follow ||= arg.includes('L')
        else if (!url && literalHttpUrl(arg)) url = args[i]
        else unknown()
      }
      if (url) {
        this.emit(url, line, path, follow, false)
        return
      }
    }
    unknown()
  }
  run(stmts: Stmt[], path: number[] = []) {
    for (const st of stmts) {
      if (this.download) return
      if (
        ++this.steps > 4000 ||
        path.length > 120 ||
        st.background ||
        st.coprocess ||
        st.disown
      )
        unknown()
      const c = st.cmd,
        line = st.position.line
      if (!c) continue
      if (c.type === 'FuncDecl' && c.name && !st.redirs.length) {
        this.functions.set(c.name.value, c)
        continue
      }
      if (this.rustup) {
        const first = this.lines[line - 1].trim()
        // The successful checkout path assumes mktemp succeeds. Its actual pathname is unknown.
        if (
          first === 'if ! _dir="$(ensure mktemp -d)"; then' &&
          c.type === 'IfClause' &&
          !c.else &&
          c.then.length === 1 &&
          this.raw(c.then[0].cmd!) === 'exit 1'
        ) {
          this.frames
            .at(-1)!
            .set('_dir', value('<diretório temporário>', [line]))
          continue
        }
        if (
          first === 'has_local 2>/dev/null || alias local=typeset' &&
          this.raw(c) === first
        )
          continue
      }
      if (st.negated || st.redirs.length) unknown()
      switch (c.type) {
        case 'Block':
          this.run(c.stmts, path)
          break
        case 'BinaryCmd':
          if (
            c.op !== BinCmdOperator.OrStmt ||
            !c.x ||
            !c.y ||
            !/^(?:return|exit) 1$/.test(this.raw(c.y))
          )
            unknown()
          this.run([c.x], path)
          break
        case 'DeclClause':
          if (c.variant?.value !== 'local') unknown()
          for (const a of c.args) this.assign(a, true, line, path)
          break
        case 'CallExpr': {
          if (!c.args.length) {
            for (const a of c.assigns) this.assign(a, false, line, path)
            break
          }
          if (c.assigns.length) unknown()
          const name = this.word(c.args[0]).text
          if (name === 'set' && /^set [+-]u$/.test(this.raw(c))) break
          const args = c.args
            .slice(1)
            .flatMap((w) =>
              this.raw(w) === '"$@"' && this.frames.length === 1
                ? []
                : [this.word(w)],
            )
          this.call(name, args, line, path)
          break
        }
        case 'CaseClause': {
          const key = this.word(c.word)
          let selected = false
          for (const item of c.items) {
            if (item.op !== CaseOperator.Break) unknown()
            for (const pattern of item.patterns) {
              const raw = this.raw(pattern)
              if (!/^[\w.*-]+$/.test(raw)) unknown()
              const core = raw.replace(/^\*|\*$/g, '')
              if (core.includes('*')) unknown()
              const matches =
                raw === '*' ||
                (raw.startsWith('*') && raw.endsWith('*')
                  ? key.text.includes(core)
                  : raw.startsWith('*')
                    ? key.text.endsWith(core)
                    : raw.endsWith('*')
                      ? key.text.startsWith(core)
                      : key.text === core)
              if (matches) {
                this.run(item.stmts, [
                  ...path,
                  ...key.lines,
                  pattern.parts[0].type === 'Lit'
                    ? pattern.parts[0].valuePos.line
                    : line,
                ])
                selected = true
                break
              }
            }
            if (selected) break
          }
          break
        }
        case 'IfClause': {
          let branch: typeof c | null = c
          let guards = path
          while (branch) {
            if (!branch.cond.length) {
              this.run(branch.then, guards)
              break
            }
            if (branch.cond.length !== 1) unknown()
            const cond = branch.cond[0]
            // Terminal styling is outside URL derivation; model a non-interactive terminal.
            const result =
              this.rustup && this.raw(cond.cmd!) === '[ -t 2 ]'
                ? value('')
                : this.condition(cond)
            guards = [
              ...new Set([...guards, ...result.lines, cond.position.line]),
            ]
            if (result.text) {
              this.run(branch.then, guards)
              break
            }
            branch = branch.else
          }
          break
        }
        case 'ForClause':
          if (
            this.rustup &&
            c.loop?.type === 'WordIter' &&
            c.loop.items.length === 1 &&
            this.raw(c.loop.items[0]) === '"$@"' &&
            !this.frames.at(-1)?.has('1')
          )
            break
          unknown()
        default:
          unknown()
      }
    }
  }
}

export function analyzeFunctionDownload(
  source: string,
): InstallerPlatform | undefined {
  if (source.length > 262144 || !/^\s*\w+\(\)\s*\{/m.test(source)) return
  try {
    const file = parse(source)
    const bytes = Buffer.from(source)
    const helpers = file.stmts.flatMap((st) =>
      st.cmd?.type === 'FuncDecl' &&
      !['main', 'get_architecture'].includes(st.cmd.name?.value ?? '')
        ? [bytes.toString('utf8', st.cmd.start, st.cmd.end)]
        : [],
    )
    const rustup =
      createHash('sha256').update(helpers.join('\n')).digest('hex') ===
      rustupHelpers
    const platform: InstallerPlatform = {
      id: 'Darwin-arm64',
      label: 'macOS · Apple Silicon',
      os: 'Darwin',
      arch: 'arm64',
      effects: [],
    }
    const trace = new FunctionTrace(
      bytes,
      source.split(/\r?\n/),
      rustup,
      platform,
    )
    trace.run(file.stmts)
    if (trace.download) {
      platform.effects.push(trace.download)
      return platform
    }
  } catch (error) {
    if (
      !(
        error instanceof Indeterminate ||
        error instanceof ShSyntaxError ||
        error instanceof RangeError
      )
    )
      throw error
  }
}
