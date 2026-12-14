import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { analyzeInstallerScript } from '../src/installer-script.js'

const source = readFileSync(
  new URL('../../../fixtures/rustup/rustup-init.sh.txt', import.meta.url),
  'utf8',
)
const url =
  'https://static.rust-lang.org/rustup/dist/aarch64-apple-darwin/rustup-init'
test('derives the Apple Silicon download from rustup and cites the inspected source', () => {
  const platform = analyzeInstallerScript(source).platforms.find(
    (p) => p.label === 'macOS · Apple Silicon',
  )
  const download = platform?.effects.find((e) => e.kind === 'download')
  assert.equal(download?.url, url)
  assert.match(download!.condition, /RUSTUP_VERSION/)
  const lines = download!.evidence!.map((e) => e.line)
  for (const n of [29, 79, 80, 98, 102, 104, 174, 433, 491, 596, 598])
    assert.ok(lines.includes(n), 'line ' + n)
  for (const item of download!.evidence!)
    assert.equal(item.text, source.split('\n')[item.line - 1].trim())
})

test('follows actual function calls, local bindings and arguments', () => {
  const script = [
    'target=outside',
    'choose() {',
    '  local target="$1"',
    '  RETVAL="https://example.invalid/$target"',
    '}',
    'fetch_it() {',
    '  curl -fsSL "$1" -o ./tool',
    '}',
    'choose inside',
    'fetch_it "$RETVAL/$target"',
  ].join('\n')
  const downloads = analyzeInstallerScript(script).platforms.flatMap((p) =>
    p.effects.filter((e) => e.kind === 'download'),
  )
  assert.ok(
    downloads.some((e) => e.url === 'https://example.invalid/inside/outside'),
  )
  assert.ok(
    !analyzeInstallerScript(
      script.replace('choose inside', 'choose "$(unknown)"'),
    ).platforms.some((p) => p.effects.some((e) => e.url)),
  )
})

test('updated URL assignments change the result and unknown expressions stay unresolved', () => {
  const replace = (s: string) =>
    analyzeInstallerScript(
      source.replace('${RUSTUP_UPDATE_ROOT}/dist', s),
    ).platforms.flatMap((p) => p.effects)
  assert.ok(
    replace('${RUSTUP_UPDATE_ROOT}/example').some((e) =>
      e.url?.includes('/example/aarch64-apple-darwin/'),
    ),
  )
  assert.ok(!replace('$(choose_unknown_origin)').some((e) => e.url))
})

test('does not apply a download summary to a modified helper', () => {
  const changed = source.replace(
    'downloader() {',
    'downloader() {\n    return 1',
  )
  assert.ok(
    !analyzeInstallerScript(changed).platforms.some((p) =>
      p.effects.some((e) => e.url),
    ),
  )
})
