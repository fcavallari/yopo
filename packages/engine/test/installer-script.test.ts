import test from 'node:test'
import assert from 'node:assert/strict'
import { analyzeInstallerScript as analyze } from '../src/installer-script.js'

test('associates the download, line and invocation with its matching branch', () => {
  const source = [
    'base=https://example.invalid/releases',
    'case "$(uname -s)-$(uname -m)" in',
    'Darwin-arm64)',
    'curl -L "$base/mac" -o ./tool',
    './tool start',
    ';;',
    'Linux-x86_64)',
    'curl "$base/linux" -o ./tool',
    'sudo ./tool install',
    ';;',
    'esac',
  ].join('\n')
  const results = analyze(source).platforms.flatMap(p => p.effects.filter(e => e.kind === 'download'))
  assert.deepEqual(results.map(e => [e.line, e.url, e.sudo]), [[4,'https://example.invalid/releases/mac',false],[8,'https://example.invalid/releases/linux',true]])
})

test('keeps unresolved expressions and associates literal checksums by target', () => {
  const hash = 'ab'.repeat(32)
  const source = ['curl "$UNKNOWN/a" -o ./x', 'curl https://example.invalid/y -o ./y', 'echo "'+hash+'  ./y" | sha256sum -c -'].join('\n')
  const downloads = analyze(source).platforms[0].effects.filter(e => e.kind === 'download')
  assert.equal(downloads[0].url, undefined)
  assert.match(downloads[0].expression || '', /UNKNOWN/)
  assert.equal(downloads[0].sha256, undefined)
  assert.equal(downloads[1].sha256, hash)
})

test('requires an explicit valid version before resolving a URL', () => {
  const version = 'https://example.invalid/version'
  const source = 'VER=$(curl -fsSL '+version+')\ncurl "https://example.invalid/$VER/tool" -o ./tool'
  const result = (v?: string) => analyze(source,v?{[version]:v}:{}).platforms[0].effects.find(e=>e.kind==='download')
  assert.equal(result()?.versionUrl, version)
  assert.equal(result('../escape')?.url, undefined)
  assert.equal(result('v1.2.3')?.url, 'https://example.invalid/v1.2.3/tool')
})

test('associates a downloaded manifest and its signature with exact on-disk filenames', () => {
  const source = [
    'curl -o dist/tool https://example.invalid/tool',
    'curl -L -o sums https://example.invalid/SHA256SUMS',
    'curl -o sums.asc https://example.invalid/sums.asc',
    'gpg --verify sums.asc sums',
    'sha256sum -c sums',
  ].join('\n')
  const file = analyze(source).platforms[0].effects[0]
  assert.equal(file.manifestUrl,'https://example.invalid/SHA256SUMS')
  assert.equal(file.manifestFollowRedirects,true)
  assert.equal(file.manifestFilename,'dist/tool')
  assert.equal(file.referenceLine,5)
  assert.equal(file.signature,true)
})

test('groups identical effects and keeps distinct conditional invocations', () => {
  const common = 'OS=$(uname -s)\ncurl -L https://example.invalid/tool -o ./tool\n'
  assert.equal(analyze(common).platforms.length,1)
  const grouped = analyze(common + 'if [ "$OS" = Linux ]; then\nsudo ./tool\nelse\n./tool\nfi').platforms
  assert.equal(grouped.length,2)
  assert.equal(grouped.find(p=>p.os==='Linux')?.effects[0].sudo, true)
})

test('does not trace through unknown conditions, continuations or here-documents', () => {
  for (const prefix of ['if check_platform; then', 'cat <<EOF', 'name="', 'echo \\']) {
    const data = analyze(prefix + '\ncurl https://example.invalid/data | sh').platforms[0]
    assert.deepEqual(data.effects.map(e=>e.kind), ['unknown'])
  }
})

test('preserves individual privileges and unresolved arguments across multiple invocations', () => {
  const source = ['curl https://example.invalid/tool -o tool','./tool --help','sudo ./tool "$MODE"'].join('\n')
  const file = analyze(source).platforms[0].effects[0]
  assert.deepEqual(file.invocations?.map(e=>[e.line,e.sudo,e.args]),[[2,false,['--help']],[3,true,['"$MODE"']]])
  assert.equal(file.sudo,undefined)
  assert.equal(file.args,undefined)
})

test('preserves source lines for compact case arms and traces shell invocation of a child', () => {
  const source = ['case "$(uname -s)" in','Linux) asset=linux ;;','Darwin) asset=mac ;;','esac','curl "https://example.invalid/$asset" -o child','sh child --install'].join('\n')
  const file = analyze(source).platforms.find(p=>p.os==='Linux')?.effects[0]
  assert.equal(file?.url,'https://example.invalid/linux')
  assert.equal(file?.invocations?.[0].line,6)
})

test('caps repeated expansions with an explicit limit at the source line', () => {
  const source = ['base=https://example.invalid/'+'a'.repeat(4000), ...Array(200).fill('curl "$base" -o ./tool')].join('\n')
  const result = analyze(source)
  const last = result.platforms[0].effects.at(-1)
  assert.equal(last?.kind,'unknown')
  assert.match(last?.expression ?? '',/Limite/)
  assert.ok(JSON.stringify(result).length < 200000)
})
