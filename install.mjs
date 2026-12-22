// nektar-hermes v1.1.4 optional standalone helper — creates starter
// ~/.hermes/nektar.json and optionally registers a local `nektar` binary (or digest-pinned OCI
// image, never a mutable tag) as an MCP server for non-plugin workflows.
//
// Preferred single-plugin Hermes install (registers all 5 tools + hooks):
//   hermes plugins install kryptokrates/nektar-hermes --enable
//
// Standalone usage: node install.mjs [path-to-nektar-bin]
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

const PINNED_NEKTAR_IMAGE =
  'ghcr.io/kryptokrates/nektar@sha256:b11fa48939cdf3d02da583856b235d179a106e173fde5790708cc007d3f95c99'

const env = { ...process.env, PYTHONIOENCODING: 'utf-8', PYTHONUTF8: '1' }
const hermes = (args) => spawnSync('hermes', args, { env, stdio: 'inherit' })

function findBin(arg, envKey, fallbackNames) {
  const explicit = arg || process.env[envKey]
  if (explicit && existsSync(explicit)) return resolve(explicit)
  for (const p of fallbackNames) {
    if (existsSync(p)) return resolve(p)
  }
  return ''
}

const isWin = process.platform === 'win32'
const ext = isWin ? '.exe' : ''
const localApp = process.env.LOCALAPPDATA || join(homedir(), '.local', 'bin')

const nektarBin = findBin(process.argv[2], 'NEKTAR_BIN', [
  join(localApp, 'nektar', `nektar${ext}`),
  join(homedir(), '.local', 'bin', `nektar${ext}`),
])

if (nektarBin) {
  console.log(`Registering local nektar Immune System MCP -> ${nektarBin}`)
  hermes(['mcp', 'add', 'nektar', '--command', nektarBin, '--args', 'mcp', '--client', 'hermes'])
} else {
  const image = (process.env.NEKTAR_IMAGE || PINNED_NEKTAR_IMAGE).trim()
  if (!/@sha256:[a-f0-9]{64}$/i.test(image)) {
    console.error(`Refusing unpinned container image "${image}": must end with @sha256:<64-hex-digest>.`)
    process.exit(1)
  }
  console.log(`Registering digest-pinned Docker nektar Immune System MCP -> ${image}`)
  hermes([
    'mcp', 'add', 'nektar', '--command', 'docker', '--args', 'run', '-i', '--rm',
    '-e', 'NEKTAR_NETWORK', '-e', 'NEKTAR_DATA_DIR', image, 'mcp', '--client', 'hermes',
  ])
}

const winHermesHome = process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'hermes') : ''
const hermesHome =
  process.env.HERMES_HOME ||
  (winHermesHome && existsSync(winHermesHome) ? winHermesHome : join(homedir(), '.hermes'))

const cfgPath = join(hermesHome, 'nektar.json')
if (!existsSync(cfgPath)) {
  mkdirSync(hermesHome, { recursive: true })
  const credPath = join(homedir(), '.config', 'nektar', 'creds', 'hermes.cred.json')
  writeFileSync(cfgPath, JSON.stringify({
    nektar_bin: nektarBin,
    credential: credPath,
    mode: 'strict',
    gate_armed: existsSync(credPath),
    timeout_s: 10,
  }, null, 2) + '\n', { mode: 0o600 })
  console.log(`Wrote starter gate config -> ${cfgPath}`)
}

console.log('\nNext steps:')
console.log('  1. Recommended: set trust: untrusted for mcp_servers.nektar (or install the plugin: hermes plugins install kryptokrates/nektar-hermes --enable).')
console.log('  2. Optional — arm the pre_tool_call hard lock (passport stored outside any workspace):')
console.log('       nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json')
console.log('       nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json')
console.log('  3. Verify: hermes plugins list --plain --no-bundled && hermes mcp list')
