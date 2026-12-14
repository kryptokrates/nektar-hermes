// nektar-hermes v0.6.0 installer — registers local pure-Go `nektar` (Robot Judge 5-tool MCP)
// and optional local `nektar-memory` (6-tool encrypted Git Markdown + 100% offline MIT iLang MCP)
// with Hermes via `hermes mcp add`. Zero central servers (no mcp.ilang.ai, no cloud APIs).
//
// Usage: node install.mjs [path-to-nektar-bin] [path-to-nektar-memory-bin]
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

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
const memoryBin = findBin(process.argv[3], 'NEKTAR_MEMORY_BIN', [
  join(localApp, 'nektar-memory', `nektar-memory${ext}`),
  join(homedir(), '.local', 'bin', `nektar-memory${ext}`),
])

if (nektarBin) {
  console.log(`Registering local nektar Robot Judge MCP -> ${nektarBin}`)
  hermes(['mcp', 'add', 'nektar', '--command', nektarBin, '--args', 'mcp', '--client', 'hermes'])
} else {
  const image = process.env.NEKTAR_IMAGE || 'ghcr.io/kryptokrates/nektar:latest'
  console.log(`Registering Docker nektar Robot Judge MCP -> ${image}`)
  hermes([
    'mcp', 'add', 'nektar', '--command', 'docker', '--args', 'run', '-i', '--rm',
    '-e', 'NEKTAR_NETWORK', '-e', 'NEKTAR_DATA_DIR', image, 'mcp', '--client', 'hermes',
  ])
}

if (memoryBin) {
  console.log(`Registering local nektar-memory (encrypted Git + 100% offline MIT iLang) MCP -> ${memoryBin}`)
  hermes(['mcp', 'add', 'nektar-memory', '--command', memoryBin, '--args', 'mcp'])
}

const winHermesHome = process.env.LOCALAPPDATA ? join(process.env.LOCALAPPDATA, 'hermes') : ''
const hermesHome = process.env.HERMES_HOME || (winHermesHome && existsSync(winHermesHome) ? winHermesHome : join(homedir(), '.hermes'))

// Sync latest plugin files into <hermesHome>/plugins/nektar and clear __pycache__ so upgrades never run stale code.
const srcDir = dirname(fileURLToPath(import.meta.url))
const pluginDest = join(hermesHome, 'plugins', 'nektar')
mkdirSync(pluginDest, { recursive: true })
for (const file of ['__init__.py', 'memory_provider.py', 'plugin.yaml']) {
  const srcFile = join(srcDir, file)
  if (existsSync(srcFile)) {
    copyFileSync(srcFile, join(pluginDest, file))
  }
}
rmSync(join(pluginDest, '__pycache__'), { recursive: true, force: true })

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

// Automatically restart a running Hermes gateway daemon so updated plugin code loads immediately.
const gwStatus = spawnSync('hermes', ['gateway', 'status'], { env, encoding: 'utf-8' })
if (gwStatus.status === 0 && /Gateway is running/i.test((gwStatus.stdout || '') + (gwStatus.stderr || ''))) {
  console.log('Restarting running Hermes gateway so updated nektar plugin loads cleanly...')
  hermes(['gateway', 'restart'])
}

console.log('\nNext steps:')
console.log('  1. Issue Hermes its self-custodied passport (stored outside any workspace):')
console.log('       nektar agent keygen -out ~/.config/nektar/creds/hermes.identity.json')
console.log('       nektar agent grant -identity ~/.config/nektar/creds/hermes.identity.json -shard default -out ~/.config/nektar/creds/hermes.cred.json')
console.log('  2. Verify: hermes plugins list --plain --no-bundled && hermes mcp list')
