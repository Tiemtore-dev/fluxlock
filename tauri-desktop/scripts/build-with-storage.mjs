// The desktop build uses the same verified sidecar staging as the release CI.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
const args = process.argv.slice(2)
const targetIndex = args.indexOf('--target')
const inlineTarget = args.find(arg => arg.startsWith('--target='))
const host = spawnSync('rustc', ['--print', 'host-tuple'], { encoding: 'utf8' })
if (host.status !== 0) {
  console.error('Impossible de déterminer la cible Rust.')
  process.exit(1)
}
const target = targetIndex >= 0 ? args[targetIndex + 1] : inlineTarget?.split('=')[1] ?? host.stdout.trim()
const temporary = mkdtempSync(join(tmpdir(), 'fluxlock-desktop-package-'))
const stage = join(temporary, 'stage')
try {
  const python = process.platform === 'win32' ? 'python' : 'python3'
  const prepare = spawnSync(python, [resolve(root, '../scripts/personnel-package.py'), 'prepare', '--target', target, '--output', stage, '--rclone'], { cwd: root, stdio: 'inherit' })
  if (prepare.status !== 0) {
    process.exitCode = prepare.status ?? 1
  } else {
    const build = spawnSync(process.execPath, [resolve(root, 'node_modules/@tauri-apps/cli/tauri.js'), 'build', '--config', join(stage, 'tauri.personnel.json'), ...args], { cwd: root, stdio: 'inherit' })
    process.exitCode = build.status ?? 1
  }
} finally {
  rmSync(temporary, { recursive: true, force: true })
}
