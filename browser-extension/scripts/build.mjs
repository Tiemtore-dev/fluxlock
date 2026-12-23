import { execFileSync } from 'node:child_process'
import { mkdirSync, copyFileSync, cpSync, readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { createRequire } from 'node:module'

const root = fileURLToPath(new URL('..', import.meta.url))
const repo = path.resolve(root, '..')
const testProfile = process.env.FLUXLOCK_EXTENSION_TEST_PROFILE === '1'

execFileSync(process.execPath, [path.join(repo, 'tauri-desktop/node_modules/typescript/bin/tsc'), '-p', path.join(root, 'tsconfig.json')], { stdio: 'inherit' })

// Existing pinned esbuild dependency; static IIFE, no import/eval in content scripts.
const require = createRequire(import.meta.url)
const { build } = require(path.join(repo, 'tauri-desktop/node_modules/esbuild'))
await build({ entryPoints: [path.join(root, 'src/observer.ts'), path.join(root, 'src/otp-observer.ts'), path.join(root, 'src/passkey-main.ts'), path.join(root, 'src/passkey-bridge.ts'), path.join(root, 'src/login-observer.ts'), path.join(root, 'src/theme.ts')], bundle: true, format: 'iife', platform: 'browser', target: 'chrome115', outdir: path.join(root, 'dist') })

execFileSync('cargo', ['build', '--locked', '--release', '--target', 'wasm32-unknown-unknown', '--manifest-path', path.join(repo, 'autofill-protocol/Cargo.toml')], {
  stdio: 'inherit',
  env: { ...process.env, CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS: '-C link-arg=-zstack-size=4194304' },
})

mkdirSync(path.join(root, 'dist'), { recursive: true })
for (const name of ['popup.html', 'popup.css', 'manifest.json']) copyFileSync(path.join(root, name), path.join(root, 'dist', name))
for (const stylesheet of ['tokens.css', 'dark-palette.css']) {
  copyFileSync(path.join(repo, 'tauri-desktop/src/design-system', stylesheet), path.join(root, 'dist', stylesheet))
}
mkdirSync(path.join(root, 'dist/icons'), { recursive: true })
for (const size of [32, 128]) copyFileSync(path.join(repo, `tauri-desktop/src-tauri/icons/${size}x${size}.png`), path.join(root, `dist/icons/${size}.png`))
copyFileSync(path.join(repo, 'autofill-protocol/target/wasm32-unknown-unknown/release/fluxlock_autofill_protocol.wasm'), path.join(root, 'dist/noise.wasm'))

// Chromium key fixes the unpacked development identity.
const manifest = JSON.parse(readFileSync(path.join(root, 'dist/manifest.json'), 'utf8'))
if (process.env.FLUXLOCK_EXTENSION_PUBLIC_KEY) manifest.key = process.env.FLUXLOCK_EXTENSION_PUBLIC_KEY
writeFileSync(path.join(root, 'dist/manifest.json'), JSON.stringify(manifest, null, 2) + '\n')

const nativeHost = testProfile ? 'com.fluxlock.browser.test' : 'com.fluxlock.browser'
writeFileSync(path.join(root, 'dist/config.js'), `export const nativeHost = ${JSON.stringify(nativeHost)};\n`)

// Build Firefox MV3 package in dist-firefox/
const firefoxDir = path.join(root, 'dist-firefox')
mkdirSync(firefoxDir, { recursive: true })
cpSync(path.join(root, 'dist'), firefoxDir, { recursive: true })
const firefoxManifest = JSON.parse(readFileSync(path.join(root, 'manifest.json'), 'utf8'))
delete firefoxManifest.key
delete firefoxManifest.minimum_chrome_version
delete firefoxManifest.side_panel
firefoxManifest.permissions = firefoxManifest.permissions.filter((p) => !['webAuthenticationProxy', 'sidePanel'].includes(p))
firefoxManifest.background = { scripts: ['worker.js'], type: 'module' }
firefoxManifest.browser_specific_settings = {
  gecko: {
    id: testProfile ? 'fluxlock-autofill-test@fluxlock.local' : 'fluxlock-autofill@fluxlock.local',
    strict_min_version: '153.0',
  },
}
writeFileSync(path.join(firefoxDir, 'manifest.json'), JSON.stringify(firefoxManifest, null, 2) + '\n')

// Keep fluxlock-extension.zip in sync with dist/
try {
  execFileSync(
    'python3',
    [
      '-m',
      'zipfile',
      '-c',
      path.join(root, 'fluxlock-extension.zip'),
      'manifest.json',
      'popup.html',
      'popup.css',
      'tokens.css',
      'dark-palette.css',
      'noise.wasm',
      'observer.js',
      'otp-observer.js',
      'passkey-main.js',
      'passkey-bridge.js',
      'login-observer.js',
      'worker.js',
      'popup.js',
      'theme.js',
      'channel.js',
      'noise.js',
      'identity.js',
      'origin.js',
      'document.js',
      'form.js',
      'passkey-proxy.js',
      'save-watch.js',
      'preferences.js',
      'browser.js',
      'config.js',
      'icons',
    ],
    { cwd: path.join(root, 'dist'), stdio: 'ignore' },
  )
} catch {
  /* Archive regeneration is optional if python3 zipfile is unavailable */
}

console.log('Extension construite dans browser-extension/dist (Chromium) et browser-extension/dist-firefox (Firefox).')
