// Compiles the dashboard into internal/dashboard, or into the directory given
// as an argument. The same source always gives the same files, so
// scripts/check.sh can tell whether the committed ones are current.
import { build } from 'esbuild'
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const out = resolve(process.argv[2] ?? join(here, '../internal/dashboard'))
const dist = join(out, 'dist')
rmSync(dist, { recursive: true, force: true })
mkdirSync(dist, { recursive: true })

const { metafile } = await build({
  absWorkingDir: here,
  entryPoints: { app: 'src/main.tsx', style: 'src/style.css' },
  outdir: dist,
  bundle: true,
  minify: true,
  format: 'esm',
  target: ['chrome123', 'firefox120', 'safari17.5'], // the first ones with light-dark() in CSS
  charset: 'utf8',
  jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' },
  loader: { '.woff2': 'file' },
  entryNames: '[name]-[hash]',
  assetNames: '[name]-[hash]',
  legalComments: 'none', // all licenses are in licenses.txt
  metafile: true,
})

const files = Object.keys(metafile.outputs).map((f) => basename(f))
const find = (start, end) => files.find((f) => f.startsWith(start) && f.endsWith(end))
const icon = readFileSync(join(here, 'src/icon.svg'))
writeFileSync(join(dist, 'icon.svg'), icon)
writeFileSync(join(dist, 'index.html'), readFileSync(join(here, 'src/index.html'), 'utf8')
  .replace('APP', find('app-', '.js')).replace('STYLE', find('style-', '.css')))

// The licenses of everything that ended up in these files, and of nothing else.
const packages = new Set(Object.keys(metafile.inputs).flatMap((f) => f.match(/node_modules\/((?:@[^/]+\/)?[^/]+)/)?.[1] ?? []))
const line = '='.repeat(80)
const texts = [...packages].sort().map((name) => {
  const dir = join(here, 'node_modules', name)
  const { version, license } = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
  const file = readdirSync(dir).find((f) => /^licen[sc]e/i.test(f))
  if (!file || !existsSync(join(dir, file))) throw new Error(`${name} has no license file`)
  return `\n${line}\n${name} ${version} (${license})\n\n${readFileSync(join(dir, file), 'utf8').replaceAll('\r\n', '\n').trimEnd()}\n`
})
writeFileSync(join(out, 'licenses.txt'), texts.join(''))
console.log(`${packages.size} packages: ${[...packages].sort().join(', ')}`)
for (const [name, f] of Object.entries(metafile.outputs)) console.log(`${basename(name)} ${(f.bytes / 1024).toFixed(0)} KB`)
