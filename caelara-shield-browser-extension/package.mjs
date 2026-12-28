#!/usr/bin/env node
// Packages the extension into a deterministic ZIP (stored entries, fixed timestamps, sorted names) at
// dist/caelara-shield-extension.zip, so the published file is reproducible.
//   node package.mjs [--check]
//   node package.mjs --store <path>   writes the same FILES as a Chrome Web Store upload ZIP to <path>
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
export const FILES = ['LICENSE', 'README.md', 'background.js', 'blocked.css', 'blocked.html', 'blocked.js', 'content.js', 'engine.js', 'icons/icon-128.png', 'icons/icon-32.png', 'lib/guard.js', 'lib/sound.js', 'lib/live.js', 'lib/manage.js', 'lib/meter.js', 'lib/url.js', 'lib/vault.js', 'manifest.json', 'popup.css', 'popup.html', 'popup.js', 'popup-switch.js', 'rules/trackers.json', 'shield-kit.css']
export const OUT = resolve(here, 'dist', 'caelara-shield-extension.zip')

const CRC = new Uint32Array(256).map((_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0 })
export const crc32 = (buf) => { let c = 0xffffffff; for (const b of buf) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0 }
const DOS_TIME = 0, DOS_DATE = ((2026 - 1980) << 9) | (11 << 5) | 22 // 2026-11-22 00:00

export function zip(entries) {
  const locals = [], centrals = []
  let offset = 0
  for (const { name, data } of entries) {
    const n = Buffer.from(name, 'utf8'), crc = crc32(data)
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6); lh.writeUInt16LE(0, 8); lh.writeUInt16LE(DOS_TIME, 10); lh.writeUInt16LE(DOS_DATE, 12); lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(n.length, 26); lh.writeUInt16LE(0, 28)
    locals.push(lh, n, data)
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8); ch.writeUInt16LE(0, 10); ch.writeUInt16LE(DOS_TIME, 12); ch.writeUInt16LE(DOS_DATE, 14); ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(n.length, 28); ch.writeUInt32LE(offset, 42)
    centrals.push(ch, n)
    offset += 30 + n.length + data.length
  }
  const cd = Buffer.concat(centrals)
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cd, end])
}

export const build = () => zip(FILES.map((name) => ({ name, data: readFileSync(join(here, name)) })))

if (process.argv[1] && /package\.mjs$/.test(process.argv[1])) {
  const buf = build()
  const store = process.argv.indexOf('--store')
  if (store !== -1) {
    const path = process.argv[store + 1]
    if (!path) { console.error('usage: node package.mjs --store <path>'); process.exit(1) }
    const out = resolve(path); mkdirSync(dirname(out), { recursive: true }); writeFileSync(out, buf)
    console.log(`wrote ${out} (${buf.length} bytes, ${FILES.length} files)`)
  } else if (process.argv.includes('--check')) {
    if (!existsSync(OUT) || !readFileSync(OUT).equals(buf)) { console.error('caelara-shield-extension.zip is stale: run node package.mjs'); process.exit(1) }
    console.log('extension zip is current')
  } else {
    mkdirSync(dirname(OUT), { recursive: true }); writeFileSync(OUT, buf)
    console.log(`wrote ${OUT} (${buf.length} bytes, ${FILES.length} files)`)
  }
}
