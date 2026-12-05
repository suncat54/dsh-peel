import test from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { promises as fs } from 'node:fs'
import zlib from 'node:zlib'

import { identify, parsePE, parseELF, parseMachO, parseZip, parseAsar, readZipEntry, extractStrings, entropy, analyze, summarize, extractArchive, scanIndicators } from '../lib/rev.js'
import { tempDir } from './helpers.mjs'

// ── 构造器 ──────────────────────────────────────────────────────────────
function buildPE(payload = Buffer.from('hello https://api.peel.test/v1 AKIAIOSFODNN7EXAMPLE')) {
  const peOffset = 0x80
  const optSize = 0xf0
  const secStart = peOffset + 4 + 20 + optSize
  const rawOff = 0x200
  const rawSize = 0x200
  const buf = Buffer.alloc(0x400)
  buf.writeUInt16LE(0x5a4d, 0)
  buf.writeUInt32LE(peOffset, 0x3c)
  buf.writeUInt32LE(0x00004550, peOffset)
  const coff = peOffset + 4
  buf.writeUInt16LE(0x8664, coff)
  buf.writeUInt16LE(1, coff + 2)
  buf.writeUInt16LE(optSize, coff + 16)
  buf.writeUInt16LE(0x0022, coff + 18)
  const opt = coff + 20
  buf.writeUInt16LE(0x20b, opt)
  buf.writeUInt32LE(0x1000, opt + 16)
  buf.writeBigUInt64LE(0x140000000n, opt + 24)
  buf.writeUInt32LE(16, opt + 108)
  buf.write('.text\0\0\0', secStart)
  buf.writeUInt32LE(0x100, secStart + 8)
  buf.writeUInt32LE(0x1000, secStart + 12)
  buf.writeUInt32LE(rawSize, secStart + 16)
  buf.writeUInt32LE(rawOff, secStart + 20)
  buf.writeUInt32LE(0x60000020, secStart + 36)
  payload.copy(buf, rawOff)
  return buf
}

function buildELF() {
  const buf = Buffer.alloc(0x100)
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0)
  buf.writeUInt16LE(2, 16)
  buf.writeUInt16LE(0x3e, 18)
  buf.writeUInt32LE(1, 20)
  buf.writeBigUInt64LE(0x401000n, 24)
  buf.writeBigUInt64LE(0n, 0x28)
  buf.writeUInt16LE(64, 0x34)
  buf.writeUInt16LE(0, 0x3c)
  buf.writeUInt16LE(0, 0x3e)
  return buf
}

function buildMachO() {
  const buf = Buffer.alloc(0x200)
  buf.writeUInt32LE(0xfeedfacf, 0)
  buf.writeUInt32LE(0x01000007, 4)
  buf.writeUInt32LE(0, 8)
  buf.writeUInt32LE(2, 12)
  buf.writeUInt32LE(1, 16)
  buf.writeUInt32LE(72, 20)
  buf.writeUInt32LE(0, 24)
  const off = 32
  buf.writeUInt32LE(0x19, off)
  buf.writeUInt32LE(72, off + 4)
  buf.write('__TEXT', off + 8, 'latin1')
  buf.writeBigUInt64LE(0x100000000n, off + 24)
  return buf
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let i = 0; i < 256; i += 1) {
    let c = i
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[i] = c >>> 0
  }
  return t
})()

function crc32(buf) {
  let c = 0xffffffff
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

function buildZip(files) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const file of files) {
    const name = Buffer.from(file.name)
    const data = Buffer.from(file.data)
    const comp = file.store ? data : zlib.deflateRawSync(data)
    const method = file.store ? 0 : 8
    const crc = crc32(data)
    const local = Buffer.alloc(30 + name.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 6)
    local.writeUInt16LE(method, 8)
    local.writeUInt32LE(0, 10)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(comp.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(name.length, 26)
    local.writeUInt16LE(0, 28)
    name.copy(local, 30)
    const central = Buffer.alloc(46 + name.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(method, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(comp.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    name.copy(central, 46)
    locals.push(local, comp)
    centrals.push(central)
    offset += local.length + comp.length
  }
  const cd = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(files.length, 8)
  eocd.writeUInt16LE(files.length, 10)
  eocd.writeUInt32LE(cd.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, cd, eocd])
}

function buildAsar(files) {
  const header = { files: {} }
  const chunks = []
  let offset = 0
  for (const file of files) {
    header.files[file.name] = { size: file.data.length, offset }
    chunks.push(Buffer.from(file.data))
    offset += file.data.length
  }
  const json = Buffer.from(JSON.stringify(header))
  const head = Buffer.alloc(16 + json.length)
  head.writeUInt32LE(4, 0)
  head.writeUInt32LE(json.length, 12)
  json.copy(head, 16)
  return Buffer.concat([head, ...chunks])
}

// ── 用例 ────────────────────────────────────────────────────────────────
test('identify：PE/ELF/Mach-O/ZIP/ASAR/DEX', () => {
  assert.equal(identify(buildPE()).kind, 'pe')
  assert.equal(identify(buildELF()).kind, 'elf')
  assert.equal(identify(buildMachO()).kind, 'macho')
  assert.equal(identify(buildZip([{ name: 'a.txt', data: 'hi' }])).kind, 'zip')
  assert.equal(identify(buildAsar([{ name: 'app.js', data: 'x' }])).kind, 'asar')
  const dex = Buffer.concat([Buffer.from('6465780a30333500', 'hex'), Buffer.alloc(64)])
  assert.equal(identify(dex).kind, 'dex')
})

test('parsePE：位数/入口/节区/熵', () => {
  const pe = parsePE(buildPE())
  assert.equal(pe.format, 'PE')
  assert.equal(pe.bits, 64)
  assert.equal(pe.entryPoint, 0x1000)
  assert.equal(pe.sections.length, 1)
  assert.equal(pe.sections[0].name, '.text')
  assert.ok(pe.sections[0].entropy >= 0)
})

test('parseELF：位数/端序/机器', () => {
  const elf = parseELF(buildELF())
  assert.equal(elf.format, 'ELF')
  assert.equal(elf.bits, 64)
  assert.equal(elf.endian, 'little')
  assert.equal(elf.machine, '0x3e')
})

test('parseMachO：段名', () => {
  const m = parseMachO(buildMachO())
  assert.equal(m.format, 'Mach-O')
  assert.equal(m.segments[0].name, '__TEXT')
})

test('parseZip + readZipEntry（deflate/stored）', () => {
  const buf = buildZip([
    { name: 'store.txt', data: 'stored-content', store: true },
    { name: 'deflate.txt', data: 'compressed-content-'.repeat(20) },
  ])
  const zip = parseZip(buf)
  assert.equal(zip.entries.length, 2)
  const stored = zip.entries.find((e) => e.name === 'store.txt')
  const deflated = zip.entries.find((e) => e.name === 'deflate.txt')
  assert.equal(readZipEntry(buf, stored).toString(), 'stored-content')
  assert.match(readZipEntry(buf, deflated).toString(), /compressed-content/)
})

test('parseAsar：条目与偏移', () => {
  const asar = buildAsar([{ name: 'main.js', data: 'console.log(1)' }])
  const parsed = parseAsar(asar)
  assert.equal(parsed.format, 'ASAR')
  assert.equal(parsed.entries[0].name, '/main.js')
  assert.equal(parsed.entries[0].size, 14)
})

test('extractArchive：写盘并保持路径', async () => {
  const dir = await tempDir('peel-rev-')
  const buf = buildZip([{ name: 'a/b.txt', data: 'ok', store: true }])
  const res = await extractArchive(buf, 'zip', dir)
  assert.equal(res.written.length, 1)
  assert.equal(await fs.readFile(res.written[0], 'utf8'), 'ok')
  await fs.rm(dir, { recursive: true, force: true })
})

test('strings / entropy / indicators', () => {
  const buf = Buffer.from('https://api.test/v1\u0000AKIAIOSFODNN7EXAMPLE\u0000cmd.exe /c whoami', 'latin1')
  const strings = extractStrings(buf, { min: 4, limit: 50 })
  assert.ok(strings.some((s) => s.includes('https://api.test')))
  const indicators = scanIndicators(strings)
  assert.ok(indicators.url)
  assert.ok(indicators.aws)
  assert.ok(indicators.cmd)
  assert.ok(entropy(Buffer.from([0, 0, 0, 0])) < 1)
})

test('analyze：落盘 PE 全链路', async () => {
  const dir = await tempDir('peel-rev-analyze-')
  const file = path.join(dir, 'sample.exe')
  await fs.writeFile(file, buildPE())
  const res = await analyze(file, { externalTools: false, strings: 50 })
  assert.equal(res.format.kind, 'pe')
  assert.equal(res.parsed.bits, 64)
  assert.ok(res.indicators.url.values.some((u) => u.includes('api.peel.test')))
  const summary = summarize(res)
  assert.match(summary, /format\s+: pe/)
  await fs.rm(dir, { recursive: true, force: true })
})

test('analyze：APK 解出 dex 字符串', async () => {
  const dir = await tempDir('peel-rev-apk-')
  const file = path.join(dir, 'sample.apk')
  const dex = Buffer.concat([Buffer.from('6465780a30333500', 'hex'), Buffer.from('Lcom/example/Api;->call()V https://api.example.com', 'latin1')])
  await fs.writeFile(file, buildZip([
    { name: 'classes.dex', data: dex },
    { name: 'AndroidManifest.xml', data: '<manifest package="com.example"/>' },
  ]))
  const res = await analyze(file, { externalTools: false })
  assert.ok(['zip', 'apk'].includes(res.format.kind))
  assert.ok(res.dexStrings.length >= 1, JSON.stringify(res.dexStrings))
  await fs.rm(dir, { recursive: true, force: true })
})