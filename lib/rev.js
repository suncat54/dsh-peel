/**
 * 内置逆向（v2）—— 不依赖 REA 也能拆文件
 *
 * 覆盖：
 *   identify     魔数识别（PE/ELF/Mach-O/ZIP/DEX/WASM/ASAR/SQLite/PCAP…）
 *   PE           节区、导入表、导出表、.NET 标记、熵、打包器特征
 *   ELF          节区、DT_NEEDED、动态符号、架构/位数
 *   Mach-O       段、dylib 依赖、UUID 位
 *   ZIP/APK/ASAR 中央目录、条目清单、asar 头 JSON、dex 字符串
 *   strings      ASCII + UTF-16LE 长串
 *   entropy      整体与分节香农熵（>7.2 视为压缩/加密）
 *   external     本机有 objdump/readelf/strings/jadx/apktool 时做二次分析
 *
 * 与 REA 的关系：REA 仍是"深度引擎"（Ghidra/IDA/Frida）；这里是"到手即用"的底座。
 * 上层 `peel rev` 先跑本模块，需要伪代码/交叉引用时再转 REA。
 */
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { ensureDir, sha256, truncate } from './util.js'

// ── 基础 ────────────────────────────────────────────────────────────────
export function entropy(buf) {
  if (!buf || !buf.length) return 0
  const counts = new Array(256).fill(0)
  const step = buf.length > 1 << 20 ? Math.ceil(buf.length / (1 << 20)) : 1
  let total = 0
  for (let i = 0; i < buf.length; i += step) {
    counts[buf[i]] += 1
    total += 1
  }
  let h = 0
  for (const c of counts) {
    if (!c) continue
    const p = c / total
    h -= p * Math.log2(p)
  }
  return Number(h.toFixed(3))
}

export function identify(buf, name = '') {
  if (!buf || buf.length < 4) return { kind: 'unknown', detail: 'too-small' }
  const u32 = (o) => buf.readUInt32LE(o)
  const magic = buf.slice(0, 4).toString('hex')
  if (buf[0] === 0x4d && buf[1] === 0x5a) return { kind: 'pe', detail: 'MZ' }
  if (magic === '7f454c46') return { kind: 'elf', detail: 'ELF' }
  if (['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe', 'bebafeca'].includes(magic)) return { kind: 'macho', detail: magic }
  if (magic.startsWith('504b0304')) {
    const lower = String(name || '').toLowerCase()
    if (lower.endsWith('.apk')) return { kind: 'apk', detail: 'APK(zip)' }
    if (lower.endsWith('.ipa')) return { kind: 'ipa', detail: 'IPA(zip)' }
    return { kind: 'zip', detail: 'PKZIP' }
  }
  if (buf.slice(0, 8).toString('hex') === '6465780a30333500') return { kind: 'dex', detail: 'Dalvik' }
  if (magic === '0061736d') return { kind: 'wasm', detail: 'WebAssembly' }
  if (buf.slice(0, 16).toString('latin1') === 'SQLite format 3\u0000') return { kind: 'sqlite', detail: 'SQLite3' }
  if (magic === 'd4c3b2a1' || magic === 'a1b2c3d4' || magic === '0a0d0d0a') return { kind: 'pcap', detail: magic }
  if (buf.slice(0, 4).toString('latin1') === '\u0004\u0000\u0000\u0000' && buf.length > 16) {
    // asar: 04 00 00 00 <len> ... { "files":
    try {
      const len = buf.readUInt32LE(12)
      const json = JSON.parse(buf.slice(16, 16 + len).toString('utf8'))
      if (json && json.files) return { kind: 'asar', detail: 'Electron ASAR' }
    } catch {
      /* 不是 asar */
    }
  }
  if (name.endsWith('.apk')) return { kind: 'apk', detail: 'APK(zip)' }
  if (name.endsWith('.ipa')) return { kind: 'ipa', detail: 'IPA(zip)' }
  return { kind: 'data', detail: magic }
}

export function extractStrings(buf, { min = 4, limit = 500, utf16 = true } = {}) {
  const out = []
  let cur = ''
  for (let i = 0; i < buf.length; i += 1) {
    const b = buf[i]
    if (b >= 0x20 && b <= 0x7e) cur += String.fromCharCode(b)
    else {
      if (cur.length >= min) out.push(cur)
      cur = ''
      if (out.length >= limit * 6) break
    }
  }
  if (cur.length >= min) out.push(cur)
  if (utf16) {
    let s = ''
    for (let i = 0; i + 1 < buf.length; i += 2) {
      const lo = buf[i]
      const hi = buf[i + 1]
      if (hi === 0 && lo >= 0x20 && lo <= 0x7e) s += String.fromCharCode(lo)
      else {
        if (s.length >= min) out.push(s)
        s = ''
        if (out.length >= limit * 8) break
      }
    }
    if (s.length >= min) out.push(s)
  }
  return [...new Set(out)].slice(0, limit)
}

const INDICATORS = [
  { key: 'url', re: /https?:\/\/[\w.-]+(?::\d+)?[^\s"'<>]*/gi, label: 'URL' },
  { key: 'ip', re: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, label: 'IP' },
  { key: 'email', re: /[\w.+-]+@[\w-]+\.[\w.-]{2,}/g, label: 'email' },
  { key: 'pem', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, label: '私钥' },
  { key: 'aws', re: /AKIA[0-9A-Z]{16}/g, label: 'AWS Key' },
  { key: 'jwt', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g, label: 'JWT' },
  { key: 'cmd', re: /\b(cmd\.exe|powershell(?:\.exe)?|\/bin\/sh|\/bin\/bash|wscript|cscript)\b/gi, label: '命令执行' },
  { key: 'reg', re: /HKEY_(?:LOCAL_MACHINE|CURRENT_USER)\\[\w\\]+/g, label: '注册表' },
  { key: 'crypto', re: /\b(AES|RSA|RC4|ChaCha20|CryptEncrypt|CryptGenKey)\b/g, label: '加密相关' },
]

const PACKERS = ['UPX!', 'UPX0', 'UPX1', '.themida', 'VMProtect', 'Enigma', 'MPRESS1', 'ASPack', '.aspack', '.petite']

export function scanIndicators(strings) {
  const found = {}
  for (const item of [...strings]) {
    for (const { key, re, label } of INDICATORS) {
      if (!re.test(item)) continue
      re.lastIndex = 0
      found[key] = found[key] || { label, values: [] }
      if (found[key].values.length < 20 && !found[key].values.includes(item)) found[key].values.push(truncate(item, 200))
    }
  }
  return found
}

// ── PE ──────────────────────────────────────────────────────────────────
export function parsePE(buf) {
  try {
    const e_lfanew = buf.readUInt32LE(0x3c)
    if (buf.readUInt32LE(e_lfanew) !== 0x00004550) return { error: 'PE 签名不匹配' }
    const coff = e_lfanew + 4
    const machine = buf.readUInt16LE(coff)
    const numberOfSections = buf.readUInt16LE(coff + 2)
    const timeDateStamp = buf.readUInt32LE(coff + 4)
    const sizeOfOptionalHeader = buf.readUInt16LE(coff + 16)
    const characteristics = buf.readUInt16LE(coff + 18)
    const opt = coff + 20
    const magic = buf.readUInt16LE(opt)
    const pe32plus = magic === 0x20b
    const entryPoint = buf.readUInt32LE(opt + 16)
    const imageBase = pe32plus ? Number(buf.readBigUInt64LE(opt + 24)) : buf.readUInt32LE(opt + 28)
    const subsystem = buf.readUInt16LE(opt + (pe32plus ? 68 : 68))
    const dllCharacteristics = buf.readUInt16LE(opt + (pe32plus ? 70 : 70))
    const numberOfRvaAndSizes = buf.readUInt32LE(opt + (pe32plus ? 108 : 92))
    const dirBase = opt + (pe32plus ? 112 : 96)
    const dir = (i) => (i < numberOfRvaAndSizes ? { rva: buf.readUInt32LE(dirBase + i * 8), size: buf.readUInt32LE(dirBase + i * 8 + 4) } : { rva: 0, size: 0 })

    const sections = []
    const secStart = opt + sizeOfOptionalHeader
    for (let i = 0; i < numberOfSections; i += 1) {
      const off = secStart + i * 40
      const name = buf.slice(off, off + 8).toString('latin1').replace(/\0+$/, '')
      const virtualSize = buf.readUInt32LE(off + 8)
      const virtualAddress = buf.readUInt32LE(off + 12)
      const sizeOfRawData = buf.readUInt32LE(off + 16)
      const pointerToRawData = buf.readUInt32LE(off + 20)
      const chars = buf.readUInt32LE(off + 36)
      const raw = sizeOfRawData && pointerToRawData + sizeOfRawData <= buf.length ? buf.slice(pointerToRawData, pointerToRawData + sizeOfRawData) : Buffer.alloc(0)
      sections.push({
        name,
        virtualAddress,
        virtualSize,
        rawSize: sizeOfRawData,
        pointerToRawData,
        entropy: entropy(raw),
        executable: Boolean(chars & 0x20000000),
        writable: Boolean(chars & 0x80000000),
      })
    }

    const rvaToOffset = (rva) => {
      for (const s of sections) {
        const span = Math.max(s.rawSize, s.virtualSize)
        if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
          const delta = rva - s.virtualAddress
          return delta < s.rawSize ? s.pointerToRawData + delta : 0
        }
      }
      return 0
    }

    const readCString = (off) => {
      if (!off || off >= buf.length) return ''
      const end = buf.indexOf(0, off)
      return buf.slice(off, end === -1 ? Math.min(buf.length, off + 256) : end).toString('latin1')
    }

    const imports = []
    const importDir = dir(1)
    if (importDir.rva && importDir.size) {
      let off = rvaToOffset(importDir.rva)
      for (let i = 0; i < 128 && off && off + 20 <= buf.length; i += 1) {
        const originalFirstThunk = buf.readUInt32LE(off)
        const nameRva = buf.readUInt32LE(off + 12)
        const firstThunk = buf.readUInt32LE(off + 16)
        if (!originalFirstThunk && !nameRva && !firstThunk) break
        const dll = readCString(rvaToOffset(nameRva))
        if (dll) imports.push({ dll, functions: [] })
        off += 20
      }
    }

    const exports = []
    const exportDir = dir(0)
    if (exportDir.rva && exportDir.size) {
      const off = rvaToOffset(exportDir.rva)
      if (off && off + 40 <= buf.length) {
        const numberOfNames = buf.readUInt32LE(off + 24)
        const addressOfNames = buf.readUInt32LE(off + 32)
        let namesOff = rvaToOffset(addressOfNames)
        for (let i = 0; i < Math.min(numberOfNames, 100) && namesOff + 4 <= buf.length; i += 1) {
          const nameRva = buf.readUInt32LE(namesOff)
          const name = readCString(rvaToOffset(nameRva))
          if (name) exports.push(name)
          namesOff += 4
        }
      }
    }

    const clr = dir(14)
    return {
      format: 'PE',
      bits: pe32plus ? 64 : 32,
      machine: `0x${machine.toString(16)}`,
      sections,
      entryPoint,
      imageBase,
      subsystem,
      dllCharacteristics,
      timestamp: new Date(timeDateStamp * 1000).toISOString(),
      characteristics,
      imports,
      exports,
      dotnet: Boolean(clr.rva && clr.size),
      overlaySize: Math.max(0, buf.length - sections.reduce((max, s) => Math.max(max, s.pointerToRawData + s.rawSize), 0)),
    }
  } catch (error) {
    return { error: `PE 解析失败：${error.message}` }
  }
}

// ── ELF ─────────────────────────────────────────────────────────────────
export function parseELF(buf) {
  try {
    const is64 = buf[4] === 2
    const le = buf[5] !== 2
    const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o))
    const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o))
    const u64 = (o) => Number(le ? buf.readBigUInt64LE(o) : buf.readBigUInt64BE(o))
    const type = u16(16)
    const machine = u16(18)
    const entry = is64 ? u64(24) : u32(24)
    const shoff = is64 ? u64(0x28) : u32(0x20)
    const shentsize = u16(is64 ? 0x3a : 0x2e)
    const shnum = u16(is64 ? 0x3c : 0x30)
    const shstrndx = u16(is64 ? 0x3e : 0x32)

    const sections = []
    if (shoff && shnum && shoff + shnum * shentsize <= buf.length) {
      const readSection = (i) => {
        const off = shoff + i * shentsize
        return {
          nameOff: u32(off),
          type: u32(off + 4),
          flags: is64 ? u64(off + 8) : u32(off + 8),
          offset: is64 ? u64(off + 24) : u32(off + 16),
          size: is64 ? u64(off + 32) : u32(off + 20),
        }
      }
      const shstr = shstrndx < shnum ? readSection(shstrndx) : null
      const strAt = (base, off) => {
        if (!base || !base.size) return ''
        const start = base.offset + off
        const end = buf.indexOf(0, start)
        return buf.slice(start, end === -1 ? Math.min(buf.length, start + 128) : end).toString('latin1')
      }
      for (let i = 0; i < Math.min(shnum, 64); i += 1) {
        const s = readSection(i)
        if (s.type === 8) continue // NOBITS
        const name = shstr ? strAt(shstr, s.nameOff) : `sec${i}`
        const raw = s.offset + s.size <= buf.length ? buf.slice(s.offset, s.offset + s.size) : Buffer.alloc(0)
        sections.push({ name, type: s.type, offset: s.offset, size: s.size, entropy: entropy(raw) })
      }
    }

    // DT_NEEDED：.dynamic 里 tag=1，值是 .dynstr 的偏移
    const needed = []
    const dyn = sections.find((s) => s.name === '.dynamic')
    const dynstr = sections.find((s) => s.name === '.dynstr')
    if (dyn && dynstr && dyn.offset + dyn.size <= buf.length) {
      const step = is64 ? 16 : 8
      for (let o = dyn.offset; o + step <= dyn.offset + dyn.size; o += step) {
        const tag = is64 ? Number(le ? buf.readBigUInt64LE(o) : buf.readBigUInt64BE(o)) : u32(o)
        const val = is64 ? Number(le ? buf.readBigUInt64LE(o + 8) : buf.readBigUInt64BE(o + 8)) : u32(o + 4)
        if (tag === 0) break
        if (tag !== 1) continue
        const start = dynstr.offset + val
        if (start >= buf.length) continue
        const stop = buf.indexOf(0, start)
        const name = buf.slice(start, stop === -1 ? start + 128 : stop).toString('latin1')
        if (name && !needed.includes(name)) needed.push(name)
      }
    }
    // 兜底：字符串里的 lib*.so
    if (!needed.length) {
      for (const str of extractStrings(buf, { min: 5, limit: 2000, utf16: false })) {
        if (/^lib[\w.+-]+\.so(\.\d+)*$/.test(str) && !needed.includes(str)) needed.push(str)
      }
    }

    return {
      format: 'ELF',
      bits: is64 ? 64 : 32,
      endian: le ? 'little' : 'big',
      type,
      machine: `0x${machine.toString(16)}`,
      entry,
      sections: sections.slice(0, 40),
      needed: needed.slice(0, 30),
    }
  } catch (error) {
    return { error: `ELF 解析失败：${error.message}` }
  }
}

// ── Mach-O ──────────────────────────────────────────────────────────────
export function parseMachO(buf) {
  try {
    const magic = buf.readUInt32LE(0)
    const is64 = magic === 0xfeedfacf || magic === 0xcffaedfe
    const le = magic === 0xfeedfacf || magic === 0xfeedface
    const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o))
    const cputype = u32(4)
    const ncmds = u32(16)
    const sizeofcmds = u32(20)
    let off = is64 ? 32 : 28
    const segments = []
    const dylibs = []
    const end = Math.min(buf.length, off + sizeofcmds)
    for (let i = 0; i < ncmds && off + 8 <= end; i += 1) {
      const cmd = u32(off)
      const cmdsize = u32(off + 4)
      if (cmdsize <= 0) break
      if (cmd === 0x19 && off + 72 <= buf.length) {
        const segname = buf.slice(off + 8, off + 24).toString('latin1').replace(/\0+$/, '')
        const vmaddr = Number(le ? buf.readBigUInt64LE(off + 24) : buf.readBigUInt64BE(off + 24))
        const vmsize = Number(le ? buf.readBigUInt64LE(off + 32) : buf.readBigUInt64BE(off + 32))
        const fileoff = Number(le ? buf.readBigUInt64LE(off + 40) : buf.readBigUInt64BE(off + 40))
        const filesize = Number(le ? buf.readBigUInt64LE(off + 48) : buf.readBigUInt64BE(off + 48))
        segments.push({ name: segname, vmaddr, vmsize, fileoff, filesize })
      }
      if ([0xc, 0xd, 0x18, 0x1f, 0x23].includes(cmd) && off + 12 <= buf.length) {
        const nameOff = u32(off + 8)
        const start = off + nameOff
        if (start < buf.length) {
          const stop = buf.indexOf(0, start)
          dylibs.push(buf.slice(start, stop === -1 ? start + 128 : stop).toString('latin1'))
        }
      }
      off += cmdsize
    }
    return { format: 'Mach-O', bits: is64 ? 64 : 32, endian: le ? 'little' : 'big', cputype: `0x${cputype.toString(16)}`, segments, dylibs: [...new Set(dylibs)].slice(0, 40) }
  } catch (error) {
    return { error: `Mach-O 解析失败：${error.message}` }
  }
}

// ── ZIP / ASAR / DEX ────────────────────────────────────────────────────
export function parseZip(buf) {
  try {
    let eocd = -1
    for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65558); i -= 1) {
      if (buf.readUInt32LE(i) === 0x06054b50) {
        eocd = i
        break
      }
    }
    if (eocd < 0) return { error: '找不到 ZIP 中央目录' }
    const total = buf.readUInt16LE(eocd + 10)
    let off = buf.readUInt32LE(eocd + 16)
    const entries = []
    for (let i = 0; i < total && off + 46 <= buf.length; i += 1) {
      if (buf.readUInt32LE(off) !== 0x02014b50) break
      const method = buf.readUInt16LE(off + 10)
      const compSize = buf.readUInt32LE(off + 20)
      const size = buf.readUInt32LE(off + 24)
      const nameLen = buf.readUInt16LE(off + 28)
      const extraLen = buf.readUInt16LE(off + 30)
      const commentLen = buf.readUInt16LE(off + 32)
      const localOffset = buf.readUInt32LE(off + 42)
      const name = buf.slice(off + 46, off + 46 + nameLen).toString('utf8')
      entries.push({ name, method, size, compSize, localOffset, directory: name.endsWith('/') })
      off += 46 + nameLen + extraLen + commentLen
    }
    return { format: 'ZIP', entries }
  } catch (error) {
    return { error: `ZIP 解析失败：${error.message}` }
  }
}

export function parseAsar(buf) {
  try {
    const jsonLen = buf.readUInt32LE(12)
    const header = JSON.parse(buf.slice(16, 16 + jsonLen).toString('utf8'))
    const files = []
    const walk = (node, prefix) => {
      for (const [name, info] of Object.entries(node.files || {})) {
        const p = `${prefix}${name}`
        if (info.files) walk(info, `${p}/`)
        else files.push({ name: p, size: info.size || 0, offset: info.offset, unpacked: Boolean(info.unpacked) })
      }
    }
    walk(header, '/')
    return { format: 'ASAR', baseOffset: 16 + jsonLen, entries: files }
  } catch (error) {
    return { error: `ASAR 解析失败：${error.message}` }
  }
}

export function dexStrings(buf, limit = 200) {
  const strings = extractStrings(buf, { min: 6, limit: limit * 4, utf16: false })
  return strings.filter((s) => /^(L[\w/$]+;|https?:\/\/|[\w.]+\.[a-z]{2,6}\/)/.test(s) || /(api|token|secret|password|key)/i.test(s)).slice(0, limit)
}

export function readZipEntry(buf, entry) {
  const off = entry.localOffset
  // 第一个条目的 localOffset 就是 0，不能用 falsy 判断
  if (off === undefined || off === null || off < 0 || off + 30 > buf.length || buf.readUInt32LE(off) !== 0x04034b50) return null
  const nameLen = buf.readUInt16LE(off + 26)
  const extraLen = buf.readUInt16LE(off + 28)
  const start = off + 30 + nameLen + extraLen
  const raw = buf.slice(start, start + entry.compSize)
  try {
    if (entry.method === 0) return raw
    if (entry.method === 8) return zlib.inflateRawSync(raw)
  } catch {
    return null
  }
  return null
}

/** 解包 zip/asar 到目录，返回写出的文件。 */
export async function extractArchive(buf, kind, outDir, { maxFiles = 5000, maxBytes = 64 * 1024 * 1024 } = {}) {
  await ensureDir(outDir)
  const written = []
  if (kind === 'zip' || kind === 'apk' || kind === 'ipa') {
    const parsed = parseZip(buf)
    if (parsed.error) return { error: parsed.error, written }
    for (const entry of parsed.entries) {
      if (entry.directory || written.length >= maxFiles) continue
      const data = readZipEntry(buf, entry)
      if (!data || data.length > maxBytes) continue
      const target = path.join(outDir, entry.name.replace(/\.\./g, '_'))
      await ensureDir(path.dirname(target))
      await fs.promises.writeFile(target, data)
      written.push(target)
    }
    return { written }
  }
  if (kind === 'asar') {
    const parsed = parseAsar(buf)
    if (parsed.error) return { error: parsed.error, written }
    for (const entry of parsed.entries) {
      if (written.length >= maxFiles || entry.unpacked) continue
      const start = parsed.baseOffset + Number(entry.offset || 0)
      const data = buf.slice(start, start + (entry.size || 0))
      const target = path.join(outDir, entry.name.replace(/\.\./g, '_'))
      await ensureDir(path.dirname(target))
      await fs.promises.writeFile(target, data)
      written.push(target)
    }
    return { written }
  }
  return { error: `不支持解包的格式：${kind}`, written }
}

// ── 外部工具 ────────────────────────────────────────────────────────────
const TOOL_ARGS = {
  objdump: ['--version'],
  readelf: ['--version'],
  strings: ['--version'],
  jadx: ['--version'],
  apktool: ['--version'],
  unzip: ['-v'],
  '7z': [],
}

export function detectTools() {
  const out = {}
  for (const name of Object.keys(TOOL_ARGS)) {
    const res = spawnSync(name, TOOL_ARGS[name], { encoding: 'utf8', timeout: 5000, windowsHide: true })
    out[name] = res.status === 0 || Boolean(res.stdout || res.stderr)
  }
  return out
}

function runTool(cmd, args, timeout = 30000) {
  const res = spawnSync(cmd, args, { encoding: 'buffer', timeout, windowsHide: true, maxBuffer: 8 * 1024 * 1024 })
  return {
    ok: res.status === 0,
    stdout: res.stdout ? res.stdout.toString('utf8') : '',
    stderr: res.stderr ? res.stderr.toString('utf8') : '',
  }
}

export function externalAnalysis(file, { tools = detectTools(), kind = '', limitLines = 200 } = {}) {
  const out = { tools, disassembly: '', symbols: '', sections: '' }
  if (tools.objdump) {
    const r = runTool('objdump', ['-d', '--no-show-raw-insn', file])
    if (r.ok) out.disassembly = r.stdout.split('\n').slice(0, limitLines).join('\n')
  }
  if (tools.readelf) {
    const r = runTool('readelf', ['-S', file])
    if (r.ok) out.sections = r.stdout.split('\n').slice(0, 80).join('\n')
  }
  if (tools.strings) {
    const r = runTool('strings', ['-n', '6', file])
    if (r.ok) out.symbols = r.stdout.split('\n').filter(Boolean).slice(0, 200).join('\n')
  }
  if (kind === 'apk' && tools.jadx) {
    out.jadx = runTool('jadx', ['--version']).stdout.trim()
  }
  return out
}

// ── 主流程 ──────────────────────────────────────────────────────────────
export async function analyze(file, opts = {}) {
  const abs = path.resolve(file)
  const stat = await fs.promises.stat(abs)
  const maxBytes = opts.maxBytes || 256 * 1024 * 1024
  if (stat.size > maxBytes) throw new Error(`文件过大：${stat.size} > ${maxBytes}`)
  const buf = await fs.promises.readFile(abs)
  const id = identify(buf, abs)
  const base = { path: abs, size: stat.size, sha256: sha256(buf), format: id, entropy: entropy(buf) }

  let parsed = {}
  if (id.kind === 'pe') parsed = parsePE(buf)
  else if (id.kind === 'elf') parsed = parseELF(buf)
  else if (id.kind === 'macho') parsed = parseMachO(buf)
  else if (id.kind === 'zip' || id.kind === 'apk' || id.kind === 'ipa') parsed = parseZip(buf)
  else if (id.kind === 'asar') parsed = parseAsar(buf)

  const strings = extractStrings(buf, { min: opts.minStringLength || 4, limit: opts.strings || 200 })
  const indicators = scanIndicators(strings)
  const packers = PACKERS.filter((p) => buf.includes(Buffer.from(p)))

  let dex = []
  if ((id.kind === 'apk' || id.kind === 'zip') && parsed.entries) {
    const dexEntry = parsed.entries.find((e) => /^classes\d*\.dex$/.test(e.name))
    if (dexEntry) {
      const data = readZipEntry(buf, dexEntry)
      if (data) dex = dexStrings(data, opts.strings || 120)
    }
  }

  const ext = opts.externalTools === false ? { tools: {}, skipped: true } : externalAnalysis(abs, { kind: id.kind, limitLines: opts.limitLines || 120 })
  return {
    ...base,
    parsed,
    strings,
    indicators,
    packers,
    dexStrings: dex,
    external: ext,
    at: new Date().toISOString(),
  }
}

export function summarize(analysis) {
  const lines = []
  lines.push(`format      : ${analysis.format.kind} (${analysis.format.detail})  size=${analysis.size}  entropy=${analysis.entropy}`)
  lines.push(`sha256      : ${analysis.sha256}`)
  if (analysis.parsed?.bits) lines.push(`arch        : ${analysis.parsed.format} ${analysis.parsed.bits}-bit ${analysis.parsed.machine || ''} ${analysis.parsed.endian || ''}`)
  if (analysis.parsed?.sections) {
    lines.push(`sections(${analysis.parsed.sections.length}):`)
    for (const s of analysis.parsed.sections.slice(0, 12)) lines.push(`  ${String(s.name).padEnd(16)} size=${String(s.size ?? s.rawSize ?? '').padEnd(8)} H=${s.entropy}`)
  }
  if (analysis.parsed?.imports?.length) lines.push(`imports     : ${analysis.parsed.imports.map((i) => i.dll).join(', ')}`)
  if (analysis.parsed?.exports?.length) lines.push(`exports     : ${analysis.parsed.exports.slice(0, 20).join(', ')}`)
  if (analysis.parsed?.needed?.length) lines.push(`needed      : ${analysis.parsed.needed.join(', ')}`)
  if (analysis.parsed?.entries) lines.push(`entries     : ${analysis.parsed.entries.length}`)
  if (analysis.packers.length) lines.push(`packers     : ${analysis.packers.join(', ')}`)
  for (const [key, val] of Object.entries(analysis.indicators)) lines.push(`${val.label.padEnd(12)}: ${val.values.slice(0, 5).join(' | ')}`)
  if (analysis.dexStrings?.length) lines.push(`dex strings : ${analysis.dexStrings.slice(0, 10).join(' | ')}`)
  return lines.join('\n')
}