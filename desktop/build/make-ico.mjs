/**
 * 把一组 PNG 打包成多尺寸 .ico（PNG 压缩格式，Windows Vista+ 原生支持）。
 *
 * 用法：node desktop/build/make-ico.mjs <输出.ico> <输入1.png> <输入2.png> ...
 * 传入顺序即 ICO 内的尺寸顺序，建议从小到大。
 */
import fs from 'node:fs'
import path from 'node:path'

const [outFile, ...inputs] = process.argv.slice(2)
if (!outFile || inputs.length === 0) {
  console.error('用法: node make-ico.mjs <输出.ico> <png...>')
  process.exit(1)
}

const images = inputs.map((file) => {
  const data = fs.readFileSync(file)
  // 从 PNG IHDR 读宽高（字节 16..24）
  const width = data.readUInt32BE(16)
  const height = data.readUInt32BE(20)
  return { data, width, height, file }
})

const HEADER = 6
const ENTRY = 16
let offset = HEADER + ENTRY * images.length

const header = Buffer.alloc(HEADER)
header.writeUInt16LE(0, 0) // reserved
header.writeUInt16LE(1, 2) // type = icon
header.writeUInt16LE(images.length, 4) // count

const entries = Buffer.alloc(ENTRY * images.length)
const blobs = []

images.forEach((img, i) => {
  const base = i * ENTRY
  // 256 在 ICO 里用 0 表示
  entries.writeUInt8(img.width >= 256 ? 0 : img.width, base + 0)
  entries.writeUInt8(img.height >= 256 ? 0 : img.height, base + 1)
  entries.writeUInt8(0, base + 2) // 调色板颜色数
  entries.writeUInt8(0, base + 3) // reserved
  entries.writeUInt16LE(1, base + 4) // planes
  entries.writeUInt16LE(32, base + 6) // bit count
  entries.writeUInt32LE(img.data.length, base + 8)
  entries.writeUInt32LE(offset, base + 12)
  offset += img.data.length
  blobs.push(img.data)
})

fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true })
fs.writeFileSync(outFile, Buffer.concat([header, entries, ...blobs]))
console.log(`ICO ${outFile}  ${images.map((i) => `${i.width}x${i.height}`).join(', ')}  ${fs.statSync(outFile).size} B`)