/**
 * Electron 主进程（v1）
 *
 * 只做三件事：开窗口、挂 IPC、把 bridge 的日志流转给渲染进程。
 * 所有业务都在 bridge.mjs 里，所以 Electron 版和 Web 版行为一致。
 *
 * 数据目录默认在 userData/workspace，不写安装目录（Program Files 通常不可写）。
 * 想跟 CLI 共用同一份 .peel，启动前设 PEEL_HOME 指向项目根即可。
 */
import { app, BrowserWindow, ipcMain, shell, dialog, Menu } from 'electron'
import path from 'node:path'
import fs from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

import { createBridge } from './bridge.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

let win = null
let bridge = null

const HOME = process.env.PEEL_HOME
  ? path.resolve(process.env.PEEL_HOME)
  : path.join(app.getPath('userData'), 'workspace')

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload)
}

async function bootBridge() {
  await fs.mkdir(HOME, { recursive: true })
  bridge = createBridge({
    cwd: HOME,
    onLog: (entry) => send('peel:log', entry),
    onStage: (entry) => send('peel:stage', entry),
  })

  ipcMain.handle('peel:invoke', async (_event, action, params) => {
    if (!bridge) throw new Error('bridge 未就绪')
    return bridge.invoke(action, params)
  })

  ipcMain.handle('peel:openPath', async (_event, target) => {
    if (typeof target !== 'string') throw new Error('路径无效')
    // 只允许打开数据目录内的路径，避免渲染进程被注入后打开任意文件
    const resolved = path.resolve(target)
    const dataDir = path.resolve(bridge.dataDir)
    const homeDir = path.resolve(HOME)
    if (!resolved.startsWith(dataDir) && !resolved.startsWith(homeDir)) {
      throw new Error('只允许打开工作目录内的路径')
    }
    return shell.openPath(resolved)
  })

  ipcMain.handle('peel:pickFile', async (_event, filters) => {
    const result = await dialog.showOpenDialog(win, {
      properties: ['openFile'],
      filters: Array.isArray(filters) ? filters : [{ name: '所有文件', extensions: ['*'] }],
    })
    return result.canceled ? '' : result.filePaths[0] || ''
  })

  // 批量目标导入用：只读文本类文件，限 2 MB，路径由用户在文件选择框里亲自指定
  const TEXT_EXT = new Set(['.txt', '.csv', '.list', '.lst', '.md', '.log'])
  ipcMain.handle('peel:readTextFile', async (_event, target) => {
    if (typeof target !== 'string' || !target) throw new Error('路径无效')
    const resolved = path.resolve(target)
    const ext = path.extname(resolved).toLowerCase()
    if (!TEXT_EXT.has(ext)) throw new Error(`只支持文本文件：${[...TEXT_EXT].join(' ')}`)
    const stat = await fs.stat(resolved)
    if (stat.size > 2 * 1024 * 1024) throw new Error('文件超过 2 MB，分批导入')
    const text = await fs.readFile(resolved, 'utf8')
    return { ok: true, path: resolved, size: stat.size, text }
  })

  ipcMain.handle('peel:info', () => ({
    home: HOME,
    dataDir: bridge.dataDir,
    version: app.getVersion(),
    platform: process.platform,
    electron: process.versions.electron,
    node: process.versions.node,
  }))
}

function createWindow() {
  win = new BrowserWindow({
    width: 1460,
    height: 940,
    minWidth: 1120,
    minHeight: 700,
    backgroundColor: '#0d1117',
    title: 'Peel Console',
    icon: path.join(__dirname, 'build', 'icon.ico'),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      spellcheck: false,
    },
  })

  win.once('ready-to-show', () => win.show())
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'))

  // 外链一律交给系统浏览器，不在应用内开新窗
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url)
    return { action: 'deny' }
  })

  // 阻止渲染进程被导航到外部页面
  win.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) event.preventDefault()
  })

  win.webContents.on('before-input-event', (event, input) => {
    if (input.key === 'F12' || (input.control && input.shift && input.key.toLowerCase() === 'i')) {
      win.webContents.toggleDevTools()
      event.preventDefault()
    }
  })

  win.on('closed', () => {
    win = null
  })
}

/**
 * 自检模式：PEEL_SMOKE=1 时，窗口加载完就跑一次 IPC + DOM 检查并退出。
 * 用于打包后验证（CI 或命令行），不需要人眼看窗口。
 */
async function runSmoke() {
  if (win.webContents.isLoading()) {
    await new Promise((resolve) => win.webContents.once('did-finish-load', resolve))
  }
  // 给前端首次渲染和首轮 invoke 留一点时间
  await new Promise((resolve) => setTimeout(resolve, 800))
  try {
    const probe = await win.webContents.executeJavaScript(`(() => ({
      hasBridge: !!window.peel,
      title: document.title,
      navItems: document.querySelectorAll('.nav-item').length,
      views: document.querySelectorAll('section.view').length,
      bodyLen: document.body.innerHTML.length,
    }))()`)
    const hello = await bridge.invoke('hello')
    const status = await bridge.invoke('status')
    console.log(
      'SMOKE ' +
        JSON.stringify({
          probe,
          hello: { ok: hello.ok, version: hello.data?.version, checks: hello.data?.checks?.length ?? 0 },
          status: { ok: status.ok, mode: status.data?.scope?.mode ?? null },
        }),
    )
    // PEEL_SHOT=<绝对路径> 时顺便存一张界面截图，便于文档配图和验收留痕
    if (process.env.PEEL_SHOT) {
      // PEEL_BATCH=a,b,c：在评估页填好批量目标并真跑一次，跑完再截图
      if (process.env.PEEL_BATCH) {
        const targets = process.env.PEEL_BATCH.split(',').map((s) => s.trim()).filter(Boolean)
        await win.webContents.executeJavaScript(`(() => {
          document.querySelector('.nav-item[data-view="assess"]')?.click()
          const box = document.querySelector('#batchInput')
          if (box) box.value = ${JSON.stringify(targets.join('\n'))}
          document.querySelector('#btnBatchRun')?.click()
        })()`)
        // 轮询到批量按钮恢复（最多等 3 分钟）
        for (let i = 0; i < 180; i += 1) {
          const busy = await win.webContents.executeJavaScript(
            `document.querySelector('#btnBatchRun')?.disabled === true`,
          )
          if (!busy) break
          await new Promise((resolve) => setTimeout(resolve, 1000))
        }
        await new Promise((resolve) => setTimeout(resolve, 800))
      }
      // PEEL_VIEW=findings 之类可指定截图前切换到哪个视图
      if (process.env.PEEL_VIEW) {
        await win.webContents.executeJavaScript(
          `document.querySelector('.nav-item[data-view="${process.env.PEEL_VIEW}"]')?.click()`,
        )
        await new Promise((resolve) => setTimeout(resolve, 700))
      }
      const image = await win.webContents.capturePage()
      await fs.writeFile(path.resolve(process.env.PEEL_SHOT), image.toPNG())
      console.log('SHOT ' + path.resolve(process.env.PEEL_SHOT))
    }
  } catch (error) {
    console.log('SMOKE_FAIL ' + JSON.stringify({ error: String(error?.message || error) }))
  }
  setTimeout(() => process.exit(0), 200)
}

app.whenReady().then(async () => {
  Menu.setApplicationMenu(null)
  createWindow()
  await bootBridge().catch((error) => {
    dialog.showErrorBox('启动失败', String(error?.message || error))
  })

  if (process.env.PEEL_SMOKE === '1') await runSmoke()

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
})

app.on('window-all-closed', () => {
  app.quit()
})

app.on('before-quit', async (event) => {
  if (bridge) {
    event.preventDefault()
    const b = bridge
    bridge = null
    await b.dispose().catch(() => {})
    app.quit()
  }
})