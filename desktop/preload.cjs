/**
 * preload（CJS）
 *
 * 渲染进程拿到的只有这四个方法，没有 require、没有 fs、没有 process。
 * 用 CJS 而不是 ESM，是为了不必开 sandbox:false 到极致、也避免 .mjs preload 的加载限制。
 */
const { contextBridge, ipcRenderer } = require('electron')

const listeners = new Map()

function on(channel, cb) {
  const handler = (_event, payload) => cb(payload)
  ipcRenderer.on(channel, handler)
  const off = () => ipcRenderer.off(channel, handler)
  listeners.set(cb, off)
  return off
}

contextBridge.exposeInMainWorld('peel', {
  isDesktop: true,
  platform: process.platform,
  invoke: (action, params) => ipcRenderer.invoke('peel:invoke', action, params),
  info: () => ipcRenderer.invoke('peel:info'),
  openPath: (p) => ipcRenderer.invoke('peel:openPath', p),
  pickFile: (filters) => ipcRenderer.invoke('peel:pickFile', filters),
  readTextFile: (p) => ipcRenderer.invoke('peel:readTextFile', p),
  onLog: (cb) => on('peel:log', cb),
  onStage: (cb) => on('peel:stage', cb),
})

window.addEventListener('unload', () => {
  for (const off of listeners.values()) {
    try {
      off()
    } catch {
      /* ignore */
    }
  }
  listeners.clear()
})