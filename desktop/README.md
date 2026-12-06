# Peel Console — 图形操作台

把 `dsh-peel` 的扫描 / 探针 / 报告能力包成两个可直接运行的控制台，**共用同一套前端和桥接层**：

| 模式 | 启动方式 | 依赖 | 适用 |
| --- | --- | --- | --- |
| 桌面模式 | `npm run desktop` 或安装后的 `Peel Console.exe` | Electron | 日常使用，正式交付 |
| Web 模式 | `npm run desktop:web` | 只要 Node ≥ 18 | Electron 装不上、或远程转发 |

两种模式功能完全一致：都调用 `desktop/bridge.mjs`，都渲染 `desktop/renderer/`，接口签名一模一样。

---

## 1. 安装

```powershell
cd "<项目目录>"
npm install
```

国内网络建议先设镜像，否则 Electron 二进制（约 100 MB）容易卡住：

```powershell
$env:ELECTRON_MIRROR = "https://npmmirror.com/mirrors/electron/"
$env:ELECTRON_BUILDER_BINARIES_MIRROR = "https://npmmirror.com/mirrors/electron-builder-binaries/"
npm install
```

`lib/` 目录零外部依赖，所以运行时不需要装任何业务依赖，`dependencies` 为空是正常的。

---

## 2. 启动

### 桌面模式

```powershell
npm run desktop
```

会弹出 `Peel Console` 窗口。

### Web 模式

```powershell
npm run desktop:web
```

终端会打印一行带 token 的地址，例如：

```
控制台    http://127.0.0.1:38123/?token=f7f4c2067cf27916882714cb47a33348cd98
```

**必须用带 `?token=` 的完整链接打开**。不带 token 打开会显示"缺少访问 token"提示，这是设计行为，不是 bug。

---

## 3. 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PEEL_HOME` | 桌面模式：`%APPDATA%\Peel Console\workspace`<br>Web 模式：项目根 | 数据目录，`peel.scope.json`、`findings.jsonl`、`audit.log`、报告都写在这里 |
| `PEEL_UI_PORT` | `0`（随机空闲端口） | 仅 Web 模式。固定端口便于远程转发，但同一端口只能起一个实例 |
| `PEEL_NO_OPEN` | 未设置 | 仅 Web 模式。设为 `1` 时不自动打开浏览器 |

在 Web 模式下想换一个项目目录做评估：

```powershell
$env:PEEL_HOME = "D:\audit\client-a"
npm run desktop:web
```

---

## 4. 界面能做什么

左侧导航 10 项（9 个功能视图 + 关于），全部走 bridge 的同一批 action：

- **概览** — 版本、检查项数量、作用域状态、请求计数、最近告警
- **作用域** — 创建 / 编辑 `peel.scope.json`，设置目标主机、排除项、限额、授权依据。**没有合法作用域时，所有探测请求都会被 guard 拒绝**
- **评估** — 按 quick / standard / deep 档跑完整流程，实时看阶段进度。目标框只写域名即可，没写协议时自动补 `https://`；`localhost:8080` 这类本地地址会自动用 `http://`
- **批量目标** — 评估页底部，每行一个目标，或「从 TXT 导入」选中文本文件。逐个串行执行，超出授权清单的目标标「跳过」且**一个请求都不发**，结果汇总成一张表
- **探针** — 单独跑 39 项检查中的任意一项
- **发现** — 漏洞列表，可标记 `open / confirmed / false-positive / fixed / accepted`，点开看详情
- **加固** — 按 code / gateway / infra / process 四层给出修复清单
- **攻击链** — 把发现映射到 7 阶段 kill chain，看攻击者视角的推进路径
- **IOC** — 导出域名 / IP / URL / 哈希，支持 text 和 csv
- **报告** — 预览 markdown，然后落盘成 md / json / html

底部是实时日志面板（SSE 或 IPC 推送），来源是 `lib/logger` 的同一路日志。

### 目标怎么填

不必敲完整 URL，规则固定三条：

| 你写的 | 实际会请求 |
| --- | --- |
| `example.com` | `https://example.com` |
| `example.com:8443` | `https://example.com:8443` |
| `localhost:8080` / `127.0.0.1:3000` | `http://localhost:8080` / `http://127.0.0.1:3000` |

只有本地回环地址带非 443 端口时才猜 `http`，公网域名一律 `https`——猜错协议会让整轮探测打到错误端口上，宁可让用户显式写 `http://`。

批量输入框同样适用这套规则，另外还认这些写法：

- `#` 开头视为注释，整行忽略
- `1. example.com` / `- example.com` 前面的序号和短横会自动去掉
- 空行忽略，重复目标自动去重
- 单次上限 200 个目标，超出会提示分批

### 批量的执行方式

串行，不并发。三个原因：同一账本并发写会互相打断；并发打多个目标对客户站点不友好；出错时能准确定位是哪个目标。

每个目标先过 `guard.assert`，不在清单里的直接记「跳过」，**不会发出任何请求**。所以把一堆子域丢进去时，清单外的部分只是列表里多一行黄色字，不会变成一次未授权扫描。

批量跑完的结果在会话内可见，发现会累积到同一个数据目录，报告页导出的是全部目标的合集。

---

## 5. 打包成 exe

```powershell
npm run dist
```

产出在 `release/`：

| 文件 | 说明 |
| --- | --- |
| `PeelConsole-Setup-4.2.0-x64.exe` | NSIS 安装包，约 79 MB。可选安装目录，装完有桌面 + 开始菜单快捷方式，控制面板可卸载 |
| `PeelConsole-4.2.0-x64.exe` | 便携版单文件，约 78 MB。双击即用，不写注册表 |
| `win-unpacked/` | 未打包目录，调试用 |

安装包支持静默部署：

```powershell
.\PeelConsole-Setup-4.2.0-x64.exe /S /D=C:\Tools\PeelConsole
```

注意 `/D=` 必须是最后一个参数，且路径不加引号。

打包配置在根 `package.json` 的 `build` 字段。两个关键点：

1. **`extraMetadata.main = "desktop/main.mjs"`** — 根 `main` 指向 `index.js`（DSH 插件入口），Electron 不能直接用它。这里只在打包产物内改写 `main`，源码里的插件入口不受影响。
2. **`files` 白名单**只收 `desktop/` 三个文件 + renderer + `lib/**/*` + `package.json`，测试、文档、Python 桥都不进包。

---

## 6. 图标

已内置 `desktop/build/icon.ico`（7 个尺寸：16/24/32/48/64/128/256），同时用于 exe 图标和窗口图标。

换图标：

1. 把原图存成 `desktop/build/icon-src.png`（建议 ≥ 512×512，正方形，透明或深色底）
2. 重新生成 ICO：

```powershell
Add-Type -AssemblyName System.Drawing
$src = [System.Drawing.Image]::FromFile((Resolve-Path "desktop\build\icon-src.png"))
$files = @()
foreach ($s in @(16,24,32,48,64,128,256)) {
  $bmp = New-Object System.Drawing.Bitmap $s, $s
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.InterpolationMode = 'HighQualityBicubic'
  $g.DrawImage($src, 0, 0, $s, $s)
  $g.Dispose()
  $bmp.Save((Resolve-Path "desktop\build").Path + "\icon-$s.png", [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  $files += "desktop\build\icon-$s.png"
}
$src.Dispose()
node desktop\build\make-ico.mjs desktop\build\icon.ico @files
```

3. `npm run dist` 重新打包。

---

## 7. 安全设计

这个工具会发起真实 HTTP 请求，所以它自己不能变成后门。Web 模式的四道闸：

1. 只绑 `127.0.0.1`，不监听外部网卡
2. 启动生成一次性 36 位 token，API 必须带 `x-peel-token` 头或 `?token=`
3. 校验 `Origin`，只放行 `127.0.0.1` / `localhost` / `[::1]`，防 DNS rebinding 和跨站打本机
4. 静态资源 `path.resolve` 后校验前缀，防目录穿越；响应带 CSP 和 `nosniff`

Electron 模式下同一套逻辑换成 IPC，`contextIsolation: true`、`nodeIntegration: false`，preload 只暴露 7 个方法，外链一律丢给系统浏览器而不是在应用内打开。

前端所有来自目标站的动态文本都过 `esc()` 转义——评估别人的站点，不能先被别人的站点 XSS 了自己。

---

## 8. 自检

不想开窗口、只想确认安装是否正常：

```powershell
$env:PEEL_SMOKE = "1"; .\Peel Console.exe
```

输出一行 JSON，看到 `"hasBridge":true` 和 `"checks":39` 就说明 preload 注入、IPC、bridge、lib 加载全部正常：

```
SMOKE {"probe":{"hasBridge":true,"title":"Peel Console","navItems":10,"views":10,"bodyLen":16821},
       "hello":{"ok":true,"version":"4.2.0","checks":39},"status":{"ok":true,"mode":"guard"}}
```

## 9. 故障排查

**窗口白屏**
按 `F12` 开 devtools 看 Console。常见原因是 `desktop/renderer/` 没被一起打包（检查 `build.files` 是否包含 `desktop/renderer/**/*`）。

**`npm run desktop` 报 `Electron failed to install correctly`**
Electron 二进制没下全。删 `node_modules/electron` 后设 `ELECTRON_MIRROR` 重装。

**Web 模式打不开**
确认用的是终端打印的完整地址（含 token）。如果端口被占，`PEEL_UI_PORT` 换一个。

**所有请求都被 guard 拒绝**
到"作用域"页确认目标主机已写入且授权字段完整。这是白帽工具的正常行为，不是故障。

**评估跑到一半不动**
`deep` 档会做更多阶段的主动探测，耗时以分钟计。看底部日志有没有新行；完全静默超过 5 分钟再考虑中断。

**打包报 `Cannot create symbolic link ... libcrypto.dylib`**
electron-builder 下载的 `winCodeSign` 包里带 macOS 符号链接，Windows 非管理员账户无法创建。手动解压一份缓存跳过：

```powershell
$cache = "$env:LOCALAPPDATA\electron-builder\Cache\winCodeSign"
$target = Join-Path $cache "winCodeSign-2.6.0"
New-Item -ItemType Directory -Force -Path $target | Out-Null
& .\node_modules\7zip-bin\win\x64\7za.exe x (Join-Path $cache "*.7z" | Select-Object -First 1) "-o$target" -y "-x!darwin"
```

再跑 `npm run dist` 就不会重新下载解压了。这个目录只需要处理一次。