@echo off
chcp 65001 >nul
rem 用演示数据目录启动 Peel Console：能直接看到刚才那次评估的 21 条发现。
rem 靶场需要另起：在项目根执行 node demo-lab\start-fixture.mjs

set "PEEL_HOME=%~dp0"

if exist "%LOCALAPPDATA%\Programs\Peel Console\Peel Console.exe" (
  start "" "%LOCALAPPDATA%\Programs\Peel Console\Peel Console.exe"
  exit /b 0
)

if exist "%~dp0..\release\win-unpacked\Peel Console.exe" (
  start "" "%~dp0..\release\win-unpacked\Peel Console.exe"
  exit /b 0
)

echo 没找到 Peel Console。先双击 release\PeelConsole-Setup-4.2.0-x64.exe 安装，或运行 npm run dist。
pause