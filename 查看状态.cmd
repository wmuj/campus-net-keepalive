@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
echo 正在读取配置、守护、凭据和外网连通状态…
echo(
call "%~dp0设置校园网自动重连.cmd" --check
set "ck_result=%errorlevel%"
echo(
echo online 表示外网是否连通，worker_running 表示后台守护是否运行。
echo credentials 显示凭据可用性，log_path 为日志文件路径。
pause
exit /b %ck_result%
