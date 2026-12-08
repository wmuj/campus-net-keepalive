@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
call "%~dp0设置校园网自动重连.cmd" --login-now
exit /b %errorlevel%
