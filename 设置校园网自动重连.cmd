@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul
set "ck_script=%~dp0campus_keepalive.py"
set "ck_flag="
set "ck_choices=pyw.exe pythonw.exe py.exe python.exe"
if /i "%~1"=="--login-now" set "ck_flag=--login-now"
if /i "%~1"=="--stop" set "ck_flag=--stop"
if /i "%~1"=="--check" (
    set "ck_flag=--check"
    set "ck_choices=py.exe python.exe pyw.exe pythonw.exe"
)
if not exist "%ck_script%" goto missing_script

for %%I in (%ck_choices%) do (
    for /f "delims=" %%P in ('where.exe $PATH:%%I 2^>nul') do (
        set "ck_candidate=%%P"
        set "ck_kind=%%I"
        call :validate
        if not errorlevel 1 goto launch
    )
)
echo 找不到可运行且带 Tkinter 的 Python 3.8 或更高版本。
echo 请从 python.org 安装 Python，保留 Tcl/Tk 组件并勾选 Add Python to PATH。
goto failed

:missing_script
echo 找不到 campus_keepalive.py。请先解压完整项目，并从同一目录双击脚本。
goto failed

:validate
if /i "%ck_candidate%"=="%LOCALAPPDATA%\Microsoft\WindowsApps\%ck_kind%" exit /b 1
for %%P in ("%ck_candidate%") do if "%%~zP"=="0" exit /b 1
set "ck_launcher_option="
if /i "%ck_kind%"=="pyw.exe" set "ck_launcher_option=-3"
if /i "%ck_kind%"=="py.exe" set "ck_launcher_option=-3"
start "" /b /wait "%ck_candidate%" %ck_launcher_option% -B -c "import sys, tkinter; sys.exit(sys.version_info < (3, 8))" >nul 2>&1
exit /b %errorlevel%

:launch
if /i "%ck_flag%"=="--check" goto console
if /i "%ck_kind%"=="pyw.exe" goto window
if /i "%ck_kind%"=="pythonw.exe" goto window

:console
start "" /b /wait "%ck_candidate%" %ck_launcher_option% "%ck_script%" %ck_flag%
exit /b %errorlevel%

:window
start "" "%ck_candidate%" %ck_launcher_option% "%ck_script%" %ck_flag%
exit /b %errorlevel%

:failed
if /i not "%ck_flag%"=="--check" pause
exit /b 1
