@echo off
setlocal
cd /d "%~dp0.."
"D:\python\python.exe" -B -X utf8 -m tools.start_myhero_319 %*
if not errorlevel 1 exit /b 0
echo 3.19 startup failed.
if "%~1"=="" pause
exit /b 1
