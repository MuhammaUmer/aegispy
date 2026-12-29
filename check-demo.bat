@echo off
setlocal
cd /d %~dp0
echo AegisPy demo preflight check
if exist .venv goto runcheck
echo Pehle start.bat ek dafa chalao taake setup ho jaye
pause
goto end
:runcheck
set PYTHONPATH=%~dp0src
.venv\Scripts\python check_demo.py
pause
:end
endlocal
