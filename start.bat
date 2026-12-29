@echo off
setlocal
cd /d %~dp0
echo AegisPy demo system - local Python core
echo Checking Python
py -3 --version
if errorlevel 1 goto nopython
if exist .venv goto deps
echo Creating virtual environment first time only
py -3 -m venv .venv
if errorlevel 1 goto fail
:deps
.venv\Scripts\python -c "import cryptography, pydantic"
if not errorlevel 1 goto ready
echo Installing cryptography and pydantic first time only
.venv\Scripts\python -m pip install cryptography pydantic
if errorlevel 1 goto fail
:ready
set PYTHONPATH=%~dp0src
echo Starting AegisPy and waiting until it is ready
echo Browser khud khulega jab server ready hoga
echo Band karne ke liye is window mein Ctrl+C dabao
.venv\Scripts\python launch.py
if errorlevel 1 goto fail
goto end
:nopython
echo Python 3.11 ya newer chahiye. python.org se install karke start.bat dobara chalao.
pause
goto end
:fail
echo Kuch fail hua. Upar wala error parho.
echo Phir check-demo.bat chalao, wo bata dega masla kahan hai.
pause
:end
endlocal
