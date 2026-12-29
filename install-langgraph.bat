@echo off
setlocal
cd /d %~dp0
echo LangGraph optional hai. Core demo is ke baghair pura chalta hai.
echo Ye sirf demo se pehle chalao, demo ke darmiyan kabhi nahi.
if exist .venv goto install
echo Pehle start.bat ek dafa chalao taake setup ho jaye
pause
goto end
:install
.venv\Scripts\python -m pip install langgraph
if errorlevel 1 goto fail
echo LangGraph install ho gaya. Ab Test Lab wala button chalega.
pause
goto end
:fail
echo LangGraph install fail hua. Koi masla nahi, core demo phir bhi chalega.
pause
:end
endlocal
