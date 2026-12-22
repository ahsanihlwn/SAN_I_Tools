@echo off
setlocal
python "%~dp0san_tools.py" %*
exit /b %ERRORLEVEL%
