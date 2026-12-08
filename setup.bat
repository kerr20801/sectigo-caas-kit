@echo off
rem ACME 憑證一鍵設定精靈（雙擊或於命令列執行）
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
python "%~dp0setup-wizard.py" %*
if errorlevel 1 pause