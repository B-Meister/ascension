@echo off
title Splunk Detection Builder (Devin Fed)
echo Starting Splunk Detection Builder on http://127.0.0.1:8765 ...
start "" "http://127.0.0.1:8765"
python "%~dp0run_app.py"
pause
