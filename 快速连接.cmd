@echo off
cd /d "%~dp0"
py.exe -3.14 -X utf8 -c "import tkinter, yaml" || goto failed
if not exist "bin\mihomo.exe" goto failed
start "" pyw.exe -3.14 -X utf8 "%~dp0panel.pyw" --connect
exit /b
:failed
echo Install Python 3.14 with Tk, then run these commands in this folder:
echo py -3.14 -m pip install -r requirements.txt
echo py -3.14 -X utf8 install_core.py
pause
