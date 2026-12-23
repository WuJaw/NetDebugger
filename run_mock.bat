@echo off
chcp 65001 >nul
"C:\Users\wuergou\AppData\Local\Programs\Python\Python38\python.exe" "%~dp0mock_devices.py" %*
pause
