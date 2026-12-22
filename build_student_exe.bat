@echo off
REM Builds the Student Portal desktop app into dist\StudentPortal.exe
REM The .exe holds NO data: it connects to your Student Server at
REM runtime, so admin-side changes never require a rebuild.
REM The .exe icon comes from icon.ico in this folder (replace it to rebrand).
cd /d "%~dp0"
pip install -r requirements.txt -r requirements-desktop.txt
set "ICON_OPT="
if exist "icon.ico" (set "ICON_OPT=--icon icon.ico") else (echo NOTE: icon.ico not found - building with the default icon.)
pyinstaller --onefile --noconsole --name StudentPortal %ICON_OPT% --collect-all pythonnet --collect-all clr_loader student_app.py
echo.
echo Done. Your app is in the "dist" folder: dist\StudentPortal.exe
pause
