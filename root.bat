@echo off
rem Double-click runner for WysseTemp. Extra args are passed through, e.g.:
rem   root.bat --attempts 3
rem   root.bat --no-reboot
py -3 "%~dp0wyssetemp.py" %*
echo.
pause
