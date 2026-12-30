@echo off
set "FT=%~dp0installer\faster_ticks.ps1"
if not exist "%FT%" (
  echo Please extract the whole ZIP first, then run uninstall.bat again.
) else (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([Management.Automation.WildcardPattern]::Escape($env:FT)) -Action Uninstall"
)
pause
