@echo off
cd /d C:\code\ATHDH

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
"Remove-Item -Path 'HKCU:\Software\Classes\SystemFileAssociations\.docx\shell\ATHDH' -Recurse -ErrorAction SilentlyContinue; ^
Remove-Item -Path 'HKCU:\Software\Classes\SystemFileAssociations\.docm\shell\ATHDH' -Recurse -ErrorAction SilentlyContinue; ^
Remove-Item -Path 'HKCU:\Software\Classes\*\shell\ATHDH' -Recurse -ErrorAction SilentlyContinue; ^
Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue"