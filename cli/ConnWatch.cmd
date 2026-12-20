@echo off
rem Starts ConnWatch in an elevated PowerShell window with desktop notifications.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoExit -NoProfile -ExecutionPolicy Bypass -File \"%~dp0ConnWatch.ps1\" -Notify'"
