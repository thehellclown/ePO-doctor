@echo off
setlocal
set "PYTHONPATH=%~dp0"
py -3 -m epodoctor %*
