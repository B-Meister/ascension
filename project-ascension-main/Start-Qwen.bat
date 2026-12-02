@echo off
rem  Project ASCENSION - one-click start, Qwen-only (Windows).
rem  Same as Start.bat, but downloads and serves only Qwen2.5 3B Instruct (~2.1 GB) and never
rem  fetches Ternary Bonsai 27B (~7.6 GB). Much faster and lighter, but less capable.
rem  Extra options pass through, e.g.:  Start-Qwen.bat --backend vulkan
call "%~dp0Start.bat" --profile qwen %*
