@echo off
setlocal EnableDelayedExpansion
title Project ASCENSION
cd /d "%~dp0"

rem ---------------------------------------------------------------------------
rem  Project ASCENSION - one-click start (Windows).
rem  Needs nothing pre-installed except Windows 10/11 (curl and tar ship with it).
rem  Everything is downloaded into this folder (.runtime and models); delete them
rem  to uninstall. First run needs internet and downloads about 14 GB.
rem
rem  AIR-GAPPED MACHINES: if an "offline-bundle" folder sits next to this file,
rem  nothing is downloaded and no network is used. Build the bundle once on a
rem  connected machine with:  Start.bat --prepare-offline
rem
rem  Options are passed through, e.g.:  Start.bat --backend cpu --ctx 8192
rem ---------------------------------------------------------------------------

set "RT=%~dp0.runtime"
set "BUNDLE=%~dp0offline-bundle"
set "UV_VERSION=0.13.9"
set "UV_CACHE_DIR=%RT%\uv-cache"
set "UV_PYTHON_INSTALL_DIR=%RT%\python"
set "UV_PYTHON_PREFERENCE=only-managed"
set "UV_SYSTEM_CERTS=1"

rem Enterprise CA bundle, same convention as boot_ascension.bat
if exist "%USERPROFILE%\Downloads\Combined_pem.pem" (
    set "SSL_CERT_FILE=%USERPROFILE%\Downloads\Combined_pem.pem"
    set "REQUESTS_CA_BUNDLE=%USERPROFILE%\Downloads\Combined_pem.pem"
)

rem Offline bundle present: uv may only read the bundled Python archive (file:// mirror), never the network.
rem --prepare-offline needs the network, so it is exempt.
set "WANT_ONLINE="
for %%A in (%*) do if /i "%%~A"=="--prepare-offline" set "WANT_ONLINE=1"
if defined WANT_ONLINE goto after_bundle
if not exist "%BUNDLE%\manifest.json" goto after_bundle
echo [offline] Using offline-bundle. No network will be used.
set "UV_OFFLINE=1"
set "BP=!BUNDLE:\=/!"
set "BP=!BP: =%%20!"
set "UV_PYTHON_INSTALL_MIRROR=file:///!BP!/python"
:after_bundle

if exist "%RT%\uv\uv.exe" goto have_uv

set "ARCH=%PROCESSOR_ARCHITECTURE%"
if defined PROCESSOR_ARCHITEW6432 set "ARCH=%PROCESSOR_ARCHITEW6432%"
if /i "%ARCH%"=="ARM64" goto arch_arm
set "UV_ZIP=uv-x86_64-pc-windows-msvc.zip"
set "UV_SHA=edd61f7f5728a56cc62455386661860bdfc7bab65872f39b0c25bdcc1d8e1beb"
goto arch_done
:arch_arm
set "UV_ZIP=uv-aarch64-pc-windows-msvc.zip"
set "UV_SHA=72eed595983a4d7d22d79f21065b0f4479cc7e5c7a89104bb410c8f47559a878"
:arch_done

if not exist "%RT%\dl" mkdir "%RT%\dl"
if defined UV_OFFLINE goto copy_uv

echo [setup] Downloading uv %UV_VERSION%, a small Python manager of about 15 MB...
curl.exe -fsSL --retry 3 -o "%RT%\dl\%UV_ZIP%" "https://github.com/astral-sh/uv/releases/download/%UV_VERSION%/%UV_ZIP%"
if errorlevel 1 (
    echo [ERROR] Could not download uv. Check your internet connection or proxy, then run Start.bat again.
    pause
    exit /b 1
)
goto verify_uv

:copy_uv
if not exist "%BUNDLE%\uv\%UV_ZIP%" (
    echo [ERROR] The offline bundle has no uv for this CPU type ^(%UV_ZIP%^). Rebuild it on a matching connected machine.
    pause
    exit /b 1
)
echo [setup] Using uv from the offline bundle...
copy /y "%BUNDLE%\uv\%UV_ZIP%" "%RT%\dl\%UV_ZIP%" >nul

:verify_uv
set "GOT="
for /f "skip=1 tokens=*" %%H in ('certutil -hashfile "%RT%\dl\%UV_ZIP%" SHA256') do (
    if not defined GOT set "GOT=%%H"
)
set "GOT=!GOT: =!"
if /i not "!GOT!"=="%UV_SHA%" (
    echo [ERROR] Checksum mismatch for the uv archive. Expected %UV_SHA% but got !GOT!.
    del "%RT%\dl\%UV_ZIP%" >nul 2>&1
    pause
    exit /b 1
)

if not exist "%RT%\uv" mkdir "%RT%\uv"
tar.exe -xf "%RT%\dl\%UV_ZIP%" -C "%RT%\uv"
if not exist "%RT%\uv\uv.exe" (
    echo [ERROR] uv.exe was not found after extracting the archive.
    pause
    exit /b 1
)
rmdir /s /q "%RT%\dl" >nul 2>&1

:have_uv
if not defined UV_OFFLINE goto run_app
rem uv run will not fetch Python while offline, so install it from the bundle explicitly (no shims in the user profile).
"%RT%\uv\uv.exe" python install --no-bin 3.12
if errorlevel 1 (
    echo [ERROR] Could not install Python from the offline bundle. Rebuild the bundle on a matching connected machine.
    pause
    exit /b 1
)
:run_app
"%RT%\uv\uv.exe" run --no-project --python 3.12 "%~dp0scripts\launcher.py" %*
set "RC=%errorlevel%"
if not "%RC%"=="0" (
    echo.
    echo ASCENSION stopped with an error ^(exit code %RC%^). See the messages above.
    pause
)
exit /b %RC%
