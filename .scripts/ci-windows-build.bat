@echo off
rem SPDX-FileCopyrightText: 2022 Alex <alex@staticlibs.net>
rem SPDX-License-Identifier: LGPL-3.0-only

@echo on

set BAD_SLASH_SCRIPT_DIR=%~dp0
set SCRIPT_DIR=%BAD_SLASH_SCRIPT_DIR:\=/%
set NAXSI_DIR=%SCRIPT_DIR%..
set NW_DIR=%NAXSI_DIR%/../nginx-windows

set NGINX_VERSION=%1

pushd .. || exit /b 1
git clone --branch 1.22.1-1 https://github.com/noproxy-http/nginx-windows.git || exit /b 1
popd || exit /b 1

pushd "%NW_DIR%" || exit /b 1
git submodule update --init || exit /b 1
popd || exit /b 1

pushd "%NW_DIR%/sources/nginx" || exit /b 1
git checkout release-%NGINX_VERSION% || exit /b 1
popd || exit /b 1

robocopy %NAXSI_DIR%/naxsi_src %NW_DIR%/modules/naxsi_src /e /nfl /ndl /njh /njs /nc /ns /np

rem Locate the latest Visual Studio installation with the C++ toolchain
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
rem NOTE: no parenthesized blocks below: the "(x86)" in the paths would close them early
if not exist "%VSWHERE%" goto :no_vswhere
set VS_DIR=
for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS_DIR=%%i"
if not defined VS_DIR goto :no_vs
set "VCVARS=%VS_DIR%\VC\Auxiliary\Build\vcvars64.bat"
set "VCVARS=%VCVARS:\=/%"

pushd "%NW_DIR%" || exit /b 1
scripts\build.bat "%VCVARS%" nossl
popd || exit /b 1
exit /b 0

:no_vswhere
echo ERROR: vswhere.exe not found: "%VSWHERE%"
exit /b 1

:no_vs
echo ERROR: Visual Studio installation with C++ tools not found
exit /b 1
