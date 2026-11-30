@echo off
setlocal
set "NINJA_EXE=C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja\ninja.exe"
if exist "%NINJA_EXE%" (
    cmake -S "%~dp0." -B "%~dp0build" -G "Ninja" -DCMAKE_MAKE_PROGRAM="%NINJA_EXE%" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="C:/gcc/bin/g++.exe"
) else (
    cmake -S "%~dp0." -B "%~dp0build" -DCMAKE_BUILD_TYPE=Release
)
if errorlevel 1 exit /b 1
cmake --build "%~dp0build" -j 8
if errorlevel 1 exit /b 1
ctest --test-dir "%~dp0build" --output-on-failure
if errorlevel 1 exit /b 1
if not exist "%~dp0release" mkdir "%~dp0release"
copy /Y "%~dp0build\OSINT-Search.exe" "%~dp0release\OSINT-Search.exe" >nul
echo.
echo [OK] Build succeeded! Standalone executable: %~dp0release\OSINT-Search.exe
