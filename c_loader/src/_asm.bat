@echo off
REM Reassemble both native guard stubs and regenerate the Rust byte arrays.
REM Run extract_guard_x64.py + extract_guard.py afterwards (or let this do it).
cd /d "C:\Users\jkene\Dropbox\sorainnosia.com\rust\pdfmaker\exe_obfuscator\c_loader\src"
set "BIN=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.44.35207\bin\HostX64"
"%BIN%\x64\ml64.exe" /c /Fo native_guard_x64.obj native_guard_x64.asm || exit /b 1
"%BIN%\x86\ml.exe" /c /Fo native_guard_x86.obj native_guard_x86.asm || exit /b 1
python ..\extract_guard_x64.py || exit /b 1
python ..\extract_guard.py || exit /b 1
echo GUARDS REBUILT OK
