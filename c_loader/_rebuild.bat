@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat" x64
cd /d "C:\Users\jkene\Dropbox\sorainnosia.com\rust\pdfmaker\exe_obfuscator\c_loader"
call build.bat
