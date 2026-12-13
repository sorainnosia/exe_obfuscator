@echo off
REM Build the PZ1 loader exes from pure C with MSVC, statically linked (/MT).
REM Outputs (same names the Rust build produced, so exe_obfuscator's include_bytes!
REM picks them up without source changes):
REM   assets\pz1_loader.exe        x64 console
REM   assets\pz1_loader_gui.exe    x64 GUI subsystem
REM   assets\pz1_loader_x86.exe    x86 console
REM   assets\pz1_loader_x86_gui.exe x86 GUI subsystem
REM   assets\pz1_bundle_loader.exe x64 console bundle extractor
REM The compressed outputs need NO runtime: no Rust, no VC++ redist (static CRT).
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "VSVC=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%VSVC%" (
  echo [build] vcvarsall not found at %VSVC% - edit the path in build.bat
  exit /b 1
)

call :build_arch x64 || exit /b 1
call :build_arch x86 || exit /b 1
echo [build] all C loaders built into assets\
exit /b 0

:build_arch
set ARCH=%1
echo [build] === %ARCH% ===
call "%VSVC%" %ARCH% >nul || exit /b 1

set "OBJ=obj\%ARCH%"
if exist %OBJ% rmdir /s /q %OBJ%
mkdir %OBJ%

set "CFLAGS=/nologo /MT /O2 /GS- /Gd /W1 /wd4267 /wd4244 /D_CRT_SECURE_NO_WARNINGS /c"
set "BROTLI_DEF=/DBROTLI_STATIC"
set "BROTLI_INC=/Ivendor\brotli\include /Ivendor\brotli"
set "LZMA_DEF=/DHAVE_CONFIG_H /DLZMA_API_STATIC"
set "LZMA_INC=/Ivendor\liblzma /Ivendor\liblzma\liblzma\api /Ivendor\liblzma\liblzma\common /Ivendor\liblzma\liblzma\lzma /Ivendor\liblzma\liblzma\lz /Ivendor\liblzma\liblzma\check /Ivendor\liblzma\liblzma\simple /Ivendor\liblzma\liblzma\delta /Ivendor\liblzma\liblzma\rangecoder /Ivendor\liblzma\tuklib"

REM --- vendor objects (compiled once per arch) ---
set VOBJ=
for %%f in (vendor\brotli\common\constants.c vendor\brotli\common\context.c vendor\brotli\common\dictionary.c vendor\brotli\common\platform.c vendor\brotli\common\transform.c vendor\brotli\common\shared_dictionary.c vendor\brotli\dec\bit_reader.c vendor\brotli\dec\decode.c vendor\brotli\dec\huffman.c vendor\brotli\dec\state.c) do (
  set "OBJFILE=%OBJ%\brotli_%%~nxf.obj"
  cl %CFLAGS% %BROTLI_DEF% %BROTLI_INC% "%%f" /Fo"!OBJFILE!" >nul || (echo [build] FAILED: %%f & exit /b 1)
  set VOBJ=!VOBJ! "!OBJFILE!"
)
for /d %%d in (common lzma lz check delta rangecoder simple) do (
  for %%f in (vendor\liblzma\liblzma\%%d\*.c) do (
    set "OBJFILE=%OBJ%\lzma_%%~nxf.obj"
    cl %CFLAGS% %LZMA_DEF% %LZMA_INC% "%%f" /Fo"!OBJFILE!" >nul || (echo [build] FAILED: %%f & exit /b 1)
    set VOBJ=!VOBJ! "!OBJFILE!"
  )
)
for %%f in (vendor\liblzma\tuklib\tuklib_cpucores.c vendor\liblzma\tuklib\tuklib_physmem.c src\pz1_codecs.c) do (
  set "OBJFILE=%OBJ%\%%~nxf.obj"
  cl %CFLAGS% %LZMA_DEF% %LZMA_INC% %BROTLI_INC% "%%f" /Fo"!OBJFILE!" >nul || (echo [build] FAILED: %%f & exit /b 1)
  set VOBJ=!VOBJ! "!OBJFILE!"
)

REM --- loaders ---
if /i "%ARCH%"=="x64" (
  set LOUT=pz1_loader
  set BOUT=pz1_bundle_loader
) else (
  set LOUT=pz1_loader_x86
  set BOUT=pz1_bundle_loader_x86_unused
)
set "LINC=/Isrc %BROTLI_INC% %LZMA_INC%"

cl %CFLAGS% %LINC% src\pz1_loader.c /Fo"%OBJ%\loader_c.obj" >nul || (echo [build] FAILED: pz1_loader.c & exit /b 1)
link /nologo /SUBSYSTEM:CONSOLE /OUT:..\assets\%LOUT%.exe "%OBJ%\loader_c.obj" %VOBJ% || (echo [build] LINK FAILED: %LOUT% & exit /b 1)

cl %CFLAGS% /DPZ1_GUI %LINC% src\pz1_loader.c /Fo"%OBJ%\loader_gui.obj" >nul || (echo [build] FAILED: pz1_loader.c gui & exit /b 1)
if /i "%ARCH%"=="x64" (set GOUT=pz1_loader_gui) else (set GOUT=pz1_loader_x86_gui)
link /nologo /SUBSYSTEM:WINDOWS /ENTRY:mainCRTStartup /OUT:..\assets\%GOUT%.exe "%OBJ%\loader_gui.obj" %VOBJ% >nul || (echo [build] LINK FAILED: %GOUT% & exit /b 1)

if /i "%ARCH%"=="x64" (
  cl %CFLAGS% %LINC% src\pz1_bundle.c /Fo"%OBJ%\bundle_c.obj" >nul || (echo [build] FAILED: pz1_bundle.c & exit /b 1)
  link /nologo /SUBSYSTEM:CONSOLE /OUT:..\assets\pz1_bundle_loader.exe "%OBJ%\bundle_c.obj" %VOBJ% >nul || (echo [build] LINK FAILED: bundle & exit /b 1)
)
exit /b 0
