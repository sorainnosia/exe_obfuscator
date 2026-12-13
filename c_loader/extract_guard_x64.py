# Extract native_guard_x64.obj -> src/native_guard_x64_gen.rs
# (GUARD_X64_CODE + stub offsets). Run after assembling with:
#   ml64 /c /Fo native_guard_x64.obj native_guard_x64.asm
# (see _asm.bat in c_loader/src). x86 counterpart: extract_guard.py.
import struct

ROOT = r"C:\Users\jkene\Dropbox\sorainnosia.com\rust\pdfmaker\exe_obfuscator"

d = open(ROOT + r"\c_loader\src\native_guard_x64.obj", "rb").read()
mach, nsec, _, symptr, nsyms, opthdr, _ = struct.unpack_from("<HHIIIHH", d, 0)
assert mach == 0x8664, hex(mach)
secbase = 20 + opthdr
text = None
for i in range(nsec):
    o = secbase + i * 40
    name = d[o:o + 8].rstrip(b"\0").decode()
    if name.startswith(".text"):
        size = struct.unpack_from("<I", d, o + 16)[0]
        rawptr = struct.unpack_from("<I", d, o + 20)[0]
        nreloc = struct.unpack_from("<H", d, o + 34)[0]
        assert nreloc == 0, "relocations present"
        text = d[rawptr:rawptr + size]
assert text, "no .text"

strtab = symptr + nsyms * 18
def symname(o):
    a, b = struct.unpack_from("<II", d, o)
    if a == 0:
        so = strtab + b
        e = d.index(b"\0", so)
        return d[so:e].decode()
    return d[o:o + 8].rstrip(b"\0").decode()

want = {"vm64": "VM64_OFF", "szVmSvc": "SZVMSVC64_OFF", "szVmFile": "SZVMFILE64_OFF",
        "szVmProc": "SZVMPROC64_OFF", "adbg64x": "ADBG64X_OFF",
        "szDbgWnd": "SZDBGWND64_OFF", "szDbgWnd2": "SZDBGWND64B_OFF",
        "szDbgProc": "SZDBGPROC64_OFF", "szFrida": "SZFRIDA64_OFF", "trial64": "TRIAL64_OFF"}
i, offs = 0, {}
while i < nsyms:
    o = symptr + i * 18
    nm = symname(o)
    val, secno = struct.unpack_from("<Ih", d, o + 8)
    if nm in want:
        offs[want[nm]] = val
    aux = d[o + 17]
    i += 1 + aux
assert len(offs) == len(want), offs

arr = "pub const GUARD_X64_CODE: &[u8] = &[\n"
for j in range(0, len(text), 16):
    arr += "    " + " ".join("0x%02X," % b for b in text[j:j + 16]) + "\n"
arr += "];\n"
for k in ["VM64_OFF", "SZVMSVC64_OFF", "SZVMFILE64_OFF", "SZVMPROC64_OFF",
          "ADBG64X_OFF", "SZDBGWND64_OFF", "SZDBGWND64B_OFF", "SZDBGPROC64_OFF",
          "SZFRIDA64_OFF", "TRIAL64_OFF"]:
    arr += "const %s: usize = 0x%x;\n" % (k, offs[k])

open(ROOT + r"\src\native_guard_x64_gen.rs", "w", encoding="utf-8", newline="\n").write(arr)
print("native_guard_x64_gen.rs:", len(text), "code bytes,", len(offs), "symbols")
