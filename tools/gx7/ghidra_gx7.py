# Ghidra headless post-script for the original DMC-GX7 (2013) firmware.
# Run on the flat RAM image (tools/gx7/flatten_dump.py) imported as ARM:LE:32:v7, base 0x40000000.
#
#   analyzeHeadless <proj_dir> GX7 \
#       -import full_40000000.bin -processor ARM:LE:32:v7 \
#       -loader BinaryLoader -loader-baseAddr 0x40000000 \
#       -postScript ghidra_gx7.py
#
# It labels the anchors we already know (from capstone/strings analysis in the cloud
# session) and then reports string xrefs to seed SDK discovery (fs_*, acre_tsk callers,
# the card-file readers). Jython (Ghidra's bundled Python 2). All read-only / annotation.
# @category GX7

from ghidra.program.model.symbol import SourceType

fp = getCurrentProgram()
af = currentAddressFactory
def A(x): return toAddr(x)

# ---- 1. known anchors -> labels + bookmarks ----
ANCHORS = {
    0x4059d834: "GX7_UPD_CONTENT_KEY_16B",     # d880dd84cac9604dc92a5d576ef10ec4
    0x4028b2e0: "aes_routine_approx",
    0x40417814: "aes_sbox_copy",
    0x419e3f48: "aes_tables_sbox_invsbox_te0",
    0x41878b63: "cap_xml_v_quality_enable",     # region/video lock gate
    0x419bd700: "cap_xml_setsetting_model",
    0x403c8af4: "card_update_filenames",         # A:\FIRMWARE.BIN / ROMDATA.BIN
    0x403a0a03: "card_GX7_AHX",
    0x4162d623: "card_upd_filename_fmt",         # a:\%s.upd  (program2)
    0x41fa0000: "identity_version_block",
}
for addr, name in ANCHORS.items():
    try:
        createLabel(A(addr), name, True, SourceType.USER_DEFINED)
        createBookmark(A(addr), "GX7", name)
    except Exception as e:
        println("label %08x %s: %s" % (addr, name, e))

# ---- 2. string-xref report: anchor the SDK via assert/path/task strings ----
# These string families are the usual anchors for the functions NOVA needs.
WANT = ["A:\\FIRMWARE.BIN", "A:\\ROMDATA.BIN", "a:\\%s.upd", "AvScaTask",
        ".c\x00", "setsetting", "A:\\GX7.AHX"]

def find_all(needle):
    out = []
    start = fp.getMinAddress()
    b = bytearray(needle)
    while True:
        a = findBytes(start, b"".join([chr(x) for x in b]) if False else bytes(b), 1)
        # findBytes signature differs across versions; fall back to memory search
        break
    return out

println("")
println("=== string xref report (seed SDK discovery) ===")
listing = fp.getListing()
dt = fp.getDataTypeManager()
mem = fp.getMemory()

def search_mem(pattern_bytes):
    hits = []
    addr = mem.findBytes(fp.getMinAddress(), pattern_bytes, None, True, monitor)
    while addr is not None:
        hits.append(addr)
        nxt = addr.add(1)
        addr = mem.findBytes(nxt, pattern_bytes, None, True, monitor)
        if len(hits) > 40:
            break
    return hits

for s in WANT:
    try:
        pat = bytearray(s, "latin-1") if isinstance(s, str) else bytearray(s)
        hits = search_mem(bytes(pat))
        println("  %-18r  %d hit(s)" % (s, len(hits)))
        for h in hits[:6]:
            refs = getReferencesTo(h)
            for r in refs[:6]:
                fn = getFunctionContaining(r.getFromAddress())
                where = fn.getEntryPoint() if fn is not None else r.getFromAddress()
                println("      str@%s  <- code@%s  (func %s)" % (h, r.getFromAddress(), where))
    except Exception as e:
        println("  %r: %s" % (s, e))

println("")
println("Done. Labels + bookmarks set; use the xref report to name fs_open/acre_tsk/etc.")
