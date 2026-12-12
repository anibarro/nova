#!/usr/bin/env python3
"""Seed a GX7 Ghidra project with REAL function entries (from ptr_tables.py) and
run flow analysis, keeping constant pools as DATA so string/pointer references
form normally. This is the clean alternative to byte-pattern prologue seeding
(false positives) and blanket linear disassembly (destroys the pools).

Run with the pyghidra venv python, e.g.:
  set GHIDRA_INSTALL_DIR=C:\\Users\\aniba\\Tools\\ghidra_12.2_PUBLIC
  ghidra-venv\\Scripts\\python.exe seed_ghidra.py <project_dir> <project_name> /<program> fn_entries.txt
"""
import sys
from pathlib import Path


def main(proj_dir, proj_name, program, entries_file):
    import pyghidra
    pyghidra.start(verbose=False)
    from ghidra.base.project import GhidraProject
    from ghidra.app.cmd.disassemble import ArmDisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd
    from ghidra.program.model.address import AddressSet
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager
    from ghidra.util.task import ConsoleTaskMonitor
    from java.math import BigInteger

    proj = GhidraProject.openProject(proj_dir, proj_name, False)
    folder, name = program.rsplit("/", 1)
    prog = proj.openProgram(folder or "/", name, False)
    mon = ConsoleTaskMonitor()
    space = prog.getAddressFactory().getDefaultAddressSpace()
    tmode = prog.getProgramContext().getRegister("TMode")

    addrs = []
    for line in Path(entries_file).read_text().split():
        line = line.strip()
        if line:
            addrs.append(int(line, 16))
    print("seeding %d entries" % len(addrs))

    tx = prog.startTransaction("seed")
    made = 0
    for a in addrs:
        ad = space.getAddress(a)
        try:
            if tmode is not None:
                prog.getProgramContext().setValue(tmode, ad, ad, BigInteger.ONE)
        except Exception:
            pass
        try:
            ArmDisassembleCommand(AddressSet(ad, ad), None, True).applyTo(prog, mon)
            CreateFunctionCmd(ad).applyTo(prog, mon)
            made += 1
        except Exception as e:
            pass
    prog.endTransaction(tx, True)
    print("created/disassembled at %d entries; running flow analysis..." % made)

    mgr = AutoAnalysisManager.getAnalysisManager(prog)
    tx2 = prog.startTransaction("analyze")
    mgr.reAnalyzeAll(None)
    mgr.startAnalysis(mon)
    prog.endTransaction(tx2, True)

    proj.save(prog)
    print("functions now: %d" % prog.getFunctionManager().getFunctionCount())
    proj.close()


if __name__ == "__main__":
    if len(sys.argv) != 5:
        print(__doc__); raise SystemExit(2)
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
