import sys
import tkinter as tk

from loader import Program
from cfg import analyse_args, analyse_returns, build_blocks, classify, \
    compute_sp
from lift import Lifter, build_frame
from structure import Structurer
from gui import App


def decompile(path):
    prog = Program(path) #load and disassembly program  
    if not prog.funcs:
        raise ValueError("no function symbols found")

    #temukan leader cfg
    funcs = {a: fn for a, fn in prog.funcs.items() if build_blocks(fn)}

    #lengkapi cfg
    for fn in funcs.values():
        classify(prog, fn)
        compute_sp(fn)
        analyse_args(fn)
    analyse_returns(funcs)

    #ubah cfg jadi c
    for fn in funcs.values():
        lift_function(prog, fn, funcs)

    return prog, [funcs[a] for a in sorted(funcs)]


def lift_function(prog, fn, funcs):
    for pas in (0, 1):
        lifter = Lifter(prog, fn, funcs, collect=(pas == 0))
        if pas == 1:
            fn.temps = []
        for b in fn.blocks:
            lifter.block = b
            lifter.run_block(b)
        if pas == 0:
            build_frame(fn, lifter.acc, lifter.taken)
    fn.code = Structurer(fn).run()


def main():
    root = tk.Tk()
    root.geometry("1100x700")
    App(root, decompile, sys.argv[1] if len(sys.argv) > 1 else None)
    root.mainloop()


if __name__ == "__main__":
    main()
