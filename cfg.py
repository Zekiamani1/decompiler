from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from common import ARGREGS, FARGREGS, JCC, RETREGS, mnem, parent

class Block:
    def __init__(self, addr):
        self.addr = addr
        self.insns = []
        self.body = []
        self.kind = "fall"# fall | jmp | cjmp | ret | switch | ijmp
        self.cond = self.ncond = None
        self.tgt = self.fall = None
        self.ret = None
        self.cases = []
        self.swreg = None
        self.index = None
        self.sp = None
        self.flags_out = None

    def targets(self):
        t = []
        if self.kind in ("jmp", "cjmp") and self.tgt is not None:
            t.append(self.tgt)
        if self.kind == "switch":
            t += [a for _v, a in self.cases]
        return t


def build_blocks(fn):
    insns = fn.insns
    if not insns:
        return False
    leaders = {fn.addr}
    for ins in insns:
        if mnem(ins) in JCC:
            leaders.add(ins.operands[0].imm)
            leaders.add(ins.address + ins.size)
        elif mnem(ins) == "jmp" and ins.operands[0].type == X86_OP_IMM:
            leaders.add(ins.operands[0].imm)
            leaders.add(ins.address + ins.size)
        elif mnem(ins) in ("ret", "jmp", "hlt"):
            leaders.add(ins.address + ins.size)
    cur = None
    for ins in insns:
        if cur is None or ins.address in leaders:
            cur = Block(ins.address)
            fn.blocks.append(cur)
        cur.insns.append(ins)
    fn.blocks = [b for b in fn.blocks if b.insns]
    fn.index = {b.addr: i for i, b in enumerate(fn.blocks)}
    return True


def compute_sp(fn):
    def run(b, sp):
        for ins in b.insns:
            m, ops = mnem(ins), ins.operands
            if m == "push":
                sp -= 8
            elif m == "pop":
                sp += 8
            elif m in ("sub", "add") and ops[0].type == X86_OP_REG \
                    and ins.reg_name(ops[0].reg) == "rsp" and ops[1].type == X86_OP_IMM:
                sp += -ops[1].imm if m == "sub" else ops[1].imm
            elif m == "leave":
                sp = None
        return sp
    fn.blocks[0].sp = 0
    todo = [0]
    while todo:
        i = todo.pop()
        b = fn.blocks[i]
        if b.sp is None:
            continue
        sp = run(b, b.sp)
        succ = []
        if b.kind in ("cjmp", "fall") and b.fall in fn.index:
            succ.append(fn.index[b.fall])
        for t in b.targets():
            if t in fn.index:
                succ.append(fn.index[t])
        for s in succ:
            if fn.blocks[s].sp is None and sp is not None:
                fn.blocks[s].sp = sp
                todo.append(s)
    for b in fn.blocks:
        if b.sp is None:
            b.sp = 0
def analyse_args(fn):
    written, params = set(), set()
    for b in fn.blocks:
        for ins in b.insns:
            if mnem(ins) == "call":
                for r in ARGREGS:
                    if r not in written:
                        params.add(r)
                continue
            rd, wr = ins.regs_access()
            same = (len(ins.operands) == 2 and mnem(ins) in ("xor", "sub") and
                    ins.operands[0].type == ins.operands[1].type == X86_OP_REG and
                    ins.operands[0].reg == ins.operands[1].reg)
            if not same:
                for r in rd:
                    p = parent(ins.reg_name(r))
                    if p and p not in written:
                        params.add(p)
            for r in wr:
                p = parent(ins.reg_name(r))
                if p:
                    written.add(p)
    fn.nargs = prefix_len(ARGREGS, params)
    fn.nfargs = prefix_len(FARGREGS, params)
    mode, rets = None, []
    for b in fn.blocks:
        for ins in b.insns:
            if mnem(ins) == "call":
                mode = "int"
                continue
            for r in ins.regs_access()[1]:
                pr = parent(ins.reg_name(r))
                if pr == "rax":
                    mode = "int"
                elif pr == "xmm0":
                    mode = "double"
            if mnem(ins) == "ret" and mode:
                rets.append(mode)
    fn.retdouble = bool(rets) and all(m == "double" for m in rets)

def analyse_returns(funcs):
    for fn in funcs.values():
        fn.retregs = set()
    for fn in funcs.values():
        for b in fn.blocks:
            for i, ins in enumerate(b.insns):
                if mnem(ins) != "call" or ins.operands[0].type != X86_OP_IMM:
                    continue
                callee = funcs.get(ins.operands[0].imm)
                if callee is None:
                    continue
                pending = set(RETREGS)
                for nx in b.insns[i + 1:]:
                    if mnem(nx) == "call":
                        break
                    rd, wr = nx.regs_access()
                    for r in rd:
                        pr = parent(nx.reg_name(r))
                        if pr in pending:
                            callee.retregs.add(pr)
                            pending.discard(pr)
                    for r in wr:
                        pending.discard(parent(nx.reg_name(r)))
                    if not pending:
                        break
    for fn in funcs.values():
        if fn.retregs:
            fn.retdouble = "xmm0" in fn.retregs and "rax" not in fn.retregs
        fn.retmain = "xmm0" if fn.retdouble else "rax"
        fn.retextra = [r for r in RETREGS
                       if r in fn.retregs and r != fn.retmain]
def prefix_len(regs, have):
    n = 0
    for r in regs:
        if r in have:
            n += 1
        else:
            break
    return n


def classify(prog, fn):
    for b in fn.blocks:
        last = b.insns[-1]
        m = mnem(last)
        nxt = last.address + last.size
        if m == "ret":
            b.kind = "ret"
        elif m in JCC:
            b.kind, b.tgt, b.fall = "cjmp", last.operands[0].imm, nxt
        elif m == "jmp":
            if last.operands[0].type == X86_OP_IMM:
                b.kind, b.tgt = "jmp", last.operands[0].imm
            else:
                b.kind = "ijmp"
        else:
            b.kind, b.fall = "fall", nxt
    for b in fn.blocks:
        if b.kind == "fall" and b.fall not in fn.index:
            b.kind, b.ret = "ret", None    
        if b.kind == "ijmp":
            find_switch(prog, fn, b)


def find_switch(prog, fn, b):
    table = elem = None
    idx = None
    for ins in b.insns:
        if mnem(ins) == "lea" and ins.operands[1].mem.base == X86_REG_RIP:
            table = ins.address + ins.size + ins.operands[1].mem.disp
        if mnem(ins) in ("movsxd", "mov") and ins.operands[1].type == X86_OP_MEM:
            m = ins.operands[1].mem
            if m.index and m.scale in (4, 8):
                elem = m.scale
                idx = ins.reg_name(m.index)
    if table is None or elem is None:
        return False
    limit = None
    for pb in fn.blocks:
        if pb.kind == "cjmp" and pb.fall == b.addr:
            for ins in pb.insns:
                if mnem(ins) == "cmp" and ins.operands[1].type == X86_OP_IMM:
                    limit = ins.operands[1].imm
    if limit is None or not (0 <= limit < 4096):
        return False
    cases = []
    for i in range(limit + 1):
        raw = prog.read(table + i * elem, elem)
        if raw is None:
            return False
        v = int.from_bytes(raw, "little", signed=(elem == 4))
        target = (table + v) if elem == 4 else v
        if target not in fn.index:
            return False
        cases.append((i, target))
    b.kind = "switch"
    b.cases = cases
    b.swreg = parent(idx)
    return True
