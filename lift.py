import re
import struct

from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from common import (ALIAS, ARGREGS, CONDS, DECL, FARGREGS, GPR, INT, INVERT,
                    JCC, REGS, SAVED, UINT, XMM, Line, Unsupported,
                    balanced_tail, cstr, decast, fnum, mnem, num, paren, uses,
                    widen)


# libc functions with fix amount of argument
ARITY = {"puts": 1, "putchar": 1, "strlen": 1, "malloc": 1, "free": 1,
         "exit": 1, "abs": 1, "atoi": 1, "atol": 1, "strcpy": 2, "strcmp": 2,
         "strcat": 2, "memcpy": 3, "memset": 3, "memmove": 3, "fopen": 2,
         "fclose": 1, "time": 1, "srand": 1, "rand": 0, "calloc": 2,
         "realloc": 2, "strncpy": 3, "strncmp": 3, "strchr": 2, "strstr": 2,
         "qsort": 4, "fgets": 3, "fputs": 2, "getchar": 0, "toupper": 1,
         "tolower": 1, "isalpha": 1, "isdigit": 1, "isspace": 1, "abort": 0,
         "fflush": 1, "strdup": 1, "getenv": 1, "system": 1, "_Znwm": 1,
         "_Znam": 1, "_ZdlPv": 1, "_ZdaPv": 1, "usleep": 1, "sleep": 1,
         "puts": 1, "__stack_chk_fail": 0, "putc": 2, "fputc": 2}
# functions with variadic amount of argument
VARIADIC = {"printf": 0, "scanf": 0, "fprintf": 1, "sprintf": 1, "fscanf": 1,
            "sscanf": 1, "snprintf": 2, "dprintf": 1,
            "__isoc99_scanf": 0, "__isoc99_sscanf": 1, "__isoc99_fscanf": 1,
            "__printf_chk": 1, "__fprintf_chk": 2, "__sprintf_chk": 3,
            "__snprintf_chk": 4}
FLOATARG = {"sqrt": 1, "pow": 2, "sin": 1, "cos": 1, "tan": 1, "exp": 1,
            "log": 1, "log10": 1, "fabs": 1, "floor": 1, "ceil": 1,
            "fmod": 2, "round": 1, "atan": 1, "atan2": 2, "asin": 1, "acos": 1}
FLOATRET = set(FLOATARG) | {"atof", "strtod", "difftime"}


class Lifter:
    def __init__(self, prog, fn, funcs, collect):
        self.p = prog
        self.fn = fn
        self.funcs = funcs
        self.collect = collect
        self.acc = {}
        self.taken = set()
        self.out = []
        self.flags = None
        self.strconst = {}
        self.done = set()
        self.ccvars = set()
        self.sp = 0
        self.bp = None
        self.cur_addr = fn.addr
        i = fn.blocks[0].insns
        if len(i) >= 2 and i[0].mnemonic == "push" and i[0].op_str == "rbp" \
                and i[1].mnemonic == "mov" and i[1].op_str == "rbp, rsp":
            self.bp = -8

    def emit(self, s):
        if not self.collect:
            self.out.append(Line(s, self.cur_addr))
            
    def temp(self, expr, ctype="long"):
        n = "t%d" % len(self.fn.temps)
        self.fn.temps.append((n, ctype))
        self.emit("%s %s = %s;" % (ctype, n, expr))
        return n
    
    def rdreg(self, name, size=None, signed=True):
        p, sz, off = REGS[name]
        size = size or sz
        if p in ("rsp", "rbp"):
            if p == "rsp" or self.bp is not None:
                return self.stack_addr(self.sp if p == "rsp" else self.bp)
        self.fn.regs.add(p)
        e = p
        if p.startswith("xmm"):
            return e
        if off:
            e = "(%s >> 8)" % e
        if size == 8 and not off:
            return e if signed else "(unsigned long)%s" % paren(e)
        t = (INT if signed else UINT)[size]
        if size == 4:
            m = re.fullmatch(r"\(long\)\(unsigned int\)(.*)", e)
            if m and balanced_tail(m.group(1)):
                return decast("(%s)%s" % (t, m.group(1)))
        return decast("(%s)%s" % (t, paren(e)))

    def wrreg(self, name, val):
        p, sz, off = REGS[name]
        self.fn.regs.add(p)
        if p.startswith("xmm") or sz == 8:
            e = val
        elif sz == 4:
            v = paren(val)
            e = v if re.fullmatch(r"\d+|0x[0-9a-f]+", v) else \
                "(long)(unsigned int)%s" % v
        else:
            m = ({1: 0xff, 2: 0xffff}[sz]) << off
            v = "(long)(%s)%s" % (UINT[sz], paren(val))
            if off:
                v = "(%s << 8)" % v
            e = "((%s & ~%#xL) | %s)" % (p, m, v)
        self.guard_flags(p)
        if e.startswith('(long)"'):
            self.strconst[p] = e
        else:
            self.strconst.pop(p, None)
        self.emit("%s = %s;" % (p, e))

    def mem_parts(self, ins, op):
        m = op.mem
        if m.segment:
            self.p.need_fs = True
            return "expr", "(char *)__fs + %d" % m.disp, None
        base = ins.reg_name(m.base) if m.base else None
        if m.base == X86_REG_RIP:
            return "abs", ins.address + ins.size + m.disp, None
        idx = None
        if m.index:
            idx = self.rdreg(ins.reg_name(m.index), 8)
            if m.scale != 1:
                idx = "%s * %d" % (paren(idx), m.scale)
        if base in ("rsp", "rbp") and (base == "rsp" or self.bp is not None):
            off = (self.sp if base == "rsp" else self.bp) + m.disp
            return "stack", off, idx
        if base is None and idx is None:
            return "abs", m.disp, None
        parts = []
        if base:
            parts.append(self.rdreg(base, 8))
        if idx:
            parts.append(idx)
        if m.disp:
            parts.append(num(m.disp))
        return "expr", " + ".join(parts), None

    def note_stack(self, off, size, isfloat, indexed):
        self.acc.setdefault(off, set()).add((size, isfloat))
        if indexed:
            self.taken.add(off)

    def slot_ref(self, off, size, isfloat):
        starts = sorted(self.fn.frame)
        start = max([s for s in starts if s <= off], default=None)
        if start is None:                       # unknown - be safe
            return None, "*(%s *)((char *)&__unknown)" % INT[size]
        slot = self.fn.frame[start]
        want = ("double" if size == 8 else "float") if isfloat else INT[size]
        if slot["scalar"] and start == off and slot["size"] == size \
                and slot["float"] == isfloat:
            return slot["name"], slot["name"]
        base = slot["name"] if not slot["scalar"] else "&" + slot["name"]
        return None, "*(%s *)((char *)%s + %d)" % (want, paren(base), off - start)

    def load(self, ins, op, signed=True, isfloat=False):
        kind, a, idx = self.mem_parts(ins, op)
        size = op.size
        if kind == "stack":
            if self.collect:
                self.note_stack(a, size, isfloat, idx is not None)
                return "0"
            name, ref = self.slot_ref(a, size, isfloat)
            if idx:
                slot = self.fn.frame[max(s for s in self.fn.frame if s <= a)]
                t = ("double" if size == 8 else "float") if isfloat else \
                    (INT if signed else UINT)[size]
                b = slot["name"] if not slot["scalar"] else "&" + slot["name"]
                return "*(%s *)((char *)%s + %d + %s)" % (t, paren(b),
                                                          a - slot["off"], paren(idx))
            if name and not isfloat and signed is False:
                return "(%s)%s" % (UINT[size], name)
            return ref
        if kind == "abs":
            return self.abs_load(a, size, signed, isfloat)
        t = ("double" if size == 8 else "float") if isfloat else \
            (INT if signed else UINT)[size]
        return "*(%s *)(%s)" % (t, a)

    def abs_load(self, addr, size, signed=True, isfloat=False):
        """A read from a fixed address: constant, string, or global."""
        name, writable = self.p.section_of(addr)
        if not writable and name is not None and addr not in self.p.objects:
            raw = self.p.read(addr, size)
            if raw is not None:
                if isfloat:
                    v = struct.unpack("<d" if size == 8 else "<f", raw)[0]
                    return fnum(v)
                v = int.from_bytes(raw, "little", signed=signed)
                return num(v, size)
        g, delta = self.global_at(addr)
        t = ("double" if size == 8 else "float") if isfloat else \
            (INT if signed else UINT)[size]
        return "*(%s *)((char *)%s + %d)" % (t, g, delta)

    def global_at(self, addr):
        best = None
        for a, (n, size) in self.p.objects.items():
            if a <= addr < a + max(size, 1):
                best = (a, n)
        if best is None:
            self.p.objects[addr] = ("g_%x" % addr, 8)
            best = (addr, "g_%x" % addr)
        self.p.used.add(best[0])
        return best[1], addr - best[0]

    def store(self, ins, op, val, isfloat=False):
        kind, a, idx = self.mem_parts(ins, op)
        size = op.size
        if kind == "stack":
            if self.collect:
                return self.note_stack(a, size, isfloat, idx is not None)
            if idx:
                slot = self.fn.frame[max(s for s in self.fn.frame if s <= a)]
                t = ("double" if size == 8 else "float") if isfloat else INT[size]
                b = slot["name"] if not slot["scalar"] else "&" + slot["name"]
                return self.emit("*(%s *)((char *)%s + %d + %s) = %s;" %
                                 (t, paren(b), a - slot["off"], paren(idx), val))
            _n, ref = self.slot_ref(a, size, isfloat)
            return self.emit("%s = %s;" % (ref, val))
        if kind == "abs":
            g, delta = self.global_at(a)
            t = ("double" if size == 8 else "float") if isfloat else INT[size]
            return self.emit("*(%s *)((char *)%s + %d) = %s;" % (t, g, delta, val))
        t = ("double" if size == 8 else "float") if isfloat else INT[size]
        self.emit("*(%s *)(%s) = %s;" % (t, a, val))

    def rd(self, ins, op, signed=True, isfloat=False):
        if op.type == X86_OP_REG:
            return self.rdreg(ins.reg_name(op.reg), op.size, signed)
        if op.type == X86_OP_IMM:
            return num(op.imm, op.size)
        return self.load(ins, op, signed, isfloat)

    def wr(self, ins, op, val, isfloat=False):
        if op.type == X86_OP_REG:
            self.wrreg(ins.reg_name(op.reg), val)
        else:
            self.store(ins, op, val, isfloat)

    @staticmethod
    def ctype(reg):
        return "double" if reg.startswith("xmm") else "long"

    def guard_flags(self, reg):
        f = self.flags
        if not f:
            return
        for k in ("a", "b", "ua", "ub", "expr", "sexpr"):
            e = f.get(k)
            if e and uses(e, reg):
                f[k] = self.temp(e, self.ctype(reg))

    def setflags(self, kind, a=None, b=None, ua=None, ub=None, expr=None,
                 sexpr=None):
        self.flags = dict(kind=kind, a=a, b=b, ua=ua, ub=ub, expr=expr,
                          sexpr=sexpr)

    def cond(self, cc):
        cc = ALIAS.get(cc, cc)
        f = self.flags
        if f is None:
            return self.cond_from_preds(cc)
        if f["kind"] == "cmp":
            sg = {"e": "==", "ne": "!=", "l": "<", "ge": ">=", "le": "<=",
                  "g": ">"}
            un = {"b": "<", "ae": ">=", "be": "<=", "a": ">"}
            if cc in sg:
                return "%s %s %s" % (paren(f["a"]), sg[cc], paren(f["b"]))
            if cc in un:
                return "%s %s %s" % (paren(f["ua"]), un[cc], paren(f["ub"]))
            if cc in ("s", "ns"):
                return "%s - %s %s 0" % (paren(f["a"]), paren(f["b"]),
                                         "<" if cc == "s" else ">=")
        elif f["kind"] == "fcmp":
            fl = {"e": "==", "ne": "!=", "b": "<", "be": "<=", "a": ">",
                  "ae": ">=", "p": "!=", "np": "=="}
            if cc in fl:
                return "%s %s %s" % (paren(f["a"]), fl[cc], paren(f["b"]))
        else:                                   # result of a logic/arith op
            mp = {"e": "== 0", "ne": "!= 0", "s": "< 0", "ns": ">= 0",
                  "l": "< 0", "ge": ">= 0", "le": "<= 0", "g": "> 0"}
            if cc in mp:
                return "%s %s" % (paren(f["sexpr"]), mp[cc])
            if cc in ("b", "ae") and f["kind"] == "logic":
                return "0" if cc == "b" else "1"
        self.fn.notes.append("unhandled condition code '%s'" % cc)
        return "0"

    def cond_from_preds(self, cc):
        b = self.block
        preds = [p for p in self.fn.blocks
                 if b.addr in p.targets() or p.fall == b.addr]
        if not preds or any(p.addr not in self.done or p.flags_out is None for p in preds):
            self.fn.notes.append("%#x: condition with no reachable compare" % b.addr)
            self.emit("/* !! condition below came from an unknown compare */")
            return "0"
        name = "cc_%x_%s" % (b.addr, cc)
        if name not in self.ccvars:
            self.ccvars.add(name)
            self.fn.temps.append((name, "int"))
            for p in preds:
                saved, self.flags = self.flags, p.flags_out
                expr = self.cond(cc)
                self.flags = saved
                p.body.append("%s = %s;" % (name, expr))
        return name

    def run_block(self, b):
        self.out = []
        self.flags = None
        self.sp = b.sp
        for ins in b.insns:
            self.cur_addr = ins.address
            try:
                self.one(ins)
            except Unsupported as e:
                self.fn.notes.append("%#x: %s" % (ins.address, e))
                self.emit("/* !! %s %s */" % (ins.mnemonic, ins.op_str))
        b.flags_out = self.flags
        b.body = self.out
        self.done.add(b.addr)

    def one(self, ins):
        m, ops = mnem(ins), ins.operands
        h = getattr(self, "i_" + m, None)
        if h:
            return h(ins, ops)
        if m in JCC:
            return self.jcc(ins, m[1:])
        if m.startswith("set") and m[3:] in CONDS:
            return self.wr(ins, ops[0], "(%s)" % self.cond(m[3:]))
        if m.startswith("cmov") and m[4:] in CONDS:
            c, t, f = self.cond(m[4:]), self.rd(ins, ops[1]), self.rd(ins, ops[0])
            return self.wr(ins, ops[0], "(%s) ? %s : %s" % (c, paren(t), paren(f)))
        raise Unsupported("unsupported instruction")

    def i_mov(self, ins, ops):
        self.wr(ins, ops[0], self.rd(ins, ops[1]))

    i_movabs = i_mov

    def i_movzx(self, ins, ops):
        self.wr(ins, ops[0], widen(self.rd(ins, ops[1], signed=False),
                                   ops[0].size))

    def i_movsx(self, ins, ops):
        self.wr(ins, ops[0], widen(self.rd(ins, ops[1], signed=True),
                                   ops[0].size))

    i_movsxd = i_movsx

    def stack_addr(self, off, idx=None):
        if self.collect:
            self.acc.setdefault(off, set())
            self.taken.add(off)
            return "0"
        slot = self.fn.frame[max(s for s in self.fn.frame if s <= off)]
        base = slot["name"] if not slot["scalar"] else "&" + slot["name"]
        e = "(long)%s" % paren(base)
        if off != slot["off"]:
            e = "(long)((char *)%s + %d)" % (paren(base), off - slot["off"])
        return "%s + %s" % (e, paren(idx)) if idx else e

    def i_lea(self, ins, ops):
        kind, a, idx = self.mem_parts(ins, ops[1])
        if kind == "stack":
            return self.wrreg(ins.reg_name(ops[0].reg), self.stack_addr(a, idx))
        if kind == "abs":
            s = self.p.string_at(a)
            if s is not None:
                return self.wrreg(ins.reg_name(ops[0].reg), "(long)%s" % cstr(s))
            n = self.p.name_of(a)
            if n:
                return self.wrreg(ins.reg_name(ops[0].reg), "(long)&%s" % n)
            g, d = self.global_at(a)
            e = "(long)%s" % g if d == 0 else "(long)((char *)%s + %d)" % (g, d)
            return self.wrreg(ins.reg_name(ops[0].reg), e)
        self.wrreg(ins.reg_name(ops[0].reg), a)

    def i_push(self, ins, ops):
        self.sp -= 8
        if ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) in SAVED:
            return
        v = self.rd(ins, ops[0])
        self.note_or_store(self.sp, 8, v)

    def note_or_store(self, off, size, val):
        if self.collect:
            return self.note_stack(off, size, False, False)
        _n, ref = self.slot_ref(off, size, False)
        self.emit("%s = %s;" % (ref, val))

    def i_pop(self, ins, ops):
        if ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) in SAVED:
            self.sp += 8
            return
        if self.collect:
            self.note_stack(self.sp, 8, False, False)
        else:
            _n, ref = self.slot_ref(self.sp, 8, False)
            self.wrreg(ins.reg_name(ops[0].reg), ref)
        self.sp += 8

    def i_leave(self, ins, ops):
        self.sp = (self.bp or -8) + 8

    def i_nop(self, ins, ops):
        pass

    i_endbr64 = i_nop
    i_hlt = i_nop
    i_ud2 = i_nop

    def i_xchg(self, ins, ops):
        a = self.temp(self.rd(ins, ops[0]))
        self.wr(ins, ops[0], self.rd(ins, ops[1]))
        self.wr(ins, ops[1], a)

    def binop(self, ins, ops, c_op, store=True, signed=True):
        if ops[0].type == X86_OP_REG and ins.reg_name(ops[0].reg) in ("rsp", "esp"):
            if ops[1].type == X86_OP_IMM:       # stack adjust: no C code
                self.sp += -ops[1].imm if mnem(ins) == "sub" else ops[1].imm
                return
        a = self.rd(ins, ops[0], signed)
        b = self.rd(ins, ops[1], signed)
        ua = self.rd(ins, ops[0], False)
        ub = self.rd(ins, ops[1], False)
        expr = "%s %s %s" % (paren(a), c_op, paren(b))
        if c_op == "-":         # sub sets the flags exactly like cmp
            self.setflags("cmp", a, b, ua, ub, sexpr=expr)
        elif c_op == "+":
            self.setflags("arith", sexpr=expr)
        else:
            self.setflags("logic", sexpr=expr)
        if store:
            self.wr(ins, ops[0], expr)
        return expr

    def i_add(self, ins, ops):
        self.binop(ins, ops, "+")

    def i_sub(self, ins, ops):
        self.binop(ins, ops, "-")

    def i_and(self, ins, ops):
        self.binop(ins, ops, "&")

    def i_or(self, ins, ops):
        self.binop(ins, ops, "|")

    def i_xor(self, ins, ops):
        if ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            self.setflags("logic", sexpr="0")
            return self.wr(ins, ops[0], "0")
        self.binop(ins, ops, "^")

    def i_cmp(self, ins, ops):
        a, b = self.rd(ins, ops[0]), self.rd(ins, ops[1])
        ua, ub = self.rd(ins, ops[0], False), self.rd(ins, ops[1], False)
        self.setflags("cmp", a, b, ua, ub, sexpr="%s - %s" % (paren(a), paren(b)))

    def i_test(self, ins, ops):
        a, b = self.rd(ins, ops[0]), self.rd(ins, ops[1])
        e = a if a == b else "%s & %s" % (paren(a), paren(b))
        self.setflags("logic", sexpr=e)

    def carry(self):
        """CF as a C expression (only the cases gcc actually produces)."""
        f = self.flags
        if f and f["kind"] == "cmp":
            return "(%s < %s)" % (paren(f["ua"]), paren(f["ub"]))
        if f and f["kind"] == "logic":
            return "0"
        raise Unsupported("carry flag from %s" % (f and f["kind"]))

    def i_sbb(self, ins, ops):
        cf = self.carry()
        a, b = self.rd(ins, ops[0]), self.rd(ins, ops[1])
        e = "%s - %s - %s" % (paren(a), paren(b), cf)
        self.setflags("arith", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_adc(self, ins, ops):
        cf = self.carry()
        a, b = self.rd(ins, ops[0]), self.rd(ins, ops[1])
        e = "%s + %s + %s" % (paren(a), paren(b), cf)
        self.setflags("arith", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_inc(self, ins, ops):
        a = self.rd(ins, ops[0])
        e = "%s + 1" % paren(a)
        self.setflags("arith", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_dec(self, ins, ops):
        a = self.rd(ins, ops[0])
        e = "%s - 1" % paren(a)
        self.setflags("arith", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_neg(self, ins, ops):
        a = self.rd(ins, ops[0])
        self.setflags("cmp", "0", a, "0", self.rd(ins, ops[0], False),
                      sexpr="-%s" % paren(a))
        self.wr(ins, ops[0], "-%s" % paren(a))

    def i_not(self, ins, ops):
        self.wr(ins, ops[0], "~%s" % paren(self.rd(ins, ops[0])))

    def i_imul(self, ins, ops):
        if len(ops) == 1:                       # rdx:rax = rax * op
            sz = ops[0].size
            lo = {1: "al", 2: "ax", 4: "eax", 8: "rax"}[sz]
            hi = {1: "ah", 2: "dx", 4: "edx", 8: "rdx"}[sz]
            a, b = self.rdreg(lo, sz), self.rd(ins, ops[0])
            t = self.temp("(__int128)%s * (__int128)%s" % (paren(a), paren(b)),
                          "__int128")
            self.wrreg(hi, "(long)(%s >> %d)" % (t, sz * 8))
            self.wrreg(lo, "(long)%s" % t)
            return self.setflags("logic", sexpr="0")
        a = self.rd(ins, ops[-2]) if len(ops) == 3 else self.rd(ins, ops[0])
        b = self.rd(ins, ops[-1])
        e = "%s * %s" % (paren(a), paren(b))
        self.setflags("logic", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_mul(self, ins, ops):
        sz = ops[0].size
        lo = {1: "al", 2: "ax", 4: "eax", 8: "rax"}[sz]
        hi = {1: "ah", 2: "dx", 4: "edx", 8: "rdx"}[sz]
        a, b = self.rdreg(lo, sz, False), self.rd(ins, ops[0], False)
        t = self.temp("(unsigned __int128)%s * (unsigned __int128)%s"
                      % (paren(a), paren(b)), "unsigned __int128")
        self.wrreg(hi, "(long)(%s >> %d)" % (t, sz * 8))
        self.wrreg(lo, "(long)%s" % t)
        self.setflags("logic", sexpr="0")

    def divmod(self, ins, ops, signed):
        # gcc always sign/zero-extends into rdx first (cqo / xor edx,edx),
        # so the dividend is just rax; a real 128-bit dividend is not handled.
        sz = ops[0].size
        q = {1: "al", 2: "ax", 4: "eax", 8: "rax"}[sz]
        r = {1: "ah", 2: "dx", 4: "edx", 8: "rdx"}[sz]
        a = self.temp(self.rdreg(q, sz, signed))
        b = self.rd(ins, ops[0], signed)
        self.wrreg(q, "%s / %s" % (a, paren(b)))
        self.wrreg(r, "%s %% %s" % (a, paren(b)))
        self.setflags("logic", sexpr="0")

    def i_idiv(self, ins, ops):
        self.divmod(ins, ops, True)

    def i_div(self, ins, ops):
        self.divmod(ins, ops, False)

    def shift(self, ins, ops, c_op, signed):
        a = self.rd(ins, ops[0], signed)
        b = self.rd(ins, ops[1]) if len(ops) > 1 else "1"
        e = "%s %s (%s & %d)" % (paren(a), c_op, paren(b),
                                 63 if ops[0].size == 8 else 31)
        self.setflags("logic", sexpr=e)
        self.wr(ins, ops[0], e)

    def i_shl(self, ins, ops):
        self.shift(ins, ops, "<<", True)

    i_sal = i_shl

    def i_shr(self, ins, ops):
        self.shift(ins, ops, ">>", False)

    def i_sar(self, ins, ops):
        self.shift(ins, ops, ">>", True)

    def i_cdq(self, ins, ops):
        self.wrreg("edx", "(int)%s >> 31" % paren(self.rdreg("eax", 4)))

    def i_cqo(self, ins, ops):
        self.wrreg("rdx", "%s >> 63" % paren(self.rdreg("rax", 8)))

    def i_cdqe(self, ins, ops):
        self.wrreg("rax", "(long)%s" % paren(self.rdreg("eax", 4)))

    def i_cwde(self, ins, ops):
        self.wrreg("eax", "(int)%s" % paren(self.rdreg("ax", 2)))

    # --- floating point (xmm registers are plain `double` variables)
    def i_movsd(self, ins, ops):
        self.fmov(ins, ops, 8)

    def i_movss(self, ins, ops):
        self.fmov(ins, ops, 4)

    def fmov(self, ins, ops, size):
        if ops[0].type == X86_OP_REG and "xmm" in ins.reg_name(ops[0].reg):
            v = self.rd(ins, ops[1], isfloat=True)
            if ops[1].type == X86_OP_MEM and size == 4:
                v = "(double)%s" % paren(v)
            return self.wrreg(ins.reg_name(ops[0].reg), v)
        v = self.rd(ins, ops[1], isfloat=True)
        if size == 4:
            v = "(float)%s" % paren(v)
        self.store(ins, ops[0], v, isfloat=True)

    def fbin(self, ins, ops, c_op):
        a = self.rd(ins, ops[0], isfloat=True)
        b = self.rd(ins, ops[1], isfloat=True)
        self.wrreg(ins.reg_name(ops[0].reg), "%s %s %s" % (paren(a), c_op, paren(b)))

    def i_addsd(self, ins, ops):
        self.fbin(ins, ops, "+")

    i_addss = i_addsd

    def i_subsd(self, ins, ops):
        self.fbin(ins, ops, "-")

    i_subss = i_subsd

    def i_mulsd(self, ins, ops):
        self.fbin(ins, ops, "*")

    i_mulss = i_mulsd

    def i_divsd(self, ins, ops):
        self.fbin(ins, ops, "/")

    i_divss = i_divsd

    def i_movapd(self, ins, ops):
        self.wrreg(ins.reg_name(ops[0].reg), self.rd(ins, ops[1], isfloat=True))

    i_movaps = i_movapd
    i_movupd = i_movapd
    i_movups = i_movapd

    def i_pxor(self, ins, ops):
        if ops[0].type == ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            return self.wrreg(ins.reg_name(ops[0].reg), "0.0")
        raise Unsupported("bitwise SSE")

    def i_xorpd(self, ins, ops):
        # gcc negates a double by xoring the sign bit from .rodata
        if ops[1].type == X86_OP_MEM:
            return self.wrreg(ins.reg_name(ops[0].reg),
                              "-%s" % paren(self.rd(ins, ops[0], isfloat=True)))
        return self.i_pxor(ins, ops)

    i_xorps = i_xorpd

    def i_andpd(self, ins, ops):
        if ops[1].type == X86_OP_MEM:           # fabs
            self.fn.regs.add("__builtin")
            return self.wrreg(ins.reg_name(ops[0].reg),
                              "__builtin_fabs(%s)" %
                              self.rd(ins, ops[0], isfloat=True))
        raise Unsupported("bitwise SSE")

    i_andps = i_andpd

    def i_sqrtsd(self, ins, ops):
        self.wrreg(ins.reg_name(ops[0].reg), "__builtin_sqrt(%s)" %
                   self.rd(ins, ops[1], isfloat=True))

    def i_cvtsi2sd(self, ins, ops):
        self.wrreg(ins.reg_name(ops[0].reg),
                   "(double)%s" % paren(self.rd(ins, ops[1])))

    i_cvtsi2ss = i_cvtsi2sd

    def i_cvttsd2si(self, ins, ops):
        self.wr(ins, ops[0], "(%s)%s" % (INT[max(ops[0].size, 4)],
                                         paren(self.rd(ins, ops[1], isfloat=True))))

    i_cvttss2si = i_cvttsd2si

    def i_cvtss2sd(self, ins, ops):
        self.wrreg(ins.reg_name(ops[0].reg),
                   "(double)(float)%s" % paren(self.rd(ins, ops[1], isfloat=True)))

    def i_cvtsd2ss(self, ins, ops):
        self.wrreg(ins.reg_name(ops[0].reg),
                   "(double)(float)%s" % paren(self.rd(ins, ops[1], isfloat=True)))

    def i_ucomisd(self, ins, ops):
        a = self.rd(ins, ops[0], isfloat=True)
        b = self.rd(ins, ops[1], isfloat=True)
        self.setflags("fcmp", a, b, a, b, sexpr="%s - %s" % (paren(a), paren(b)))

    i_comisd = i_ucomisd
    i_ucomiss = i_ucomisd
    i_comiss = i_ucomisd

    def i_movq(self, ins, ops):
        self.xmov(ins, ops)

    def i_movd(self, ins, ops):
        self.xmov(ins, ops)

    def xmov(self, ins, ops):
        d, s = ops[0], ops[1]
        dx = d.type == X86_OP_REG and "xmm" in ins.reg_name(d.reg)
        sx = s.type == X86_OP_REG and "xmm" in ins.reg_name(s.reg)
        if dx and not sx:
            v = self.rd(ins, s)
            self.wrreg(ins.reg_name(d.reg), "__bits2d(%s)" % v)
            self.fn.regs.add("__bits")
        elif sx and not dx:
            v = "__d2bits(%s)" % self.rdreg(ins.reg_name(s.reg))
            self.fn.regs.add("__bits")
            self.wr(ins, d, v)
        else:
            self.wrreg(ins.reg_name(d.reg), self.rd(ins, s, isfloat=True))

    def jcc(self, ins, cc):
        b = self.block
        b.kind = "cjmp"
        local = self.flags is not None
        b.cond = self.cond(cc)
        b.ncond = self.cond(INVERT[ALIAS.get(cc, cc)]) if local \
            else "!" + paren(b.cond)
        b.tgt = ins.operands[0].imm
        b.fall = ins.address + ins.size

    def i_jmp(self, ins, ops):
        b = self.block
        if ops[0].type == X86_OP_IMM:
            b.kind = "jmp"
            b.tgt = ops[0].imm
            if b.tgt not in self.fn.index:
                b.kind = "ret"
                b.ret = self.do_call(ins, b.tgt, tail=True)
        elif b.kind == "switch":
            b.index = self.rdreg(b.swreg, 8, signed=False)
        else:
            b.kind = "ijmp"
            b.index = self.rd(ins, ops[0])

    def i_ret(self, ins, ops):
        self.block.kind = "ret"
        for r in self.fn.retextra:
            self.emit("__ret_%s = %s;" % (r, self.rdreg(r)))
            self.p.ret_globals.add(r)
        self.block.ret = self.rdreg(self.fn.retmain)

    def i_call(self, ins, ops):
        if ops[0].type == X86_OP_IMM:
            v = self.do_call(ins, ops[0].imm)
        else:
            v = self.do_call(ins, None, expr=self.rd(ins, ops[0]))
        self.flags = None
        return v

    def do_call(self, ins, addr, expr=None, tail=False):
        name = self.p.name_of(addr) if addr is not None else None
        target = name or expr or ("sub_%x" % addr)
        callee = self.funcs.get(addr)

        nint, nflt, fmt = 6, 0, None
        if name in VARIADIC:
            r = ARGREGS[VARIADIC[name]]
            fmt = r
            if not fmt.startswith('(long)"'):
                fmt = self.strconst.get(fmt.strip(), fmt)
        if fmt and fmt.startswith('(long)"'):
            nint, nflt, order = printf_args(fmt, VARIADIC[name])
        elif name in FLOATARG:
            nint, nflt = 0, FLOATARG[name]
            order = [("f", i) for i in range(nflt)]
        elif name in ARITY:
            nint, nflt = ARITY[name], 0
            order = [("i", i) for i in range(nint)]
        elif callee is not None:
            nint, nflt = callee.nargs, callee.nfargs
            order = [("i", i) for i in range(nint)] + \
                    [("f", i) for i in range(nflt)]
        else:
            nint, nflt = 6, 0
            order = [("i", i) for i in range(6)]

        args = []
        for kind, i in order:
            if kind == "i":
                args.append(self.rdreg(ARGREGS[i]))
            else:
                args.append(self.rdreg(FARGREGS[i]))
        call = "%s(%s)" % (target if not expr else
                           "((long (*)())%s)" % paren(target), ", ".join(args))
        if name in FLOATRET or (callee is not None and callee.retdouble):
            if tail:
                return call
            self.emit("xmm0 = %s;" % call)
            self.fn.regs.add("xmm0")
        else:
            if tail:
                return call
            self.emit("rax = %s;" % call)
            self.fn.regs.add("rax")
        for r in (callee.retextra if callee else []):
            self.emit("%s = __ret_%s;" % (r, r))
            self.fn.regs.add(r)
            self.p.ret_globals.add(r)
        for r in ("rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
                  "rax", "xmm0"):
            self.strconst.pop(r, None)

    def rep(self, ins, kind, esize):
        n = "%s * %d" % (paren(self.rdreg("rcx")), esize)
        if kind == "set":
            self.emit("__builtin_memset((void *)%s, (int)%s, %s);"
                      % (paren(self.rdreg("rdi")), paren(self.rdreg("al", 1)), n))
        else:
            self.emit("__builtin_memcpy((void *)%s, (void *)%s, %s);"
                      % (paren(self.rdreg("rdi")), paren(self.rdreg("rsi")), n))
            self.wrreg("rsi", "%s + %s" % (paren(self.rdreg("rsi")), paren(n)))
        self.wrreg("rdi", "%s + %s" % (paren(self.rdreg("rdi")), paren(n)))
        self.wrreg("rcx", "0")

    def i_stosq(self, ins, ops):
        self.rep(ins, "set", 8)

    def i_stosd(self, ins, ops):
        self.rep(ins, "set", 4)

    def i_stosw(self, ins, ops):
        self.rep(ins, "set", 2)

    def i_stosb(self, ins, ops):
        self.rep(ins, "set", 1)

    def i_movsq(self, ins, ops):
        self.rep(ins, "cpy", 8)


def printf_args(fmt, fmt_index):
    s = fmt[fmt.index('"') + 1:fmt.rindex('"')]
    order = [("i", i) for i in range(fmt_index + 1)]
    ni, nf = fmt_index + 1, 0
    i = 0
    while i < len(s):
        if s[i] != "%":
            i += 1
            continue
        i += 1
        if i < len(s) and s[i] == "%":
            i += 1
            continue
        spec = ""
        while i < len(s) and s[i] not in "diouxXeEfgGaAcspn":
            spec += s[i]
            i += 1
        if i >= len(s):
            break
        conv = s[i]
        i += 1
        for _ in range(spec.count("*")):
            order.append(("i", ni))
            ni += 1
        if conv in "eEfgGaA":
            order.append(("f", nf))
            nf += 1
        else:
            order.append(("i", ni))
            ni += 1
    return min(ni, 6), min(nf, 8), [(k, n) for k, n in order
                                    if (k == "i" and n < 6) or (k == "f" and n < 8)]


def build_frame(fn, acc, taken):
    fn.frame = {}
    locals_ = [o for o in set(acc) | set(taken) if o < 0]

    if taken and locals_:
        lo = min(locals_)
        fn.frame[lo] = dict(off=lo, name="frame", size=-lo, extent=-lo,
                            scalar=False, float=False)
    elif locals_:
        bounds = sorted(locals_)
        for i, off in enumerate(bounds):
            nxt = bounds[i + 1] if i + 1 < len(bounds) else 0
            extent = max(nxt - off, 1)
            sizes = {sz for sz, _f in acc.get(off, set())}
            floats = {f for _sz, f in acc.get(off, set())}
            scalar = len(sizes) == 1 and len(floats) == 1 and \
                list(sizes)[0] <= extent
            fn.frame[off] = dict(off=off, name="v_%d" % -off,
                                 size=list(sizes)[0] if sizes else extent,
                                 extent=extent, scalar=scalar,
                                 float=scalar and list(floats)[0])

    for off in sorted(o for o in set(acc) | set(taken) if o >= 0):
        fn.frame[off] = dict(off=off, name="sarg_%d" % off, size=8, extent=8,
                             scalar=True, float=False)
