import re


CONDS = ["e", "ne", "l", "le", "g", "ge", "b", "be", "a", "ae", "s", "ns",
         "z", "nz", "c", "nc", "p", "np", "o", "no",
         "na", "nae", "nb", "nbe", "ng", "nge", "nl", "nle"]
ALIAS = {"z": "e", "nz": "ne", "c": "b", "nc": "ae", "na": "be", "nae": "b",
         "nb": "ae", "nbe": "a", "ng": "le", "nge": "l", "nl": "ge", "nle": "g"}
INVERT = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g",
          "b": "ae", "ae": "b", "a": "be", "be": "a", "s": "ns", "ns": "s",
          "p": "np", "np": "p", "o": "no", "no": "o"}
JCC = {"j" + c for c in CONDS}


GPR = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"] + \
      ["r%d" % i for i in range(8, 16)]
XMM = ["xmm%d" % i for i in range(16)]
ARGREGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
FARGREGS = ["xmm%d" % i for i in range(8)]

REGS = {}
for r in GPR:
    REGS[r] = (r, 8, 0)
for p, subs in {"rax": ("eax", "ax", "al"), "rcx": ("ecx", "cx", "cl"),
                "rdx": ("edx", "dx", "dl"), "rbx": ("ebx", "bx", "bl"),
                "rsp": ("esp", "sp", "spl"), "rbp": ("ebp", "bp", "bpl"),
                "rsi": ("esi", "si", "sil"), "rdi": ("edi", "di", "dil")}.items():
    for n, s in zip(subs, (4, 2, 1)):
        REGS[n] = (p, s, 0)
for i in range(8, 16):
    for sfx, s in (("d", 4), ("w", 2), ("b", 1)):
        REGS["r%d%s" % (i, sfx)] = ("r%d" % i, s, 0)
for h, p in (("ah", "rax"), ("ch", "rcx"), ("dh", "rdx"), ("bh", "rbx")):
    REGS[h] = (p, 1, 8)
for x in XMM:
    REGS[x] = (x, 8, 0)

SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15"}
INT = {1: "char", 2: "short", 4: "int", 8: "long"}
UINT = {1: "unsigned char", 2: "unsigned short", 4: "unsigned int",
        8: "unsigned long"}


RETREGS = ["rax", "rdx", "xmm0", "xmm1"]


def parent(name):
    e = REGS.get(name)
    return e[0] if e else None


def num(v, size=8):
    """A C integer literal."""
    if -256 <= v <= 256:
        return str(v)
    if v < 0:
        return "-%#x%s" % (-v, "L" if -v > 0x7fffffff else "")
    return "%#x%s" % (v, "L" if v > 0x7fffffff else "")


def fnum(v):
    """A C floating literal - it must never look like an integer."""
    t = "%.17g" % v
    return t if re.search(r"[.eE]|inf|nan", t) else t + ".0"


def cstr(s):
    out = '"'
    for c in s:
        out += {"\n": "\\n", "\t": "\\t", '"': '\\"', "\\": "\\\\"}.get(c, c)
    return out + '"'


WORD = {}


def uses(text, name):
    r = WORD.get(name)
    if r is None:
        r = WORD[name] = re.compile(r"\b%s\b" % name)
    return bool(r.search(text))


class Unsupported(Exception):
    pass


def widen(e, size):
    return e if size < 8 else "(long)%s" % paren(e)


def mnem(ins):
    """Mnemonic without the notrack/bnd/lock prefixes capstone glues on."""
    m = ins.mnemonic
    for pre in ("notrack ", "bnd ", "lock ", "rep ", "repe ", "repne "):
        if m.startswith(pre):
            m = m[len(pre):]
    return m


def paren(e):
    """Parenthesise unless it is obviously atomic."""
    e = str(e)
    if re.fullmatch(r"[\w.\"]+|\(.*\)|\*?\w+|-?\d+|&\w+", e) and \
            (not e.startswith("(") or balanced(e)):
        return e
    return "(%s)" % e


CASTS = "int|long|char|short|unsigned int|unsigned long|unsigned char|unsigned short|double|float"


def decast(e):
    """(int)(int)x -> (int)x"""
    while True:
        n = re.sub(r"\((%s)\)\(\1\)" % CASTS, r"(\1)", e)
        if n == e:
            return e
        e = n


def balanced_tail(e):
    """True if `e` is one expression: an atom, a (group), or casts on either."""
    while True:
        m = re.match(r"\((%s)\)" % CASTS, e)
        if not m:
            break
        e = e[m.end():]
    return bool(re.fullmatch(r"[\w.]+", e)) or (e.startswith("(") and balanced(e))


def balanced(e):
    d = 0
    for i, c in enumerate(e):
        if c == "(":
            d += 1
        elif c == ")":
            d -= 1
            if d == 0 and i != len(e) - 1:
                return False
    return d == 0


DECL = r"(?:long|int|double|float|char|short|unsigned int|unsigned long|__int128|unsigned __int128) "


class Line(str):
    """A C statement that remembers the instruction address it came from."""
    def __new__(cls, text, addr):
        o = super().__new__(cls, text)
        o.addr = addr
        return o


def indent(lines):
    return [Line("    " + l, l.addr) if hasattr(l, "addr") else "    " + l
            for l in lines]


class Function:
    def __init__(self, addr, name, size, insns=()):
        self.addr, self.name, self.size = addr, name, size
        self.insns = list(insns)
        self.blocks = []
        self.index = {}
        self.retdouble = False
        self.retregs = set()
        self.retmain = "rax"
        self.retextra = []
        self.nargs = 0
        self.nfargs = 0
        self.regs = set()
        self.temps = []
        self.frame = {}
        self.labels = set()
        self.notes = []
