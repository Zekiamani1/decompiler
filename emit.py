"""Stage 6: print the C file."""
import os
import re
import subprocess

from common import ARGREGS, DECL, FARGREGS, INT, REGS, Line, indent, uses
from lift import FLOATRET


HEADER = """/* Decompiled from %s by sister decompiler.
 * Rebuild with:  gcc -w <this file> -o rebuilt
 */
"""

BITS_HELPER = """
static double __bits2d(long b) { union { long l; double d; } u; u.l = b; return u.d; }
static long __d2bits(double d) { union { long l; double d; } u; u.d = d; return u.l; }
"""


def render(prog, fns, path):
    out = [HEADER % os.path.basename(path)]
    for r in sorted(prog.ret_globals):
        out.append("%s __ret_%s;   /* second return register */"
                   % ("double" if r.startswith("xmm") else "long", r))
    if prog.need_fs:
        out.append("static unsigned char __fs[4096];   /* fs: segment "
                   "(stack protector canary) */")
    need_bits = any("__bits" in f.regs for f in fns)
    if need_bits:
        out.append(BITS_HELPER)

    text = "\n".join(l for f in fns for l in f.code)
    # externals
    ext = sorted({n for n in prog.plt.values() if uses(text, n)})
    if ext:
        out.append("/* imported functions */")
        for n in ext:
            out.append("%s %s();" % ("double" if n in FLOATRET else "long", n))
        out.append("")

    # globals
    gl = []
    for addr in sorted(prog.objects):
        if addr not in prog.used:
            continue
        name, size = prog.objects[addr]
        sec, writable = prog.section_of(addr)
        if sec is None or sec in (".text",):
            continue
        if addr in prog.extern_obj:
            gl.append("extern unsigned char %s[];" % name)
            continue
        data = prog.read(addr, size) or b"\0" * size
        init = ", ".join(str(b) for b in data)
        gl.append("%sunsigned char %s[%d] = {%s};"
                  % ("" if writable else "const ", name, size, init))
    if gl:
        out.append("/* globals */")
        out += gl
        out.append("")

    # prototypes
    out.append("/* functions */")
    for f in fns:
        out.append(signature(f) + ";")
    out.append("")

    for f in fns:
        out += function_lines(f)
    return "\n".join(out)


def function_lines(f):
    """One function on its own: comment, signature, declarations, body."""
    out = []
    pretty = demangle(f.name)
    if pretty:
        out.append("/* %s */" % pretty)
    out.append(signature(f))
    out.append("{")
    decls = []
    params = set(ARGREGS[:f.nargs]) | set(FARGREGS[:f.nfargs])
    if f.name == "main":
        params = {"rdi", "rsi"}
    used = "\n".join(f.code)
    regs = sorted(r for r in f.regs if r in REGS and r not in params
                  and r not in ("rsp",) and uses(used, r))
    ints = [r for r in regs if not r.startswith("xmm")]
    flts = [r for r in regs if r.startswith("xmm")]
    if ints:
        decls.append("long %s;" % ", ".join(ints))
    if flts:
        decls.append("double %s;" % ", ".join(flts))
    for off in sorted(f.frame):
        s = f.frame[off]
        if s["scalar"]:
            t = ("double" if s["size"] == 8 else "float") if s["float"] \
                else INT[s["size"]]
            decls.append("%s %s;" % (t, s["name"]))
        else:
            decls.append("unsigned char %s[%d];" % (s["name"], s["extent"]))
    for n, t in f.temps:
        if uses(used, n):
            decls.append("%s %s;" % (t, n))
    if f.name == "main":
        decls.append("long rdi = argc, rsi = (long)argv;")
    out += indent(decls)
    if decls:
        out.append("")
    body = strip_temp_decls(f.code)
    out += indent(body)
    if f.name == "main" and not (body and body[-1].startswith("return")):
        out.append("    return 0;")
    out.append("}")
    out.append("")
    if f.notes:
        out.append("/* notes for %s: %s */" % (f.name, "; ".join(
            sorted(set(f.notes)))))
        out.append("")
    return out


def strip_temp_decls(lines):
    """Temps are declared at the top, so drop the type from their assignment."""
    res = []
    for l in lines:
        m = re.match(r"^(\s*)(?:%s)(t\d+) = " % DECL, l)
        if m:
            short = m.group(1) + l[m.end(1):].split(" ", 1)[1]
            l = Line(short, l.addr) if hasattr(l, "addr") else short
        res.append(l)
    return res


def demangle(name):
    """Itanium C++ name -> something readable, via c++filt."""
    if not name.startswith("_Z"):
        return None
    try:
        r = subprocess.run(["c++filt", "-n", name], capture_output=True,
                           text=True, timeout=5)
        d = r.stdout.strip()
        return d if d and d != name else None
    except Exception:
        return None


def signature(f):
    if f.name == "main":
        return "int main(int argc, char **argv)"
    args = ["long " + r for r in ARGREGS[:f.nargs]] + \
           ["double " + r for r in FARGREGS[:f.nfargs]]
    name = f.name
    return "%s %s(%s)" % ("double" if f.retdouble else "long", name,
                          ", ".join(args) or "void")
