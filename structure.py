import re
from common import indent, paren
# form flow control structure
class Structurer:
    def __init__(self, fn):
        self.fn = fn
        self.b = fn.blocks

    def run(self):
        self.fn.labels = set()
        self.emit_range(0, len(self.b), {})
        return cleanup(self.emit_range(0, len(self.b), {}))

    def goto(self, addr, ctx, nxt):
        if nxt is not None and nxt < len(self.b) and self.b[nxt].addr == addr:
            return None
        if ctx.get("cont") == addr:
            return "continue;"
        if ctx.get("brk") == addr:
            return "break;"
        self.fn.labels.add(addr)
        return "goto L_%x;" % addr

    def emit_range(self, lo, hi, ctx, loop_at=None):
        out = []
        i = lo
        while i < hi:
            b = self.b[i]
            if i != loop_at:
                back = [k for k in range(i, hi) if b.addr in self.b[k].targets()]
                if back:
                    end = max(back) + 1
                    exit_addr = self.b[end].addr if end < len(self.b) else None
                    sub = dict(ctx, cont=b.addr, brk=exit_addr)
                    body = self.emit_range(i, end, sub, loop_at=i)
                    out += self.make_loop(body)
                    i = end
                    continue

            if b.addr in self.fn.labels:
                out.append("L_%x:;" % b.addr)

            if b.kind == "cjmp" and b.tgt in self.fn.index:
                t = self.fn.index[b.tgt]
                if i < t <= hi:
                    out += b.body
                    then = self.emit_range(i + 1, t, ctx)
                    prev = self.b[t - 1]
                    e = self.fn.index.get(prev.tgt) if prev.kind == "jmp" else None
                    if e is not None and t < e <= hi and then:
                        els = self.emit_range(t, e, ctx)
                        out.append("if (%s) {" % b.ncond)
                        out += indent(then[:-1] if then[-1:] == ["break;"]
                                      and False else then)
                        out.append("} else {")
                        out += indent(els)
                        out.append("}")
                        i = e
                    else:
                        out.append("if (%s) {" % b.ncond)
                        out += indent(then)
                        out.append("}")
                        i = t
                    continue

            out += b.body
            out += self.terminator(b, i, hi, ctx)
            i += 1
        return out

    def terminator(self, b, i, hi, ctx):
        nxt = i + 1 if i + 1 < hi else None
        if b.kind == "ret":
            if self.fn.name == "main":
                return ["return (int)%s;" % paren(b.ret or "0")]
            return ["return %s;" % (b.ret or "0")]
        if b.kind == "jmp":
            g = self.goto(b.tgt, ctx, nxt)
            return [g] if g else []
        if b.kind == "cjmp":
            g = self.goto(b.tgt, ctx, None)
            out = ["if (%s) %s" % (b.cond, g)] if g else []
            g2 = self.goto(b.fall, ctx, nxt)
            if g2:
                out.append(g2)
            return out
        if b.kind == "switch":
            out = ["switch (%s) {" % b.index]
            for v, a in b.cases:
                self.fn.labels.add(a)
                out.append("case %d: goto L_%x;" % (v, a))
            out.append("}")
            return out
        if b.kind == "ijmp":
            self.fn.notes.append("unrecovered indirect jump")
            return ["/* indirect jump on %s */ __builtin_trap();" % b.index]
        g = self.goto(b.fall, ctx, nxt) if b.fall is not None else None
        return [g] if g else []

    def make_loop(self, body):
        if not body or not is_transfer(body[-1]):
            body = body + ["break;"]
        while len(body) >= 2 and body[-1] == "break;" and is_transfer(body[-2]):
            body = body[:-1]
        m = body and re.fullmatch(r"if \((.*)\) break;", body[0])
        if m:
            return ["while (!(%s)) {" % m.group(1)] + indent(body[1:]) + ["}"]
        if body and body[-1] == "continue;":
            body = body[:-1]
        if len(body) > 1 and body[-1] == "break;":
            m = re.fullmatch(r"if \((.*)\) continue;", body[-2])
            if m and "continue;" not in body[:-2]:
                body = body[:-2]
                return ["do {"] + indent(body) + ["} while (%s);" % m.group(1)]
        m = body and re.fullmatch(r"if \((.*)\) continue;", body[-1] if body else "")
        if m and not any(x == "continue;" for x in body[:-1]):
            return ["do {"] + indent(body[:-1]) + ["} while (%s);" % m.group(1)]
        return ["while (1) {"] + indent(body) + ["}"]


def cleanup(lines):
    out = []
    for i, l in enumerate(lines):
        m = re.fullmatch(r"\s*goto (L_\w+);", l)
        if m:
            rest = [x for x in lines[i + 1:] if x.strip() not in ("}", "")]
            if rest and rest[0].strip() == m.group(1) + ":;":
                continue
        out.append(l)
    used = {m.group(1) for l in out
            for m in [re.search(r"goto (L_\w+);", l)] if m}
    return [l for l in out
            if not (re.fullmatch(r"\s*(L_\w+):;", l) and
                    re.fullmatch(r"\s*(L_\w+):;", l).group(1) not in used)]


def is_transfer(stmt):
    return stmt in ("break;", "continue;") or \
        stmt.startswith("return") or stmt.startswith("goto ")
