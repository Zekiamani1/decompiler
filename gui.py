import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox

from emit import demangle, function_lines, render

CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


class App:
    def __init__(self, root, decompile, path=None):
        self.root = root
        self.decompile = decompile 
        self.path = None
        self.prog = None
        self.fns = {} 
        self.pretty = {}        
        self.history = []
        root.title("decompiler")

        bar = tk.Frame(root)
        bar.pack(fill="x")
        tk.Button(bar, text="Open binary...", command=self.open).pack(side="left")
        tk.Button(bar, text="< Back", command=self.back).pack(side="left")
        tk.Button(bar, text="Save .c...", command=self.save).pack(side="left")
        self.status = tk.Label(bar, text="no file loaded", anchor="w")
        self.status.pack(side="left", fill="x", expand=True, padx=6)

        pane = tk.PanedWindow(root, sashwidth=4)
        pane.pack(fill="both", expand=True)

        left = tk.Frame(pane)
        pane.add(left, width=280, stretch="never")
        self.search = tk.Entry(left)
        self.search.pack(fill="x")
        self.search.bind("<KeyRelease>", lambda e: self.fill_list())
        self.search.bind("<Return>", lambda e: self.show_index(0))
        self.listbox = tk.Listbox(left, font="TkFixedFont", exportselection=False)
        self.listbox.pack(fill="both", expand=True)
        self.listbox.bind("<<ListboxSelect>>", lambda e: self.show_index(None))

        right = tk.Frame(pane)
        pane.add(right)
        self.text = tk.Text(right, font="TkFixedFont", wrap="none",
                            state="disabled")
        sb = tk.Scrollbar(right, command=self.text.yview)
        sb.pack(side="right", fill="y")
        sbx = tk.Scrollbar(right, orient="horizontal", command=self.text.xview)
        sbx.pack(side="bottom", fill="x")
        self.text.configure(yscrollcommand=sb.set, xscrollcommand=sbx.set)
        self.text.pack(side="left", fill="both", expand=True)
        self.text.tag_configure("gutter", foreground="#888")
        self.text.tag_configure("head", foreground="#005500")
        self.text.tag_configure("call", foreground="#0000cc", underline=True)

        if path:
            self.load(path)

    def open(self):
        p = filedialog.askopenfilename(title="Open binary")
        if p:
            self.load(p)

    def load(self, path):
        self.status.config(text="decompiling %s ..." % os.path.basename(path))
        self.root.update_idletasks()
        try:
            self.prog, fns = self.decompile(path)
        except Exception as e:
            self.status.config(text="no file loaded")
            messagebox.showerror("decompiler", "%s: %s" % (type(e).__name__, e))
            return
        self.path = path
        self.fns = {f.name: f for f in fns}
        self.pretty = {f.name: demangle(f.name) or f.name for f in fns}
        self.history = []
        self.status.config(text="%s - %d functions"
                                % (os.path.basename(path), len(fns)))
        self.fill_list()
        if self.names():
            self.show(self.names()[0])

    def save(self):
        if not self.path:
            return
        p = filedialog.asksaveasfilename(defaultextension=".c",
                                         initialfile=os.path.basename(self.path) + ".c")
        if p:
            fns = [self.fns[n] for n in self.names(all=True)]
            open(p, "w").write(render(self.prog, fns, self.path) + "\n")
            self.status.config(text="saved " + p)

    def names(self, all=False):
        q = "" if all else self.search.get().lower()
        return sorted((n for n in self.fns
                       if q in n.lower() or q in self.pretty[n].lower()),
                      key=lambda n: self.fns[n].addr)

    def fill_list(self):
        self.listbox.delete(0, "end")
        for n in self.names():
            self.listbox.insert("end", "%#010x  %s"
                                % (self.fns[n].addr, self.pretty[n]))

    def show_index(self, i):
        if i is None:
            sel = self.listbox.curselection()
            if not sel:
                return
            i = sel[0]
        names = self.names()
        if i < len(names):
            self.show(names[i])

    def back(self):
        if len(self.history) > 1:
            self.history.pop()
            self.show(self.history.pop())

    def show(self, name):
        f = self.fns.get(name)
        if f is None:
            return
        self.history.append(name)
        pretty = self.pretty[name]
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("end", "/* %s\n   address %#x, %d bytes in %s */\n\n"
                         % (pretty, f.addr, f.size, os.path.basename(self.path)),
                         "head")
        addr = f.addr
        for i, line in enumerate(function_lines(f), 1):
            addr = getattr(line, "addr", None) or addr
            self.text.insert("end", "%#010x %4d  " % (addr, i), "gutter")
            row = int(self.text.index("end-1c").split(".")[0])
            col = int(self.text.index("end-1c").split(".")[1])
            self.text.insert("end", line + "\n")
            for m in CALL.finditer(line):
                target = m.group(1)
                if target not in self.fns or target == name:
                    continue
                tag = "go:" + target
                self.text.tag_add("call", "%d.%d" % (row, col + m.start(1)),
                                  "%d.%d" % (row, col + m.end(1)))
                self.text.tag_add(tag, "%d.%d" % (row, col + m.start(1)),
                                  "%d.%d" % (row, col + m.end(1)))
                self.text.tag_bind(tag, "<Button-1>",
                                   lambda e, t=target: self.show(t))
                self.text.tag_bind(tag, "<Enter>", lambda e: self.text.config(
                    cursor="hand2"))
                self.text.tag_bind(tag, "<Leave>", lambda e: self.text.config(
                    cursor=""))
        self.text.configure(state="disabled")
        names = self.names()
        if name in names:
            self.listbox.selection_clear(0, "end")
            self.listbox.selection_set(names.index(name))
            self.listbox.see(names.index(name))
