import sys

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

from common import Function


SKIP_OBJ = {"__TMC_END__", "_GLOBAL_OFFSET_TABLE_", "_DYNAMIC", "__dso_handle",
            "_IO_stdin_used", "__abi_tag", "__FRAME_END__", "__data_start",
            "__bss_start", "_edata", "_end", "data_start",
            "__frame_dummy_init_array_entry",
            "__do_global_dtors_aux_fini_array_entry", "__GNU_EH_FRAME_HDR"}

SKIP = {"_start", "_init", "_fini", "__libc_csu_init", "__libc_csu_fini",
        "deregister_tm_clones", "register_tm_clones", "__do_global_dtors_aux",
        "frame_dummy", "_dl_relocate_static_pie", "__stack_chk_fail_local"}


class Program:
    """The binary: memory image, symbols, and the PLT (libc imports)."""

    def __init__(self, path):
        self.path = path
        self.elf = ELFFile(open(path, "rb"))
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        if self.elf.elfclass != 64 or self.elf.header.e_machine != "EM_X86_64":
            sys.exit("error: only 64-bit x86-64 ELF files are supported")
        self.mem = []
        for seg in self.elf.iter_segments():
            if seg.header.p_type == "PT_LOAD":
                data = seg.data()
                data += b"\0" * (seg.header.p_memsz - len(data))
                self.mem.append((seg.header.p_vaddr, data))

        self.sections = []          
        for s in self.elf.iter_sections():
            if s.header.sh_addr:
                self.sections.append((s.name, s.header.sh_addr, s.header.sh_size, bool(s.header.sh_flags & 0x1), bool(s.header.sh_flags & 0x4)))
        self.funcs = {}
        self.objects = {}
        self.used = set()
        self.need_fs = False
        self.ret_globals = set()
        self.read_symbols()
        self.plt = {}
        self.extern_obj = set()
        self.read_plt()
        self._disassemble()

    def read(self, addr, n):
        for base, data in self.mem:
            if base <= addr and addr + n <= base + len(data):
                return data[addr - base:addr - base + n]
        return None

    def section_of(self, addr):
        for name, a, size, writable, code in self.sections:
            if a <= addr < a + size:
                return name, writable
        return None, False

    def string_at(self, addr):
        """A printable, NUL-terminated string, or None."""
        name, writable = self.section_of(addr)
        if name is None or writable:
            return None
        out = b""
        for i in range(4096):
            c = self.read(addr + i, 1)
            if c is None:
                return None
            if c == b"\0":
                try:
                    return out.decode()
                except UnicodeDecodeError:
                    return None
            if not (c == b"\n" or c == b"\t" or 0x20 <= c[0] < 0x7f):
                return None
            out += c
        return None
    def read_symbols(self):
        names, sizes = {}, {}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, SymbolTableSection):
                continue
            for sym in sec.iter_symbols():
                a, n = sym.entry.st_value, sym.name.split("@")[0]
                if not n or not a:
                    continue
                if sym.entry.st_info.type == "STT_FUNC":
                    sname, _w = self.section_of(a)
                    if sname in (".text", ".init", ".fini") and n not in SKIP:
                        names[a] = n
                        sizes[a] = max(sizes.get(a, 0), sym.entry.st_size)
                elif sym.entry.st_info.type == "STT_OBJECT":
                    if self.section_of(a)[0] and n not in SKIP_OBJ:
                        self.objects[a] = (n, sym.entry.st_size or 8)
        for a in sorted(names):
            self.funcs[a] = Function(a, names[a], sizes[a] or 0x400)

    def read_plt(self):
        got = {}
        for sec in self.elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            symtab = self.elf.get_section(sec.header.sh_link)
            for r in sec.iter_relocations():
                if r.entry.r_info_sym:
                    name = symtab.get_symbol(r.entry.r_info_sym).name.split("@")[0]
                    if name:
                        got[r.entry.r_offset] = name
                    if r.entry.r_info_type == 5:      
                        self.extern_obj.add(r.entry.r_offset)

        for name, addr, size, _w, _c in self.sections:
            if name not in (".plt", ".plt.sec", ".plt.got"):
                continue
            for off in range(0, size, 16):
                code = self.read(addr + off, 16)
                if not code:
                    break
                for ins in self.md.disasm(code, addr + off):
                    if ins.mnemonic == "jmp" and ins.operands[0].type == X86_OP_MEM \
                            and ins.operands[0].mem.base == X86_REG_RIP:
                        slot = ins.address + ins.size + ins.operands[0].mem.disp
                        if slot in got:
                            self.plt[addr + off] = got[slot]
                        break

    def _disassemble(self):
        for fn in self.funcs.values():
            code = self.read(fn.addr, fn.size)
            fn.insns = list(self.md.disasm(code, fn.addr)) if code else []

    def name_of(self, addr):
        if addr in self.plt:
            return self.plt[addr]
        if addr in self.funcs:
            return self.funcs[addr].name
        return None
