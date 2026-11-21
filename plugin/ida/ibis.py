import sys
import traceback
from collections.abc import Iterator
from pathlib import Path

import ida_auto
import ida_bytes
import ida_entry
import ida_funcs
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_loader
import ida_name
import ida_segment
import ida_strlist
import ida_ua
import ida_xref

IBIS_PATH = Path(__file__).resolve().parent.parent.parent / "src"

if IBIS_PATH not in sys.path:
    sys.path.insert(0, str(IBIS_PATH))

from ibis.analyzer import analyze  # noqa: E402
from ibis.driver import Driver  # noqa: E402
from ibis.layout import FALLBACK_BSS_SIZE, Layout  # noqa: E402
from ibis.plugins import (  # noqa: E402
    ANALYZE_FAIL_MESSAGE,
    ERROR_HEADER,
    ISSUES_URL,
    MISSING_BSS_BOUNDS,
    PLEASE_REPORT_GUI_MESSAGE,
    PLEASE_REPORT_MESSAGE,
    POST_ANALYZE_FAIL_MESSAGE,
)
from ibis.strings import UNIQUE_STR_XREFS  # noqa: E402


def report_exception(message: str):
    print(f"\n{ERROR_HEADER}\n")
    print(f"{message}\n")
    print(traceback.format_exc())
    print(f"{PLEASE_REPORT_MESSAGE} ({ISSUES_URL})")

    ida_kernwin.warning(f"{message}\n\n{PLEASE_REPORT_GUI_MESSAGE}\n\n{ISSUES_URL}")


def string_info_decode(info: ida_strlist.string_info_t) -> str | None:
    content = ida_bytes.get_strlit_contents(info.ea, info.length, info.type)

    if content:
        try:
            return content.decode()
        except Exception:
            pass

    return None


def decoded_strings() -> Iterator[tuple[ida_strlist.string_info_t, str]]:
    info = ida_strlist.string_info_t()

    for i in range(ida_strlist.get_strlist_qty()):
        if ida_strlist.get_strlist_item(info, i) and (text := string_info_decode(info)):
            yield info, text
            info = ida_strlist.string_info_t()


def strings_containing(pattern: str) -> Iterator[ida_strlist.string_info_t]:
    for info, text in decoded_strings():
        if pattern in text:
            yield info


def xrefs_to(ea: int) -> Iterator[ida_xref.xrefblk_t]:
    xref = ida_xref.xrefblk_t()

    # This might bite us later if we don't limit it to code references.
    if xref.first_to(ea, ida_xref.XREF_ALL):
        yield xref

        while xref.next_to():
            yield xref


def xrefs_from(ea: int) -> Iterator[ida_xref.xrefblk_t]:
    xref = ida_xref.xrefblk_t()

    if xref.first_from(ea, ida_xref.XREF_ALL):
        yield xref

        while xref.next_from():
            yield xref


def xref_target(ea: int, kind: int) -> int | None:
    return next((xref.to for xref in xrefs_from(ea) if xref.type == kind), None)


def set_name_from_str_xref(name: str, pattern: str) -> ida_funcs.func_t | None:
    if not (needle := next(strings_containing(pattern), None)):
        return None

    if not (ref := next(xrefs_to(needle.ea), None)):
        return None

    if not (func := ida_funcs.get_func(ref.frm)):
        return None

    ida_name.set_name(func.start_ea, name)
    return func


# These strings point to functions with stack checks, not to the failure routine itself.
STACK_CHECK_ANCHORS = (
    "image %p: bdev %p type %c%c%c%c offset 0x%llx len 0x%x\n",
    "dcs_get_memory_info",
    "dcs_change_freq",
)


def decode(ea: int) -> ida_ua.insn_t | None:
    insn = ida_ua.insn_t()
    return insn if ida_ua.decode_insn(insn, ea) else None


def guard_before_compare(func: ida_funcs.func_t, ea: int) -> int | None:
    cmp = decode(ea)
    if not cmp:
        return None

    mnem = cmp.get_canon_mnem()
    if mnem not in ("CMP", "SUBS"):
        return None

    first = 0 if mnem == "CMP" else 1
    left, right = cmp.ops[first], cmp.ops[first + 1]
    if any(
        op.type != ida_ua.o_reg or op.dtype != ida_ua.dt_qword for op in (left, right)
    ):
        return None

    pending = {left.reg, right.reg}
    bases = {ida_idp.str2reg("SP"), ida_idp.str2reg("X29")}
    if len(pending) != 2 or pending & bases:
        return None

    # Trace both compare operands back to their loads: one from the frame and one
    # with a data read xref. Skip address setup only if it cannot clobber either value.
    guard = None
    has_stack_load = False
    for _ in range(4):
        ea = ida_bytes.prev_head(ea, 0)
        if ea == ida_idaapi.BADADDR or not ida_funcs.func_contains(func, ea):
            return None

        insn = decode(ea)
        if not insn:
            return None

        mnem = ida_ua.print_insn_mnem(ea)
        dest = insn.ops[0]
        if mnem in ("ADR", "ADRP", "ADRL", "ADD") and dest.reg not in pending | bases:
            continue

        if (
            mnem not in ("LDR", "LDUR")
            or dest.type != ida_ua.o_reg
            or dest.dtype != ida_ua.dt_qword
            or dest.reg not in pending
        ):
            return None

        pending.remove(dest.reg)

        source = insn.ops[1]
        if source.type == ida_ua.o_displ and source.reg in bases:
            has_stack_load = True
        else:
            guard = xref_target(ea, ida_xref.dr_R)

        if not pending:
            break

    if pending or guard is None or not has_stack_load or guard % 8:
        return None

    seg = ida_segment.getseg(guard)
    if not seg or not seg.perm & ida_segment.SEGPERM_WRITE:
        return None

    return guard


def stack_check_at(func: ida_funcs.func_t, branch: int) -> tuple[int, int] | None:
    # A mismatch jumps to a call in the epilogue. A match falls through to a return.
    if ida_ua.print_insn_mnem(branch) != "B.NE":
        return None

    call = xref_target(branch, ida_xref.fl_JN)
    if call is None or not ida_funcs.func_contains(func, call):
        return None

    target = xref_target(call, ida_xref.fl_CN)
    fail = ida_funcs.get_func(target) if target is not None else None
    if not fail or fail.start_ea != target or target == func.start_ea:
        return None

    guard = guard_before_compare(func, branch - 4)
    if guard is None:
        return None

    ea = branch
    for _ in range(16):
        ea = xref_target(ea, ida_xref.fl_F)
        if ea is None or ea == call or not ida_funcs.func_contains(func, ea):
            break

        if ida_ua.print_insn_mnem(ea) in ("RET", "RETAA", "RETAB"):
            return guard, target

    return None


def referring_functions(ea: int, kind: int) -> set[int]:
    return {
        func.start_ea
        for ref in xrefs_to(ea)
        if ref.type == kind and (func := ida_funcs.get_func(ref.frm))
    }


def stack_check_anchor_functions() -> set[int]:
    # Use IDA's string list and xrefs to avoid scanning the entire text segment.
    strings = {anchor: [] for anchor in STACK_CHECK_ANCHORS}
    for info, text in decoded_strings():
        if text in strings:
            strings[text].append(info.ea)

    starts = set()
    for addresses in strings.values():
        if len(addresses) == 1:
            functions = referring_functions(addresses[0], ida_xref.dr_O)
            if len(functions) == 1:
                starts.update(functions)

    return starts


def find_stack_check() -> tuple[int, int] | None:
    candidates = set()
    for start in stack_check_anchor_functions():
        func = ida_funcs.get_func(start)
        items = ida_funcs.func_item_iterator_t()
        if not func or not items.set(func):
            continue

        for ea in items.code_items():
            if pair := stack_check_at(func, ea):
                candidates.add(pair)

    if len(candidates) != 1:
        return None

    # A popular call target is not enough. Its callers should also read this guard.
    guard, fail = candidates.pop()
    callers = referring_functions(fail, ida_xref.fl_CN)
    readers = referring_functions(guard, ida_xref.dr_R)
    if len(callers & readers) >= 16:
        return guard, fail

    return None


class PostProcessHook(ida_idp.IDB_Hooks):
    def __init__(self):
        super().__init__()

    def auto_empty_finally(self, *args):
        try:
            panic = set_name_from_str_xref("_panic", "double panic in")
            if not panic:
                raise ValueError("Failed to find panic function")

            panic.flags |= ida_funcs.FUNC_NORET
            ida_funcs.update_func(panic)

            for name, needle in UNIQUE_STR_XREFS.items():
                set_name_from_str_xref(name, needle)

        except Exception:
            report_exception(POST_ANALYZE_FAIL_MESSAGE)

        try:
            if pair := find_stack_check():
                guard, fail = pair
                ida_name.set_name(guard, "stack_chk_guard")
                ida_name.set_name(fail, "stack_chk_fail")
        except Exception:
            report_exception(POST_ANALYZE_FAIL_MESSAGE)

        ida_auto.auto_wait()


POST_PROCESS_HOOK: PostProcessHook | None = None


input_size = None  # XXX: Global, set in `load_file`.


def add_segment(
    fd, name: str, file_offset: int | None, ea: int, size: int, type: str, perm: int
):
    if file_offset is not None and input_size:
        size = min(size, input_size - file_offset)
        fd.file2base(file_offset, ea, ea + size, ida_loader.FILEREG_PATCHABLE)

    segm = ida_segment.segment_t()
    segm.bitness = 2  # 64-bit
    segm.start_ea = ea
    segm.end_ea = ea + size

    ida_segment.add_segm_ex(segm, name, type, ida_segment.ADDSEG_OR_DIE)

    # XXX: IDA 9.4 changed the segment APIs (by deprecating some of these ones) and "broke" some
    # undefined behavior we were previously (unknowingly) relying on.
    #
    # TLDR: After `add_segm_ex`, `segm` becomes an invalid handle, and we need to refresh it every
    # time we want to make changes or use it again.
    segm = ida_segment.getseg(segm.start_ea)
    ida_segment.set_segm_class(segm, type)

    segm = ida_segment.getseg(segm.start_ea)  # Refresh one last time...
    segm.perm = perm
    ida_segment.update_segm(segm)


def apply_layout(fd, layout: Layout):
    add_segment(
        fd,
        "TEXT",
        layout.text.file_offset,
        layout.text.start,
        layout.text.size,
        "CODE",
        ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC,
    )
    add_segment(
        fd,
        "CONST",
        layout.const.file_offset,
        layout.const.start,
        layout.const.size,
        "DATA",
        ida_segment.SEGPERM_READ,
    )
    add_segment(
        fd,
        "DATA",
        layout.data.file_offset,
        layout.data.start,
        layout.data.size,
        "DATA",
        ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE,
    )

    bss_start = layout.bss.start if layout.bss else layout.data.end
    bss_size = layout.bss.size if layout.bss else FALLBACK_BSS_SIZE

    if not layout.bss:
        print(MISSING_BSS_BOUNDS)

    add_segment(
        fd,
        "BSS",
        None,
        bss_start,
        bss_size,
        "BSS",
        ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE,
    )


class IDADriver(Driver):
    def __init__(self, fd) -> None:
        super().__init__()
        self.fd = fd

    # @override
    def read(self, offset: int, size: int) -> bytes:
        self.fd.seek(offset)
        return self.fd.read(size)

    def size(self) -> int:
        self.fd.seek(0, ida_idaapi.SEEK_END)
        return self.fd.tell()


def accept_file(fd, _):
    try:
        ctx = IDADriver(fd).detect_context()

        return {"format": f"{ctx.app.value}", "processor": "arm"}
    except Exception as e:
        print(e)

    return 0


def load_file(fd, neflags: int, _):
    ida_idp.set_processor_type("arm", ida_idp.SETPROC_LOADER)
    ida_ida.inf_set_app_bitness(64)

    if (neflags & ida_loader.NEF_RELOAD) != 0:
        return 1

    fd.seek(0, ida_idaapi.SEEK_END)

    global input_size
    input_size = fd.tell()

    try:
        layout = analyze(IDADriver(fd))
        apply_layout(fd, layout)

        # Analysis can get confused about function bounds when if it fails to detect
        # no-return functions. A cheap hack is to create functions starting at every
        # PACIBSP, which shouldn't ever appear in the middle of a function.
        for addr in range(layout.text.end - 4, layout.text.start - 4, -4):
            if ida_bytes.get_dword(addr) == 0xD503237F:  # pacibsp
                ida_funcs.add_func(addr)

        start = layout.text.start

    except Exception:
        report_exception(ANALYZE_FAIL_MESSAGE)

        add_segment(
            fd,
            "APP",
            0,
            0,
            input_size,
            "CODE",
            ida_segment.SEGPERM_READ
            | ida_segment.SEGPERM_WRITE
            | ida_segment.SEGPERM_EXEC,
        )

        start = 0

    ida_entry.add_entry(0, start, "_start", True)

    global POST_PROCESS_HOOK
    POST_PROCESS_HOOK = PostProcessHook()
    POST_PROCESS_HOOK.hook()

    return 1
