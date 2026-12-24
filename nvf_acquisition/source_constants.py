"""Acquisition constants extracted with the inherited strict source parser."""
import re
from pathlib import Path
from nvforensics.srcparse import defines, safe_eval

RMREAD_DIR = "src"                           # each rmread value: the one header under it that defines it


RMREAD_NAMES = ("RMAPI_LOCK_FLAGS_WRITE", "GPUS_LOCK_FLAGS_NONE", "RM_LOCK_MODULES_MEM", "TRANSFER_FLAGS_PREFER_CE",
                "RM_PAGE_SIZE_HUGE")


RMREAD_OPTIONAL = {"TRANSFER_FLAGS_PREFER_CE": "memmgrMemRead takes no CE preference before R545"}


def defining_headers(tree: Path, under: str, names) -> dict[str, list[str]]:
    """{name: every header under `under` that #defines it (object-like)}, each header read once."""
    pats = {n: re.compile(rf"^\s*#\s*define\s+{n}\s", re.M) for n in names}
    found: dict[str, list[str]] = {n: [] for n in names}
    for f in sorted((tree / under).rglob("*.h")):
        text = f.read_text(errors="replace")
        for n, p in pats.items():
            if p.search(text):
                found[n].append(str(f.relative_to(tree)))
    return found


_NVBIT = re.compile(r"\bNVBIT(?:32|64)?\(\s*(\d+)\s*\)")


_CAST = re.compile(r"\(\s*NvU(?:8|16|32|64)\s*\)")


_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)")        # a call whose arguments hold no parentheses


def _object_define(text: str, name: str) -> str | None:
    """The replacement text of the object-like macro `name`: the last definition in force, a comment inside it a
    space (srcparse.defines; the 4-5 review's N5 and M2, fixed at 7-1b — this reader took the first definition and
    parse_defines the last)."""
    d = defines(text, re.escape(name)).get(name)
    return d[1] if d is not None and d[0] is None and d[1] else None


def _function_define(text: str, name: str) -> tuple[list[str], str] | None:
    """(parameters, replacement text) of the function-like macro `name`, by the same reader."""
    d = defines(text, re.escape(name)).get(name)
    return (d[0], d[1]) if d is not None and d[0] is not None and d[1] else None


def define_value(text: str, name: str, where: str, depth: int = 0) -> int:
    """The integer value of the object-like define `name` in one header's `text`, as the preprocessor computes it for
    the forms these headers use: NVBIT / NVBIT32 / NVBIT64(n); a call of a function-like macro the same header defines
    (its parameters replaced by the parenthesised arguments); names the same header defines. Anything else stops the
    generator, by name (R107: never dropped without a word)."""
    if depth > 8:
        raise SystemExit(f"{where}: {name}: definitions nest deeper than 8")
    expr = _object_define(text, name)
    if expr is None:
        raise SystemExit(f"{where}: no `#define {name} <value>`")
    expr = _CAST.sub("", _NVBIT.sub(r"(1 << \1)", expr))
    for _ in range(8):
        m = _CALL.search(expr)
        if not m:
            break
        fn = _function_define(text, m.group(1))
        if fn is None:
            raise SystemExit(f"{where}: {name} = {expr!r}: {m.group(1)}() is not a macro this header defines")
        params, body = fn
        args = [x.strip() for x in m.group(2).split(",")]
        if len(args) != len(params):
            raise SystemExit(f"{where}: {name}: {m.group(1)} takes {len(params)} arguments, given {len(args)}")
        for p, x in zip(params, args):
            body = re.sub(rf"\b{re.escape(p)}\b", f"({x})", body)
        body = _CAST.sub("", _NVBIT.sub(r"(1 << \1)", body))
        expr = expr[:m.start()] + "(" + body + ")" + expr[m.end():]
    names = {}
    for n in set(re.findall(r"\b[A-Za-z_]\w*\b", expr)):
        names[n] = define_value(text, n, where, depth + 1)
    try:
        return safe_eval(expr, names)
    except (ValueError, SyntaxError) as e:
        raise SystemExit(f"{where}: {name} = {expr!r} cannot be evaluated: {e}")


def rmread_constants(tree: Path, note) -> tuple[dict, dict, dict]:
    """The RM values nvf-rmread passes into RM's calls (RMREAD_NAMES), each from the one header under RMREAD_DIR that
    defines it: ({name: value}, {name: header}, absent). A name in RMREAD_OPTIONAL that no header defines is listed in
    `absent` (the reader then refuses the tag); any other missing or doubly defined name stops the generator."""
    values: dict[str, int] = {}
    headers: dict[str, str] = {}
    absent: dict[str, str] = {}
    found = defining_headers(tree, RMREAD_DIR, RMREAD_NAMES)
    for name in RMREAD_NAMES:
        hs = found[name]
        if not hs and name in RMREAD_OPTIONAL:
            absent[f"rmread.{name}"] = (f"no header under {RMREAD_DIR} defines it at this tag "
                                        f"({RMREAD_OPTIONAL[name]}): nvf-rmread refuses the tag")
            continue
        if len(hs) != 1:
            raise SystemExit(f"{RMREAD_DIR}: {name} defined in {len(hs)} headers {hs}, expected 1")
        values[name] = define_value(note(hs[0]).read_text(errors="replace"), name, hs[0])
        headers[name] = hs[0]
    return values, headers, absent
