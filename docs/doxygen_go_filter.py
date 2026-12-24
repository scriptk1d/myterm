#!/usr/bin/env python3
"""
Doxygen INPUT_FILTER for Go source files.
Translates Go package, struct, interface, type, and func/method declarations into
clean C++-compatible declarations understood natively by Doxygen while preserving
Doxygen docblocks (/** ... */ and ///) with zero Doxygen warnings.
"""
import re
import sys

RE_PKG = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\s*$")
RE_TYPE_STRUCT = re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s+struct\s*\{\s*$")
RE_TYPE_IFACE = re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s+interface\s*\{\s*$")
RE_TYPE_ALIAS = re.compile(r"^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^{]+?)\s*$")
RE_METHOD = re.compile(
    r"^\s*func\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)?\*?([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)"
)
RE_FUNC = re.compile(r"^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\s*\((.*)")
RE_FIELD = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+([^/`]+?)(?:\s+`[^`]*`)?\s*(//.*)?$")


def escape_go_line_comment(text: str) -> str:
    """Escape raw Go hex escapes like \\x1e and angle-bracket placeholders like <nonce> in plain // comments."""
    text = text.replace("\\", "\\\\")
    text = re.sub(r"<([A-Za-z0-9_./:-]+)>", r"&lt;\1&gt;", text)
    return text


def sanitize_type(t: str) -> str:
    t = t.strip()
    if not t:
        return "void"
    t = re.sub(r"`[^`]*`", "", t).strip()
    if t.startswith("func(") or " func(" in t:
        return "FuncCallback"
    if t.startswith("(") and t.endswith(")"):
        inner = t[1:-1].strip()
        parts = [sanitize_type(x.split()[-1]) for x in inner.split(",") if x.strip()]
        return "Tuple_" + "_".join(re.sub(r"[^A-Za-z0-9_]", "", p) or "any" for p in parts)
    t = t.replace("interface{}", "any")
    t = t.replace("<-chan ", "chan_").replace("chan<- ", "chan_").replace("chan ", "chan_")
    t = t.replace("...", "slice_")
    while t.startswith("[]"):
        t = "Slice<" + t[2:] + ">"
    m_map = re.match(r"^map\[([^\]]+)\](.+)$", t)
    if m_map:
        t = f"Map<{sanitize_type(m_map.group(1))}, {sanitize_type(m_map.group(2))}>"
    ptr = ""
    while t.startswith("*"):
        ptr += "*"
        t = t[1:]
    t = t.replace(".", "::").replace("[", "<").replace("]", ">")
    t = re.sub(r"\s+", "_", t.strip()) + ptr
    return t or "void"


def split_sig_rest(rest: str):
    depth = 1
    i = 0
    while i < len(rest) and depth > 0:
        ch = rest[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        i += 1
    params_raw = rest[: max(0, i - 1)].strip()
    tail = rest[i:].strip()
    if "{" in tail:
        tail = tail[: tail.index("{")].strip()
    ret = sanitize_type(tail)
    return params_raw, ret


def format_go_params(params_raw: str) -> str:
    if not params_raw:
        return ""
    parts = []
    depth = 0
    cur = []
    for ch in params_raw:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())

    parsed = []
    for idx_p, p in enumerate(parts):
        if not p:
            continue
        tokens = p.split()
        if len(tokens) == 1:
            pname = tokens[0] if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tokens[0]) else f"arg{idx_p}"
            parsed.append((pname, ""))
        else:
            pname = tokens[0]
            if pname == "_":
                pname = f"unused_{idx_p}"
            parsed.append((pname, sanitize_type(" ".join(tokens[1:]))))

    last_type = "any"
    resolved = [None] * len(parsed)
    for idx in range(len(parsed) - 1, -1, -1):
        name, typ = parsed[idx]
        if typ:
            last_type = typ
        if name == "_":
            name = f"unused_{idx}"
        resolved[idx] = f"{last_type} {name}"
    return ", ".join(resolved)


def transform_go_file(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    out = []
    ns_opened = False
    in_block_comment = False
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if in_block_comment:
            out.append(line.rstrip("\n"))
            if "*/" in stripped:
                in_block_comment = False
            i += 1
            continue

        if stripped.startswith("/*"):
            out.append(line.rstrip("\n"))
            if "*/" not in stripped[2:]:
                in_block_comment = True
            i += 1
            continue

        if stripped.startswith("//"):
            comment_buf = []
            j = i
            while j < n and lines[j].strip().startswith("//"):
                raw_c = lines[j].strip()[2:]
                if raw_c.startswith("/"):
                    comment_buf.append("///" + escape_go_line_comment(raw_c[1:]))
                else:
                    comment_buf.append("///" + escape_go_line_comment(raw_c))
                j += 1
            next_line = lines[j].strip() if j < n else ""
            if next_line.startswith(("package ", "type ", "func ")):
                out.extend(comment_buf)
            i = j
            continue

        m_pkg = RE_PKG.match(line)
        if m_pkg:
            pkg = m_pkg.group(1)
            out.append(f"namespace {pkg} {{")
            ns_opened = True
            i += 1
            continue

        if stripped.startswith("import ("):
            i += 1
            while i < n and lines[i].strip() != ")":
                i += 1
            i += 1
            continue
        if stripped.startswith("import "):
            i += 1
            continue

        m_st = RE_TYPE_STRUCT.match(line)
        if m_st:
            sname = m_st.group(1)
            out.append(f"struct {sname} {{")
            i += 1
            brace_depth = 1
            pending_field_doc = []
            while i < n and brace_depth > 0:
                fl = lines[i]
                fs = fl.strip()
                if fs == "}":
                    brace_depth -= 1
                    if brace_depth == 0:
                        out.append("};")
                        i += 1
                        break
                elif "{" in fs and "}" not in fs:
                    brace_depth += 1
                elif "}" in fs and "{" not in fs:
                    brace_depth -= 1
                elif brace_depth == 1 and fs.startswith("//"):
                    pending_field_doc.append(f"    /// {escape_go_line_comment(fs[2:].strip())}")
                elif brace_depth == 1 and fs:
                    mf = RE_FIELD.match(fl)
                    if mf:
                        out.extend(pending_field_doc)
                        pending_field_doc = []
                        fname, ftype, fdoc = mf.group(1), sanitize_type(mf.group(2)), mf.group(3) or ""
                        if fdoc.startswith("//"):
                            out.append(f"    {ftype} {fname}; ///< {escape_go_line_comment(fdoc[2:].strip())}")
                        else:
                            out.append(f"    {ftype} {fname};")
                    else:
                        pending_field_doc = []
                i += 1
            continue

        m_if = RE_TYPE_IFACE.match(line)
        if m_if:
            iname = m_if.group(1)
            out.append(f"class {iname} {{")
            out.append("public:")
            i += 1
            pending_mdoc = []
            while i < n and lines[i].strip() != "}":
                ms = lines[i].strip()
                if ms.startswith("//"):
                    pending_mdoc.append(f"    /// {escape_go_line_comment(ms[2:].strip())}")
                elif "(" in ms:
                    out.extend(pending_mdoc)
                    pending_mdoc = []
                    mname = ms[: ms.index("(")].strip()
                    p_raw, ret = split_sig_rest(ms[ms.index("(") + 1 :])
                    out.append(f"    virtual {ret} {mname}({format_go_params(p_raw)}) = 0;")
                else:
                    pending_mdoc = []
                i += 1
            out.append("};")
            i += 1
            continue

        m_al = RE_TYPE_ALIAS.match(line)
        if m_al and "struct" not in stripped and "interface" not in stripped:
            tname, target = m_al.group(1), sanitize_type(m_al.group(2))
            out.append(f"typedef {target} {tname};")
            i += 1
            continue

        if stripped.startswith("func "):
            sig_lines = [stripped]
            while "{" not in sig_lines[-1] and i + 1 < n:
                i += 1
                sig_lines.append(lines[i].strip())
            joined = " ".join(sig_lines)

            mm = RE_METHOD.match(joined)
            mf = RE_FUNC.match(joined)
            if mm:
                recv, mname, rest = mm.group(1), mm.group(2), mm.group(3)
                p_raw, ret = split_sig_rest(rest)
                out.append(f"{ret} {recv}_{mname}({recv}* self{', ' if p_raw else ''}{format_go_params(p_raw)});")
            elif mf:
                fname, rest = mf.group(1), mf.group(2)
                p_raw, ret = split_sig_rest(rest)
                out.append(f"{ret} {fname}({format_go_params(p_raw)});")

            brace_balance = 0
            in_str = None
            for idx_ch, ch in enumerate(joined):
                if in_str:
                    if ch == in_str and (idx_ch == 0 or joined[idx_ch - 1] != "\\"):
                        in_str = None
                elif ch in ('"', "`"):
                    in_str = ch
                elif ch == "{":
                    brace_balance += 1
                elif ch == "}":
                    brace_balance -= 1

            i += 1
            while i < n and brace_balance > 0:
                bl = lines[i]
                in_s = None
                jch = 0
                while jch < len(bl):
                    ch = bl[jch]
                    if not in_s and ch == "/" and jch + 1 < len(bl) and bl[jch + 1] == "/":
                        break
                    if in_s:
                        if ch == in_s and (jch == 0 or bl[jch - 1] != "\\"):
                            in_s = None
                    elif ch in ('"', "`"):
                        in_s = ch
                    elif ch == "{":
                        brace_balance += 1
                    elif ch == "}":
                        brace_balance -= 1
                    jch += 1
                i += 1
            continue

        i += 1

    if ns_opened:
        out.append("}")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.stdout.write(transform_go_file(sys.argv[1]))
