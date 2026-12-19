"""Shared helpers: host / path conditions from NetScaler expressions and F5 iRules."""

from __future__ import annotations

import re

from .model import Route

_FUNCS = r"(EQ|EQUALS|CONTAINS|STARTSWITH|ENDSWITH|CONTAINS_ANY|EQUALS_ANY|STARTSWITH_ANY|ENDSWITH_ANY)"
_MODS = r"((?:\.[A-Z_]+(?:\([^()\"]*\))?)*?)"
NS_HOST_RE = re.compile(r"(?:HOSTNAME(?:\.SERVER)?|HEADER\(\"host\"\)|SNI)" + _MODS + r"\." + _FUNCS + r"\(\"([^\"]*)\"\)",
                        re.I)
NS_PATH_RE = re.compile(r"\.(?:URL|PATH)(?:\.PATH(?:_AND_QUERY)?)?" + _MODS + r"\." + _FUNCS + r"\(\"([^\"]*)\"\)", re.I)


def _pattern(func: str, value: str, kind: str) -> str:
    func = func.upper().replace("_ANY", "")
    value = value.strip()
    if kind == "host":
        value = value.lower().rstrip(".")
    if func in ("EQ", "EQUALS"):
        return value
    if func == "STARTSWITH":
        return value + "*"
    if func == "ENDSWITH":
        return "*" + value
    return "*" + value + "*"


def ns_conditions(expr: str, patsets: dict[str, list[str]] | None = None) -> tuple[list[str], list[str]]:
    """Host and path patterns a NetScaler default-syntax expression matches on (OR-ed together)."""
    patsets = patsets or {}
    hosts: list[str] = []
    paths: list[str] = []
    for regex, kind, out in ((NS_HOST_RE, "host", hosts), (NS_PATH_RE, "path", paths)):
        for m in regex.finditer(expr or ""):
            func, value = m.group(2), m.group(3)
            values = patsets.get(value, patsets.get(value.lower(), [])) if func.upper().endswith("_ANY") else [value]
            for v in values:
                p = _pattern(func, v, kind)
                if p and p not in out:
                    out.append(p)
    return hosts, paths


# --------------------------------------------------------------------------- TCL (iRules)
def balanced(text: str, i: int, open_: str = "{", close: str = "}") -> tuple[str, int]:
    """``text[i] == open_`` -> (inner text, index after the closing bracket). Quotes / escapes honoured."""
    depth = 0
    j = i
    n = len(text)
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == open_:
            depth += 1
        elif ch == close:
            depth -= 1
            if depth == 0:
                return text[i + 1:j], j + 1
        j += 1
    return text[i + 1:], n


def tcl_words(text: str) -> list[str]:
    """Split a TCL list into words: ``{braced}``, ``"quoted"`` and bare words (comments dropped)."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "{":
            inner, i = balanced(text, i)
            out.append(inner)
            continue
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i + 1:j])
            i = j + 1
            continue
        j = i
        depth = 0
        while j < n and (depth or not text[j].isspace()):
            if text[j] == "[":
                depth += 1
            elif text[j] == "]":
                depth -= 1
            j += 1
        out.append(text[i:j])
        i = j
    return out


_POOL_RE = re.compile(r"(?:^|[\s;\[{])pool\s+(\"[^\"]+\"|[^\s;\]}]+)")
_HOST_CMP = re.compile(r"\[(?:string\s+tolower\s+)?\[?HTTP::host\]?\]\s*(equals|eq|==|starts_with|ends_with|contains|"
                       r"matches_glob)\s*\"?([^\s\"}]+)\"?", re.I)
_PATH_CMP = re.compile(r"\[(?:string\s+tolower\s+)?\[?HTTP::(?:uri|path)\]?\]\s*(equals|eq|==|starts_with|ends_with|"
                       r"contains|matches_glob)\s*\"?([^\s\"}]+)\"?", re.I)
_CMP_FUNC = {"equals": "EQ", "eq": "EQ", "==": "EQ", "starts_with": "STARTSWITH", "ends_with": "ENDSWITH",
             "contains": "CONTAINS", "matches_glob": "EQ"}


def _pool_of(body: str) -> str | None:
    m = _POOL_RE.search(body)
    return m.group(1).strip('"') if m else None


def _cmp(regex: re.Pattern, text: str, kind: str) -> list[str]:
    return [_pattern(_CMP_FUNC[m.group(1).lower()], m.group(2), kind) for m in regex.finditer(text)]


def irule_routes(text: str, name: str = "") -> list[Route]:
    """Routes an iRule selects pools by: ``if { [HTTP::host] equals "x" } { pool p }`` and
    ``switch [HTTP::host] { "x" { pool p } default { pool d } }``. Heuristic; unparsed logic is ignored."""
    routes: list[Route] = []
    for m in re.finditer(r"\b(if|elseif)\s*\{", text):
        cond, j = balanced(text, m.end() - 1)
        k = j
        while k < len(text) and text[k].isspace():
            k += 1
        if k >= len(text) or text[k] != "{":
            continue
        body, _ = balanced(text, k)
        pool = _pool_of(body.split("if", 1)[0] if re.search(r"\bif\s*\{", body) else body)
        hosts, paths = _cmp(_HOST_CMP, cond, "host"), _cmp(_PATH_CMP, cond, "path")
        if pool and (hosts or paths):
            routes.append(Route(name=name, hosts=hosts, paths=paths, pool=pool, expression=cond.strip()[:300]))
    for m in re.finditer(r"\bswitch\b([^{\n]*)\{", text):
        args = m.group(1)
        on_host = "HTTP::host" in args
        on_path = "HTTP::uri" in args or "HTTP::path" in args
        if not (on_host or on_path):
            continue
        body, _ = balanced(text, m.end() - 1)
        words = tcl_words(body)
        glob = "-glob" in args
        pending: list[str] = []
        for i in range(0, len(words) - 1, 2):
            pat, action = words[i], words[i + 1]
            if pat == "default":
                continue
            pending.append(pat if glob else pat)
            if action.strip() == "-":
                continue
            pool = _pool_of(action)
            if pool:
                vals = [p.lower() if on_host else p for p in pending]
                routes.append(Route(name=name, hosts=vals if on_host else [], paths=vals if on_path else [],
                                    pool=pool, expression=f"switch {args.strip()}"[:300]))
            pending = []
    return routes


def irule_default_pool(text: str) -> str | None:
    """``default { pool x }`` of a host switch."""
    m = re.search(r"\bdefault\s*\{([^{}]*)\}", text)
    return _pool_of(m.group(1)) if m else None
