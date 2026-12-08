#!/usr/bin/env python3
"""Fail the build when a skill script cannot run safely: it will not parse, can hang, or trusts
anything on the wire.

WHY THIS EXISTS
    AGENTS.md says "Scripts must run." Nothing checked it. A sweep of all 1,077 scripts on
    2026-12-08 found:
      - 1 script that does not parse on Python < 3.12 (a backslash inside an f-string
        expression), so the skill's tool could not start on most installed Pythons;
      - 31 HTTP calls with no timeout, which hang forever on a host that accepts the
        connection and never answers;
      - 2 calls with timeout= passed to dict.get() instead of the HTTP call: a TypeError
        the moment the line runs - an earlier "add timeouts" pass put it on the wrong call;
      - 109 calls hard-coding verify=False, so every HTTPS request accepted any certificate,
        when 27 other scripts already used an opt-out (SKIP_TLS_VERIFY=true);
      - 1 pickle.load of a user-supplied file, which runs any code inside it.

HOW IT WORKS
    Every skills/**/*.py is parsed with the ast module - never imported, never run - and
    walked for five rules. It reads the code, not the text, so a rule never fires on a
    string or a comment.

      parse       the file parses, and no f-string expression contains a backslash (legal
                  from Python 3.12, a SyntaxError before it - so this is checked even when
                  the linter itself runs on 3.12+)
      timeout     requests.<verb>() and calls on a requests.Session() pass timeout=
                  (a **kwargs splat is trusted to carry one)
      misplaced   timeout= / verify= is not passed to .get() on a .json() result, a dict
                  literal or a subscript
      tls         no verify=False (any *verify keyword) and no `x.verify = False`;
                  use verify=TLS_VERIFY, which honours SKIP_TLS_VERIFY=true
      pickle      no pickle.load / pickle.loads unless the line is marked
                  `# lint: trusted-pickle` next to a guard that makes the user vouch for it

USAGE
    python3 tools/lint-scripts.py              # exit 1 on any finding
    python3 tools/lint-scripts.py --self-test  # prove each rule fires on a bad sample
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}
PICKLE_MARK = "# lint: trusted-pickle"


def session_targets(tree):
    """Names and attribute names the file assigns from requests.Session()."""
    names, attrs = set(), set()
    for n in ast.walk(tree):
        pairs = []
        if isinstance(n, ast.Assign):
            pairs = [(t, n.value) for t in n.targets]
        elif isinstance(n, ast.AnnAssign) and n.value is not None:
            pairs = [(n.target, n.value)]
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            pairs = [(n.optional_vars, n.context_expr)]
        for t, val in pairs:
            if (isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute)
                    and isinstance(val.func.value, ast.Name) and val.func.value.id == "requests"
                    and val.func.attr in ("Session", "session")):
                if isinstance(t, ast.Name):
                    names.add(t.id)
                elif isinstance(t, ast.Attribute):
                    attrs.add(t.attr)
    return names, attrs


def lint_source(src, name="<src>"):
    """Return [(line, rule, message)] for one file's source."""
    try:
        tree = ast.parse(src, filename=name)
    except SyntaxError as e:
        return [(e.lineno or 0, "parse", e.msg)]
    out = []
    lines = src.splitlines()
    names, attrs = session_targets(tree)
    for n in ast.walk(tree):
        if isinstance(n, ast.JoinedStr):
            for part in n.values:
                if isinstance(part, ast.FormattedValue):
                    seg = ast.get_source_segment(src, part.value) or ""
                    if "\\" in seg:
                        out.append((n.lineno, "parse",
                                    "backslash inside an f-string expression: a SyntaxError before Python 3.12"))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            v, verb = n.func.value, n.func.attr
            is_http = verb in VERBS and (
                (isinstance(v, ast.Name) and (v.id == "requests" or v.id in names))
                or (isinstance(v, ast.Attribute) and v.attr in attrs))
            if is_http and not any(k.arg == "timeout" or k.arg is None for k in n.keywords):
                out.append((n.lineno, "timeout", f"{ast.unparse(n.func)}() has no timeout="))
            if verb == "get" and any(k.arg in ("timeout", "verify") for k in n.keywords) and (
                    (isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "json")
                    or isinstance(v, (ast.Dict, ast.Subscript))):
                out.append((n.lineno, "misplaced", "timeout=/verify= passed to a dict .get(): TypeError at runtime"))
            if (isinstance(v, ast.Name) and v.id == "pickle" and verb in ("load", "loads")
                    and PICKLE_MARK not in lines[n.lineno - 1]):
                out.append((n.lineno, "pickle", "pickle.load runs code from the file; guard it and mark the line"))
        if isinstance(n, ast.keyword) and n.arg and n.arg.endswith("verify") \
                and isinstance(n.value, ast.Constant) and n.value.value is False:
            out.append((n.value.lineno, "tls", f"{n.arg}=False; use verify=TLS_VERIFY (SKIP_TLS_VERIFY=true opts out)"))
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and n.value.value is False \
                and any(isinstance(t, ast.Attribute) and t.attr == "verify" for t in n.targets):
            out.append((n.lineno, "tls", ".verify = False; use TLS_VERIFY"))
    return sorted(set(out))


SAMPLES = {
    "parse":     'x = f"{"\\n".join(a)}"\n',
    "timeout":   "import requests\nrequests.get(url)\n",
    "session":   "import requests\ns = requests.Session()\ns.post(url, json=d)\n",
    "misplaced": "import requests\nrequests.get(u, timeout=5).json().get('data', [], timeout=30)\n",
    "tls":       "import requests\nrequests.get(u, timeout=5, verify=False)\n",
    "tls-attr":  "import requests\ns = requests.Session()\ns.verify = False\n",
    "pickle":    "import pickle\nm = pickle.load(f)\n",
}
CLEAN = (
    "import os, pickle, requests\n"
    'TLS_VERIFY = os.environ.get("SKIP_TLS_VERIFY", "").lower() != "true"\n'
    "requests.get(u, timeout=30, verify=TLS_VERIFY)\n"
    "requests.post(u, **kw)\n"
    "self_requests = {}\nself_requests.get(k)\n"
    "cfg = {}.get('a', None)\n"
    'doc = "requests.get(url, verify=False)"\n'
    f"m = pickle.load(f)  {PICKLE_MARK}\n"
)


def self_test():
    ok = True
    expect = {"parse": "parse", "timeout": "timeout", "session": "timeout", "misplaced": "misplaced",
              "tls": "tls", "tls-attr": "tls", "pickle": "pickle"}
    for key, src in SAMPLES.items():
        rules = {r for _, r, _ in lint_source(src)}
        hit = expect[key] in rules
        ok &= hit
        print(f"{'PASS' if hit else 'FAIL'} {key}: expected {expect[key]}, got {sorted(rules) or 'nothing'}")
    clean = lint_source(CLEAN)
    ok &= not clean
    print(f"{'PASS' if not clean else 'FAIL'} clean sample has no findings: {clean or 'none'}")
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    files = sorted(p for p in (ROOT / "skills").rglob("*.py"))
    findings = 0
    for p in files:
        for line, rule, msg in lint_source(p.read_text(encoding="utf-8"), str(p)):
            findings += 1
            print(f"{p.relative_to(ROOT)}:{line}: [{rule}] {msg}")
    print(f"lint-scripts: {len(files)} scripts, {findings} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
