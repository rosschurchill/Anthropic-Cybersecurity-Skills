#!/usr/bin/env python3
"""Fail the build when a skill script cannot run safely: it will not parse, can hang, or trusts
anything on the wire.

WHY THIS EXISTS
    AGENTS.md says "Scripts must run." Nothing checked it. A sweep of all 1,067 skill scripts
    on 2026-12-08 found 177 problems:
      - 1 script that does not parse on Python < 3.12 (a backslash inside an f-string
        expression), so the skill's tool could not start on most installed Pythons;
      - 28 HTTP calls with no timeout, which hang forever on a host that accepts the
        connection and never answers;
      - 2 calls with timeout= passed to dict.get() instead of the HTTP call: a TypeError
        the moment the line runs - an earlier "add timeouts" pass put it on the wrong call;
      - 145 places that switch TLS checks off. Some are right: a scanner probing a target
        or a tool inspecting a certificate must not verify. Others sent API keys and
        passwords (QRadar, MISP, Palo Alto, Splunk SOAR, GoPhish, Nessus, Harbor) to a
        server nobody had verified, because a verify_ssl=False default always applied;
      - 1 pickle.load of a user-supplied file, which runs any code inside it.

    Do not "fix" a scanner by forcing TLS on. Measured on testing-for-broken-access-control
    against a self-signed target: with verification on it reported 0 findings and exit 0,
    because each refused certificate was caught as an ordinary request error. Mark it instead.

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
      tls         no verify=False (any *verify keyword), `x.verify = False`, verify_ssl=False
                  parameter default, ssl._create_unverified_context(), or check_hostname /
                  CERT_NONE switched off outside an `if` (under `if not verify_ssl:` it is the
                  caller's choice). Use TLS_VERIFY, which honours SKIP_TLS_VERIFY=true. A file
                  carrying `# lint: target-scanner` (it probes a target or inspects a
                  certificate, so TLS checks off is its job) is exempt from this rule only
      pickle      no pickle.load / pickle.loads unless the line is marked
                  `# lint: trusted-pickle` next to a guard that makes the user vouch for it

USAGE
    python3 tools/lint-scripts.py              # exit 1 on any finding
    python3 tools/lint-scripts.py --self-test  # prove each rule fires on a bad sample
"""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request"}
PICKLE_MARK = "# lint: trusted-pickle"
TARGET_MARK = "# lint: target-scanner"
VERIFY_PARAM = re.compile(r"(^|_)(verify|ssl_verify|verify_ssl|verify_tls|tls_verify)($|_)", re.I)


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
    # under `if not verify_ssl:` / `if insecure:` TLS off is the caller's choice, not a default.
    # Only an `if` that tests such a flag counts: `if __name__ == "__main__":` does not.
    conditional = {c for i in ast.walk(tree) if isinstance(i, ast.If)
                   and re.search(r"verify|insecure|ssl|tls", ast.unparse(i.test), re.I)
                   for c in ast.walk(i)}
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
        if isinstance(n, ast.Assign) and n not in conditional:
            tgt = [ast.unparse(t) for t in n.targets]
            val = ast.unparse(n.value)
            if (any(t.endswith("check_hostname") for t in tgt) and val == "False") or \
                    (any(t.endswith("verify_mode") for t in tgt) and "CERT_NONE" in val):
                out.append((n.lineno, "tls", "SSL context verification switched off unconditionally; "
                                             "put it under `if not TLS_VERIFY:`"))
        if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("_create_unverified_context"):
            out.append((n.lineno, "tls", "ssl._create_unverified_context(); use a default context"))
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = n.args
            pairs = list(zip(a.args[len(a.args) - len(a.defaults):], a.defaults)) + \
                [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
            for arg, d in pairs:
                if VERIFY_PARAM.search(arg.arg) and isinstance(d, ast.Constant) and d.value is False:
                    out.append((d.lineno, "tls", f"parameter {arg.arg}=False: callers that omit it get no "
                                                 "TLS checks; default to TLS_VERIFY"))
    if TARGET_MARK in src:  # a target scanner or certificate inspector: TLS off is its job
        out = [o for o in out if o[1] != "tls"]
    return sorted(set(out))


SAMPLES = {
    "parse":     'x = f"{"\\n".join(a)}"\n',
    "timeout":   "import requests\nrequests.get(url)\n",
    "session":   "import requests\ns = requests.Session()\ns.post(url, json=d)\n",
    "misplaced": "import requests\nrequests.get(u, timeout=5).json().get('data', [], timeout=30)\n",
    "tls":       "import requests\nrequests.get(u, timeout=5, verify=False)\n",
    "tls-attr":  "import requests\ns = requests.Session()\ns.verify = False\n",
    "pickle":    "import pickle\nm = pickle.load(f)\n",
    "tls-ctx":   "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE\n",
    "tls-unv":   "import ssl\nctx = ssl._create_unverified_context()\n",
    "tls-main":  "import ssl\nif __name__ == '__main__':\n    ctx = ssl.create_default_context()\n    ctx.check_hostname = False\n",
    "tls-param": "class C:\n    def __init__(self, host, verify_ssl=False):\n        self.v = verify_ssl\n",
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
    "def connect(host, verify_ssl=TLS_VERIFY):\n"
    "    ctx = ssl.create_default_context()\n"
    "    if not verify_ssl:\n"
    "        ctx.check_hostname = False\n"
    "        ctx.verify_mode = ssl.CERT_NONE\n"
)
# A marked target scanner may switch TLS off; nothing else is exempted by the mark.
SCANNER = (f"{TARGET_MARK} - probes a target\nimport requests\n"
           "requests.get(u, timeout=5, verify=False)\nrequests.get(u)\n")


def self_test():
    ok = True
    expect = {"parse": "parse", "timeout": "timeout", "session": "timeout", "misplaced": "misplaced",
              "tls": "tls", "tls-attr": "tls", "pickle": "pickle",
              "tls-ctx": "tls", "tls-unv": "tls", "tls-param": "tls", "tls-main": "tls"}
    for key, src in SAMPLES.items():
        rules = {r for _, r, _ in lint_source(src)}
        hit = expect[key] in rules
        ok &= hit
        print(f"{'PASS' if hit else 'FAIL'} {key}: expected {expect[key]}, got {sorted(rules) or 'nothing'}")
    clean = lint_source(CLEAN)
    ok &= not clean
    print(f"{'PASS' if not clean else 'FAIL'} clean sample has no findings: {clean or 'none'}")
    rules = [r for _, r, _ in lint_source(SCANNER)]
    hit = rules == ["timeout"]
    ok &= hit
    print(f"{'PASS' if hit else 'FAIL'} marked scanner: TLS exempt, timeout still enforced: {rules}")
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
