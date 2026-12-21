"""Explainable code review engine.

Default mode is plain-Python static analysis: Python's own ``ast`` module
for Python code, plus generic text checks for JavaScript/Java. Every
finding explains *why* it matters and suggests a fix — no black box.

Optional OpenAI mode (when OPENAI_API_KEY is set) asks an LLM for extra
review comments with a strict JSON prompt. It is implemented but was not
live-tested during development; local analysis is the tested default and
is always used as the fallback.
"""
from __future__ import annotations

import ast
import json
import os
import re
import urllib.request
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}
SEVERITY_PENALTY = {"high": 15, "medium": 7, "low": 2}

SECRET_RE = re.compile(
    r"""(?ix)\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key)\b\s*[:=]\s*['"][^'"]{3,}['"]"""
)
SQL_RE = re.compile(r"(?i)\b(select|insert\s+into|update|delete\s+from)\b")
TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")


@dataclass
class Finding:
    severity: str  # high | medium | low
    line: int
    category: str  # security | bug | style | maintainability
    title: str
    explanation: str
    suggestion: str
    code: str = ""


def _finding(sev, line, cat, title, expl, sugg, lines):
    code = lines[line - 1].strip() if 1 <= line <= len(lines) else ""
    return Finding(sev, line, cat, title, expl, sugg, code[:120])


# ---------------------------------------------------------------- Python AST
class _PythonReviewer(ast.NodeVisitor):
    def __init__(self, source: str):
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self.imported: dict[str, int] = {}   # name -> line
        self.used: set[str] = set()
        self.assigned: dict[str, int] = {}
        self.loaded: set[str] = set()
        self.formatted_sql_vars: set[str] = set()

    def add(self, *a):
        self.findings.append(_finding(*a, self.lines))

    # -- names ---------------------------------------------------------
    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.id)
            self.loaded.add(node.id)
        elif isinstance(node.ctx, ast.Store):
            self.assigned.setdefault(node.id, node.lineno)
        self.generic_visit(node)

    def visit_Attribute(self, node):
        # root name of attribute chain counts as used
        n = node
        while isinstance(n, ast.Attribute):
            n = n.value
        if isinstance(n, ast.Name):
            self.used.add(n.id)
        self.generic_visit(node)

    def visit_Import(self, node):
        for a in node.names:
            self.imported[(a.asname or a.name).split(".")[0]] = node.lineno

    def visit_ImportFrom(self, node):
        for a in node.names:
            if a.name != "*":
                self.imported[a.asname or a.name] = node.lineno
            else:
                self.add("medium", node.lineno, "style", "Wildcard import",
                         "`from x import *` hides where names come from and can silently overwrite your own variables.",
                         "Import names explicitly: `from x import name1, name2`.")

    def visit_Assign(self, node):
        # query = f"SELECT ... {x}"  -> remember for execute(query) check
        if isinstance(node.value, (ast.JoinedStr, ast.BinOp)):
            text = ast.dump(node.value)
            if SQL_RE.search(text):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.formatted_sql_vars.add(tgt.id)
        self.generic_visit(node)

    # -- dangerous calls ----------------------------------------------
    def visit_Call(self, node):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else "")
        if name in ("eval", "exec"):
            self.add("high", node.lineno, "security", f"Use of {name}()",
                     f"{name}() runs arbitrary code. If any part of the input comes from a user, it is remote code execution.",
                     "Parse data safely instead (e.g. json.loads, ast.literal_eval) or use a dispatch dict.")
        if name == "print":
            self.add("low", node.lineno, "style", "print() debugging left in",
                     "print() statements are fine while debugging but noisy in production and can't be filtered by level.",
                     "Use the logging module: `logger.info(...)` / `logger.debug(...)`.")
        if name in ("execute", "executemany", "raw") and node.args:
            arg = node.args[0]
            is_formatted = isinstance(arg, (ast.JoinedStr, ast.BinOp)) or (
                isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute)
                and arg.func.attr == "format") or (
                isinstance(arg, ast.Name) and arg.id in self.formatted_sql_vars)
            if is_formatted:
                self.add("high", node.lineno, "security", "SQL built with string formatting",
                         "Formatting values into a SQL string is the classic SQL-injection hole.",
                         "Use parameterised queries: `cursor.execute('... WHERE id = ?', (user_id,))`.")
        self.generic_visit(node)

    # -- comparisons ----------------------------------------------------
    def visit_Compare(self, node):
        for op, comp in zip(node.ops, node.comparators):
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and comp.value is None:
                self.add("medium", node.lineno, "bug", "Comparing to None with ==",
                         "`== None` can be overridden by an object's __eq__ and give surprising results.",
                         "Use `is None` / `is not None`.")
            if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(comp, ast.Constant) and isinstance(comp.value, bool):
                self.add("low", node.lineno, "style", "Comparing to True/False with ==",
                         "Comparing to a boolean literal is redundant and can misfire with truthy values.",
                         "Use the value directly: `if flag:` or `if not flag:`.")
        self.generic_visit(node)

    # -- exception handling --------------------------------------------
    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.add("high", node.lineno, "bug", "Bare except:",
                     "A bare `except:` catches everything — including KeyboardInterrupt and real bugs — and hides failures silently.",
                     "Catch the specific exception you expect, e.g. `except ValueError:`, and log it.")
        elif isinstance(node.type, ast.Name) and node.type.id == "Exception":
            body_is_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
            if body_is_pass:
                self.add("medium", node.lineno, "bug", "Exception silently swallowed",
                         "`except Exception: pass` makes failures invisible; debugging becomes guesswork.",
                         "At minimum log the exception, or handle the specific error you expect.")
        self.generic_visit(node)

    # -- functions ------------------------------------------------------
    def visit_FunctionDef(self, node):
        self._check_function(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def _check_function(self, node):
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d]
        for d in defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                self.add("high", d.lineno, "bug", "Mutable default argument",
                         "A list/dict default is created once and shared across every call, so state leaks between calls — a famous Python gotcha.",
                         "Use `None` as the default and create the value inside the function.")
        length = (node.end_lineno or node.lineno) - node.lineno + 1
        if length > 50:
            self.add("medium", node.lineno, "maintainability", f"Long function ({length} lines)",
                     "Functions over ~50 lines usually do more than one job and are hard to test and review.",
                     "Split it into smaller helpers, one responsibility each.")
        depth = self._max_depth(node)
        if depth >= 4:
            self.add("medium", node.lineno, "maintainability", f"Deep nesting ({depth} levels)",
                     "Deeply nested if/for blocks are hard to follow and easy to break.",
                     "Use guard clauses / early returns to flatten the logic.")
        if ast.get_docstring(node) is None and not node.name.startswith("_"):
            self.add("low", node.lineno, "style", f"Missing docstring: {node.name}()",
                     "A one-line docstring tells the next reader (often future you) what this function is for.",
                     'Add a short docstring: """What it does, in one line."""')
        args = node.args.args + node.args.kwonlyargs
        if args and all(a.annotation is None for a in args) and node.returns is None \
                and not node.name.startswith("_"):
            self.add("low", node.lineno, "style", f"No type hints: {node.name}()",
                     "Type hints catch whole classes of bugs before runtime and make code self-documenting.",
                     "Annotate parameters and return value, e.g. `def f(x: int) -> str:`.")
        # division without an obvious guard in the same function
        for sub in ast.walk(node):
            if isinstance(sub, ast.BinOp) and isinstance(sub.op, (ast.Div, ast.Mod)) \
                    and isinstance(sub.right, ast.Name):
                guarded = any(isinstance(n, ast.Compare) and
                              any(isinstance(c, ast.Name) and c.id == sub.right.id for c in [n.left] + n.comparators)
                              for n in ast.walk(node))
                if not guarded:
                    self.add("low", sub.lineno, "bug", "Division by a variable with no zero check",
                             f"If `{sub.right.id}` can be 0, this raises ZeroDivisionError at runtime.",
                             f"Check first: `if {sub.right.id} == 0: ...` or catch ZeroDivisionError.")

    @staticmethod
    def _max_depth(node, depth=0):
        best = depth
        for child in ast.iter_child_nodes(node):
            d = depth + 1 if isinstance(child, (ast.If, ast.For, ast.While, ast.With, ast.Try)) else depth
            best = max(best, _PythonReviewer._max_depth(child, d))
        return best

    def finish(self):
        for name, line in self.imported.items():
            if name not in self.used:
                self.add("low", line, "style", f"Unused import: {name}",
                         "Unused imports add noise and can hide missing-dependency problems.",
                         f"Remove the import of `{name}` if it isn't needed.")
        for name, line in self.assigned.items():
            if name not in self.loaded and not name.startswith("_") and len(name) > 1:
                self.add("low", line, "style", f"Variable assigned but never used: {name}",
                         "A value that is computed and never read is often a leftover or a bug (wrong variable name?).",
                         f"Remove `{name}`, or check whether you meant to use it.")
        return self.findings


def _text_checks(source: str, language: str) -> list[Finding]:
    lines = source.splitlines()
    out: list[Finding] = []
    for i, line in enumerate(lines, 1):
        if SECRET_RE.search(line):
            out.append(_finding("high", i, "security", "Hardcoded secret in code",
                                "Passwords/API keys committed to source code leak through git history, logs, and screenshots — and can't be rotated easily.",
                                "Read secrets from environment variables or a secrets manager, and rotate this one.", lines))
        if TODO_RE.search(line):
            out.append(_finding("low", i, "maintainability", "TODO/FIXME left in code",
                                "TODOs without an owner or ticket tend to live forever.",
                                "Turn it into a tracked issue, or resolve it before shipping.", lines))
        if language in ("javascript", "java"):
            if re.search(r"\bconsole\.log\s*\(", line) or "System.out.println" in line:
                out.append(_finding("low", i, "style", "Debug output left in",
                                    "Debug prints are noisy in production and can't be filtered by level.",
                                    "Use a logger instead.", lines))
            if language == "javascript" and re.search(r"[^=!<>]==[^=]", line):
                out.append(_finding("medium", i, "bug", "Loose equality (==) in JavaScript",
                                    "`==` coerces types, so `0 == ''` and `null == undefined` are true — a common source of surprises.",
                                    "Use strict equality `===` / `!==`.", lines))
            if re.search(r"\beval\s*\(", line):
                out.append(_finding("high", i, "security", "Use of eval()",
                                    "eval() runs arbitrary code; with user input that is code injection.",
                                    "Parse data safely (JSON.parse) or use a dispatch table.", lines))
            if SQL_RE.search(line) and ("+" in line or "${" in line or "format(" in line):
                out.append(_finding("high", i, "security", "SQL built with string concatenation",
                                    "Concatenating values into SQL is the classic SQL-injection hole.",
                                    "Use parameterised queries / prepared statements.", lines))
    return out


def review_code(source: str, language: str = "python") -> dict:
    language = (language or "python").lower()
    if language in ("js", "ts", "typescript"):
        language = "javascript"
    findings: list[Finding] = []
    syntax_error = None
    if language == "python":
        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            syntax_error = f"Line {e.lineno}: {e.msg}"
            findings.append(_finding("high", e.lineno or 1, "bug", "Syntax error",
                                     "Python can't parse this code, so nothing else can run until it's fixed.",
                                     "Fix the syntax at this line, then re-run the review.",
                                     source.splitlines()))
        else:
            reviewer = _PythonReviewer(source)
            reviewer.visit(tree)
            findings.extend(reviewer.finish())
    findings.extend(_text_checks(source, language))
    # de-dupe identical findings
    seen, unique = set(), []
    for f in findings:
        key = (f.line, f.title)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    unique.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.line))
    counts = {s: sum(1 for f in unique if f.severity == s) for s in SEVERITY_ORDER}
    score = max(0, 100 - sum(SEVERITY_PENALTY[f.severity] for f in unique))
    if not unique:
        verdict = "Clean code — no issues found by these checks. Nice work! 🎉"
    elif counts["high"]:
        verdict = "Needs attention: fix the high-severity issues first."
    elif counts["medium"]:
        verdict = "Mostly fine — a few things worth fixing."
    else:
        verdict = "Good shape — only small polish items."
    lines = [l for l in source.splitlines() if l.strip()]
    return {
        "language": language,
        "mode": "local-analysis",
        "score": score,
        "verdict": verdict,
        "counts": counts,
        "total_findings": len(unique),
        "lines_of_code": len(lines),
        "syntax_error": syntax_error,
        "findings": [asdict(f) for f in unique],
    }


# ------------------------------------------------------- optional OpenAI mode
def review_with_openai(source: str, language: str) -> dict | None:
    """Extra LLM comments. Implemented, NOT live-tested; caller falls back."""
    key = os.environ.get("OPENAI_API_KEY")
    if not key:
        return None
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    prompt = (
        "You are a senior code reviewer. Review this " + language + " code and "
        "return ONLY JSON: {\"findings\": [{\"severity\": \"high|medium|low\", "
        "\"line\": int, \"category\": \"security|bug|style|maintainability\", "
        "\"title\": str, \"explanation\": str, \"suggestion\": str}]}. "
        "Only report real issues with correct line numbers.\n\n" + source[:12000]
    )
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=json.dumps({"model": model, "temperature": 0,
                         "messages": [{"role": "user", "content": prompt}]}).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
        text = data["choices"][0]["message"]["content"]
        parsed = json.loads(text[text.index("{"):text.rindex("}") + 1])
        extra = []
        lines = source.splitlines()
        for item in parsed.get("findings", []):
            sev = item.get("severity", "low")
            if sev not in SEVERITY_ORDER:
                sev = "low"
            extra.append(_finding(sev, int(item.get("line", 1)),
                                  str(item.get("category", "style")),
                                  str(item.get("title", "Review comment")),
                                  str(item.get("explanation", "")),
                                  str(item.get("suggestion", "")), lines))
        return {"extra_findings": [asdict(f) for f in extra]}
    except Exception:
        return None
