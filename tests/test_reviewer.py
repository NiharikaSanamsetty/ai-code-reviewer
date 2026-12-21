"""Tests for the review engine. Run: python -m tests.test_reviewer (or pytest)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.reviewer import review_code  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def titles(result):
    return [f["title"] for f in result["findings"]]


def test_mutable_default():
    r = review_code("def f(x, acc=[]):\n    acc.append(x)\n    return acc\n")
    assert any("Mutable default" in t for t in titles(r))


def test_bare_except_and_eval():
    r = review_code("try:\n    eval('1+1')\nexcept:\n    pass\n")
    assert any("eval" in t for t in titles(r))
    assert any("Bare except" in t for t in titles(r))


def test_hardcoded_secret():
    r = review_code('password = "supersecret123"\nprint(password)\n')
    f = [x for x in r["findings"] if "secret" in x["title"].lower()]
    assert f and f[0]["severity"] == "high" and f[0]["line"] == 1


def test_sql_formatting():
    code = "def q(cur, uid):\n    cur.execute(f'SELECT * FROM t WHERE id={uid}')\n"
    assert any("SQL" in t for t in titles(review_code(code)))


def test_equals_none():
    code = "def f(x):\n    return x == None\n"
    assert any("None" in t for t in titles(review_code(code)))


def test_unused_import_and_variable():
    code = "import os\n\ndef f():\n    total = 5\n    return 1\n"
    ts = titles(review_code(code))
    assert any("Unused import" in t for t in ts)
    assert any("never used" in t for t in ts)


def test_syntax_error_reported():
    r = review_code("def broken(:\n")
    assert r["syntax_error"] and r["counts"]["high"] >= 1


def test_clean_sample_scores_high():
    code = (ROOT / "sample" / "clean_code.py").read_text()
    r = review_code(code)
    assert r["total_findings"] == 0, r["findings"]
    assert r["score"] == 100


def test_buggy_sample_catches_the_big_ones():
    code = (ROOT / "sample" / "buggy_code.py").read_text()
    r = review_code(code)
    ts = " | ".join(titles(r))
    for needle in ("secret", "Mutable default", "SQL", "Bare except", "eval", "None"):
        assert needle.lower() in ts.lower(), needle
    assert r["counts"]["high"] >= 4
    assert r["score"] < 60
    # every finding is complete
    for f in r["findings"]:
        assert f["severity"] in ("high", "medium", "low")
        assert f["line"] >= 1 and f["explanation"] and f["suggestion"]


def test_javascript_checks():
    code = "const password = 'abc12345';\nif (x == null) { console.log(eval(y)); }\n"
    ts = " | ".join(titles(review_code(code, "javascript")))
    assert "secret" in ts.lower() and "Loose equality" in ts and "eval" in ts


def test_long_function_and_nesting():
    body = "\n".join(f"    x{i} = {i}" for i in range(55))
    r = review_code(f"def big():\n{body}\n    return x0\n")
    assert any("Long function" in t for t in titles(r))
    nested = "def f(a):\n    if a:\n        for i in a:\n            while i:\n                if i > 1:\n                    print(i)\n"
    assert any("Deep nesting" in t for t in titles(review_code(nested)))


def test_empty_code_is_clean():
    r = review_code("\n# just a comment\n")
    assert r["score"] == 100


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} tests passed")
    sys.exit(1 if failed else 0)
