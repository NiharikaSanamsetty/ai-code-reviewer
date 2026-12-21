# AI Code Reviewer

Paste code, get a review. This app reads Python code the way a careful
senior engineer would — using Python's own **AST (abstract syntax tree)**
— and reports bugs, security holes, and style issues, each with a
**severity, line number, plain-English explanation, and a suggested fix**.
JavaScript and Java get generic security/style checks too.

It runs **with no API key at all**: explainable static analysis in plain
Python, so every finding can be traced to a real rule, not a black box.
If you set an `OPENAI_API_KEY`, it optionally merges in extra LLM review
comments.

> Demo instantly: start the app, click **Try buggy sample** (it catches a
> hardcoded secret, SQL injection, a mutable default argument, `eval()`,
> a bare `except:`, and more), then **Try clean sample** for a 100/100.

## Screenshots

![AI Code Reviewer home screen](screenshots/01-home.png)

![Review findings with severities, explanations, and fixes](screenshots/02-review-findings.png)

![Clean code scoring 100/100](screenshots/03-clean-code.png)

---

## What it checks

**Security (high):** hardcoded passwords/API keys/secrets, SQL built with
string formatting (including `query = f"...{x}"` then `execute(query)`),
`eval()` / `exec()`

**Bugs:** mutable default arguments, bare `except:`, silently swallowed
exceptions, `== None`, division by an unchecked variable, syntax errors

**Maintainability:** long functions (>50 lines), deep nesting (4+ levels),
TODO/FIXME left in code

**Style (low):** unused imports, variables assigned but never used,
wildcard imports, `print()` debugging, missing docstrings, missing type
hints, `== True/False`

**JavaScript/Java (generic checks):** hardcoded secrets, `eval()`,
SQL string concatenation, `console.log` / `System.out.println`,
JavaScript loose equality (`==`)

Every review returns a **score out of 100**, a plain-English verdict, and
findings sorted high → low severity. Clean code gets a clean result —
no invented issues.

## Stack (what the code actually uses)

| Piece | Technology |
|---|---|
| Backend API | Python 3.10+ with **FastAPI** + Uvicorn |
| Python analysis | Standard-library **`ast`** module (`app/reviewer.py`) |
| JS/Java analysis | Regex-based generic checks in plain Python |
| Review (optional) | OpenAI chat model (`gpt-4o-mini` by default) with a strict JSON prompt, via the standard library |
| Frontend | Plain HTML/CSS/JavaScript, no build step |
| Tests | Plain-Python test script, also pytest-compatible (12 tests) |

**Not used yet (planned integrations):** LangChain, GitHub PR integration,
auto-fix patches, more languages, user accounts/history, cloud deployment.

> **Honesty note on OpenAI mode:** it is implemented (strict JSON prompt,
> fallback to local analysis on any error) but was **not live-tested**
> during development because no API key was used. Local AST analysis is
> the tested default.

## How it works, step by step (simple version)

Think of it like a spell-checker for code, but for logic: Python parses
your code into a tree of what it *means*, then rules walk that tree
looking for known-dangerous shapes.

```mermaid
flowchart LR
    A[Paste / upload code] --> B[Parse with ast]
    B --> C[Rule checks<br/>security · bugs · style]
    C --> D[Score + findings<br/>line, why, fix]
```

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 and click **Try buggy sample**.

Optional OpenAI mode: `cp .env.example .env`, set `OPENAI_API_KEY`, and
export it before starting (`export $(cat .env | xargs)`).

## API

- `GET /` — web UI
- `GET /api/health` — status + mode
- `POST /api/review` — `{"code": "...", "language": "python|javascript|java"}`
- `POST /api/review/file` — upload a `.py` / `.js` / `.ts` / `.java` file
- `POST /api/sample/buggy` · `POST /api/sample/clean` — demo samples

## Tests

```bash
python -m tests.test_reviewer   # 12 tests
```

## Future improvements

- GitHub pull-request integration (review a PR diff)
- One-click auto-fix patches for the safe findings
- More languages with real parsers
- LangChain-based multi-step review agent
