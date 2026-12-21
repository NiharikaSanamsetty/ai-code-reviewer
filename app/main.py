"""AI Code Reviewer — FastAPI app.

Runs locally with no API key (AST + rule-based analysis). If
OPENAI_API_KEY is set, extra LLM review comments are merged in; that
mode is implemented but was not live-tested, and any failure falls back
to local analysis.
"""
from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from app.reviewer import review_code, review_with_openai

ROOT = Path(__file__).resolve().parent.parent
app = FastAPI(title="AI Code Reviewer")

SAMPLES = {"buggy": "buggy_code.py", "clean": "clean_code.py"}
EXT_LANG = {".py": "python", ".js": "javascript", ".ts": "javascript", ".java": "java"}


class ReviewRequest(BaseModel):
    code: str
    language: str = "python"


def _review(code: str, language: str) -> dict:
    result = review_code(code, language)
    if os.environ.get("OPENAI_API_KEY"):
        extra = review_with_openai(code, language)
        if extra and extra["extra_findings"]:
            result["findings"].extend(extra["extra_findings"])
            result["total_findings"] = len(result["findings"])
            result["mode"] = "local-analysis + openai (not live-tested)"
    return result


@app.get("/")
def home():
    return FileResponse(ROOT / "static" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok",
            "mode": "openai+local" if os.environ.get("OPENAI_API_KEY") else "local-analysis",
            "samples": sorted(SAMPLES)}


@app.post("/api/review")
def review(req: ReviewRequest):
    if not req.code.strip():
        return JSONResponse({"error": "Paste some code first."}, status_code=400)
    return _review(req.code, req.language)


@app.post("/api/review/file")
async def review_file(file: UploadFile = File(...), language: str = Form("auto")):
    raw = await file.read()
    try:
        code = raw.decode("utf-8")
    except UnicodeDecodeError:
        return JSONResponse({"error": "File must be UTF-8 text code."}, status_code=400)
    if language == "auto":
        language = EXT_LANG.get(Path(file.filename or "").suffix.lower(), "python")
    result = _review(code, language)
    result["filename"] = file.filename
    result["code"] = code
    return result


@app.post("/api/sample/{name}")
def sample(name: str):
    if name not in SAMPLES:
        return JSONResponse({"error": "Unknown sample."}, status_code=404)
    code = (ROOT / "sample" / SAMPLES[name]).read_text()
    result = _review(code, "python")
    result["code"] = code
    result["language"] = "python"
    return result
