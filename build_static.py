"""Build the explicitly allowlisted, frontend-only Vercel demonstration."""

from __future__ import annotations

import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
STATIC_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "manifest.json",
    "service-worker.js",
    "offline.html",
)


def build() -> None:
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir()
    for filename in STATIC_FILES:
        shutil.copy2(ROOT / filename, DIST / filename)
    (DIST / "config.js").write_text("window.FIRETRACK_DEMO = true;\n", encoding="utf-8")
    shutil.copytree(ROOT / "assets", DIST / "assets")
    print("Built frontend-only FIRETRACK demo into dist/. Backend, database, and uploads were excluded.")


if __name__ == "__main__":
    build()
