#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root/backend"
.venv/bin/python -m pip check
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/pytest -q
cd "$root/frontend"
npm test
npm run build
cd "$root"
if [[ -d .git ]]; then
  git diff --check
  git diff --cached --check
fi
