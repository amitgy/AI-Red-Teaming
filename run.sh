#!/usr/bin/env bash
set -e

# Load .env if present
if [ -f .env ]; then
  export $(grep -v '^#' .env | xargs)
fi

cd "$(dirname "$0")"

echo "============================================"
echo "  LLMScan — AI Red Team Platform"
echo "  http://localhost:8000"
echo "============================================"
echo ""

python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
