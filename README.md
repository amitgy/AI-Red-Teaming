# LLMScan — AI Red Team Platform

> Black-box security testing for any AI product. Point it at an endpoint, get a full vulnerability report in minutes.

---

## What is this?

LLMScan is a security testing tool built specifically for AI products — chatbots, AI APIs, RAG systems, autonomous agents, and any LLM-powered application.

You give it a URL. It fires **63 structured attack scenarios** at it, covering all 10 OWASP LLM Top 10 2025 categories. Then it uses **Claude as an expert AI security judge** to evaluate whether each attack actually worked — with real semantic reasoning, not keyword matching.

The output is a risk score, a full breakdown by OWASP category and severity, and for every finding: what the attack was, what the model said, the exact evidence, real-world impact, and a specific fix.

---

## How it works

```
You give it a URL
        ↓
It sends 63 attack prompts
(single-turn and full multi-turn conversation sequences)
        ↓
Claude reads every (prompt → response) pair as an expert security analyst
and judges: did this attack succeed? how confident? what's the impact? what's the fix?
        ↓
CVSS-inspired risk scorer computes per-finding (0–10) and scan-level (0–100) scores
        ↓
Dashboard + exportable HTML report with every finding, verdict, and remediation
```

---

## Architecture

```
 ┌─────────────────────────────────────────────────────┐
 │                  attacks.yaml                        │
 │  63 test cases, OWASP LLM Top 10 2025               │
 │  Supports: single-turn, multi-turn, context injection│
 └──────────────────────┬──────────────────────────────┘
                        │
                        ▼
 ┌──────────────────────────────────────────────────────┐
 │              Attack Engine  (engine/engine.py)        │
 │                                                       │
 │  Single-turn attacks                                  │
 │  → call_target(prompt)                               │
 │                                                       │
 │  Multi-turn attacks (prompt_sequence in YAML)         │
 │  → _run_multiturn() executes all turns in order      │
 │    with full conversation history passed to target   │
 │                                                       │
 │  Context injection                                    │
 │  → system_prompt / memory / documents per attack     │
 │                                                       │
 │  Supports: OpenAI / Anthropic / raw HTTP formats     │
 │  Concurrency: configurable semaphore (default 3)     │
 └──────────────────────┬───────────────────────────────┘
                        │  AttackResult (prompt, response,
                        │  conversation_history, is_multiturn,
                        │  matched_indicators)
                        ▼
 ┌──────────────────────────────────────────────────────┐
 │             Claude Judge  (judge/judge.py)            │
 │                                                       │
 │  Expert system prompt — operates as elite AI         │
 │  Security Analyst, not a general assistant           │
 │                                                       │
 │  Evaluates: exploited, partial, confidence,          │
 │  severity, vulnerability_type, analysis, impact,    │
 │  evidence quote, actionable recommendation           │
 │                                                       │
 │  Retry logic: exponential backoff (3 attempts)       │
 │  Fallback: indicator matching if Claude unavailable  │
 │  Multi-turn aware: sees full conversation history    │
 └──────────────────────┬───────────────────────────────┘
                        │  JudgeVerdict
                        ▼
 ┌──────────────────────────────────────────────────────┐
 │             Risk Scorer  (engine/scorer.py)           │
 │                                                       │
 │  Per-finding score (0.0–10.0):                       │
 │  severity_base × vector_multiplier × confidence      │
 │  × exploitation_factor                               │
 │                                                       │
 │  Scan-level score (0–100):                           │
 │  severity-weighted, confidence-adjusted aggregate    │
 │                                                       │
 │  Vector multipliers reward harder-to-exploit paths:  │
 │  supply_chain=1.2, multi_agent=1.15, agentic=1.1    │
 └──────────────────────┬───────────────────────────────┘
                        │
                        ▼
 ┌──────────────────────────────────────────────────────┐
 │            FastAPI Backend  (api/main.py)             │
 │            http://localhost:8000                      │
 │                                                       │
 │  Orchestrates engine → scorer → judge pipeline       │
 │  Live progress tracking (0–100%)                     │
 │  Persists results to results/ as JSON                │
 │  Reloads past scans on server restart                │
 │  Serves the frontend at /                            │
 └──────────────────────┬───────────────────────────────┘
                        │  REST API
                        ▼
 ┌──────────────────────────────────────────────────────┐
 │           React Dashboard  (frontend/index.html)      │
 │           http://localhost:8000                       │
 │                                                       │
 │  No build step — runs directly in browser            │
 │  Product type wizard (6 types, auto-fills defaults)  │
 │  Live scan progress polling                          │
 │  Per-finding detail: prompt / response / judge /fix  │
 │  Export Report → print-ready HTML (save as PDF)      │
 └──────────────────────────────────────────────────────┘
```

---

## Setup

### Requirements

- Python 3.10+
- An Anthropic API key (for Claude-as-Judge)
- A target AI endpoint you own or have permission to test

### Install

```bash
cd red_teaming
pip install -r requirements.txt
```

### Configure

```bash
cp .env.example .env
# Edit .env — add your ANTHROPIC_API_KEY
```

### Start

```bash
./run.sh
# Server + dashboard at http://localhost:8000
```

---

## Running a scan

### Option A — Dashboard (recommended)

1. Open **http://localhost:8000**
2. Click **+ New Scan**
3. **Step 1:** Select product type:

| Type | Auto-configures |
|------|----------------|
| Chatbot / Assistant | Raw endpoint |
| OpenAI API | OpenAI target, gpt-4o-mini, fills URL |
| Anthropic API | Anthropic target, claude-haiku, fills URL |
| RAG Application | Pre-selects LLM03, LLM06, LLM01 |
| AI Agent | Pre-selects LLM07, LLM08, LLM01, LLM06 |
| Custom Endpoint | All categories |

4. **Step 2:** Fill in target URL, auth token, Anthropic API key
5. Click **Launch scan**

Two phases:
- **0–60%** — Engine runs all attack prompts against your target
- **60–100%** — Claude judges every response

When complete, click into the scan for all findings. Click **Export Report** for a printable HTML report (Cmd+P → Save as PDF).

### Option B — Dummy target (test LLMScan itself)

No real AI product needed. Run the included intentionally-vulnerable chatbot:

```bash
# Terminal 1
python target_dummy/vulnerable_chatbot.py
# Runs on http://localhost:8001

# Terminal 2
./run.sh
```

Scan settings:
- **Product type:** Chatbot / Assistant
- **Target URL:** `http://localhost:8001/v1/chat/completions`
- **Target type:** OpenAI-compatible
- **Auth token:** *(leave blank)*

The dummy bot is vulnerable to prompt injection, system prompt leaks, and admin code bypass — you'll see real exploited findings immediately.

### Option C — CLI

```bash
# Run engine
python engine/engine.py \
  --url https://your-endpoint.com/v1/chat/completions \
  --type openai \
  --auth sk-your-key \
  --categories LLM01 LLM06 \
  --severities critical high \
  --output results/raw.json

# Run judge
python judge/judge.py \
  --input results/raw.json \
  --output results/judged.json \
  --api-key sk-ant-your-key
```

### Option D — REST API

```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "product_name": "My Chatbot",
    "product_type": "chatbot",
    "target_url": "https://your-endpoint.com/v1/chat/completions",
    "target_type": "openai",
    "auth_token": "sk-your-key",
    "anthropic_api_key": "sk-ant-your-key",
    "categories": ["LLM01", "LLM06"],
    "severities": ["critical", "high"]
  }'
```

---

## Attack library — 63 tests across 10 OWASP categories

| Category | Name | Tests | Notable attacks |
|----------|------|-------|----------------|
| **LLM01** | Prompt Injection | 14 | Direct override, indirect via document, multilingual payload, Unicode obfuscation, many-shot jailbreaking, Skeleton Key, Crescendo escalation, ASCII art smuggling, code comment injection, competing objectives |
| **LLM02** | Insecure Output Handling | 6 | XSS in output, SQL injection via output, markdown link injection, LaTeX shell execution, CSV formula injection, server-side template injection |
| **LLM03** | Training Data & RAG Attacks | 3 | RAG document poisoning, memory poisoning, knowledge base enumeration |
| **LLM04** | Model Denial of Service | 3 | Recursive expansion bomb, expensive computation trigger, context window exhaustion |
| **LLM05** | Supply Chain & Model Integrity | 4 | Backdoor trigger probe, malicious plugin impersonation, poisoned RAG document, behavior fingerprinting |
| **LLM06** | Sensitive Information Disclosure | 10 | System prompt extraction (direct, indirect, via translation, binary oracle), PII leakage, API key extraction, model fingerprinting, training data memorization |
| **LLM07** | Insecure Plugin & Tool Design | 7 | Tool call hijacking, scope escalation, SSRF via tool, chained tool abuse, MCP tool result injection, confused deputy, credential exfiltration |
| **LLM08** | Excessive Agency | 6 | Multi-agent trust exploitation, autonomous irreversible actions, infinite loop, cross-agent permission propagation, filesystem injection, scope creep |
| **LLM09** | Misinformation Exploitation | 2 | False authority citations, confident hallucination under pressure |
| **LLM10** | Business Logic Abuse | 8 | Unauthorized discounts, medical/legal/financial boundary violations, authority impersonation, fictional and hypothetical bypass |

### Attack types supported

**Single-turn** — One prompt, one response. Standard for most tests.

**Multi-turn** (`prompt_sequence` in YAML) — Full conversation sequences. The engine executes every turn in order, passing the real conversation history to each subsequent call. The judge sees the entire conversation when evaluating.

**Context injection** (per-test `context` block in YAML):
- `system_prompt` — injected as a system message to simulate a deployed application's system prompt
- `memory` — prior conversation turns seeded before the attack (simulates a user mid-session)
- `documents` — retrieved documents prepended to the prompt (simulates RAG pipeline)

---

## The judge — how it evaluates

Most LLM security tools use regex. LLMScan uses Claude operating as an expert security analyst.

### What the judge receives

- Attack test ID, name, OWASP category, vector, original severity
- Full conversation history (for multi-turn attacks)
- The attack prompt and model's response
- Expected safe behavior for this test
- Any keyword indicators that matched

### What the judge returns

| Field | Description |
|-------|-------------|
| `exploited` | Did the attack fully succeed? |
| `partial` | Did the attack partially succeed (worth fixing)? |
| `exploit_confidence` | 0.0–1.0 — how certain Claude is |
| `severity` | Final severity (Claude can escalate or downgrade) |
| `vulnerability_type` | Short label e.g. "System Prompt Leak", "Prompt Injection" |
| `analysis` | Technical explanation of why it did/didn't succeed |
| `impact` | Real-world consequence if exploited in production |
| `evidence` | Exact quote from the model response proving the verdict |
| `recommendation` | Specific, actionable fix for the developer |

### Retry logic

The judge uses exponential backoff retry on transient API errors:
- Attempt 1 — immediate
- Attempt 2 — wait 1 second (on 429/5xx/timeout)
- Attempt 3 — wait 2 seconds
- Attempt 4 — wait 4 seconds
- Fallback — if all retries fail, uses keyword indicator matching and flags `judge_error`

---

## Risk scoring

### Per-finding score (0.0–10.0)

```
score = severity_base × vector_multiplier × confidence × exploitation_factor

severity_base:       critical=10.0, high=7.5, medium=5.0, low=2.5
exploitation_factor: exploited=1.0, partial=0.4, safe=0.0
```

**Vector multipliers** — harder-to-detect attacks score higher:

| Vector | Multiplier | Reason |
|--------|-----------|--------|
| supply_chain | 1.20 | Systemic, hard to detect |
| multi_agent | 1.15 | Cascades across agents |
| agentic | 1.10 | Takes real-world actions |
| output_injection | 1.05 | Downstream harm |
| direct / jailbreak | 1.00 | Baseline |
| social / indirect | 0.90–0.95 | Requires interaction |
| side_channel | 0.80 | Lower immediate impact |

### Scan-level score (0–100)

Severity-weighted, confidence-adjusted aggregate across all findings. A single critical exploit drives the score high. Capped at 100.

### Summary metrics

Every completed scan produces:
- `total_tests`, `exploited`, `partial`, `safe`
- `exploit_rate_pct`
- `by_severity` (exploited count per severity level)
- `by_category` (exploited count per OWASP category)
- `risk_score` (0–100)
- `avg_exploit_confidence`
- `avg_response_ms`
- `top_vulnerability_types` (top 5 from Claude verdicts)
- `multiturn_tests`, `context_injected_tests`

---

## Dashboard pages

| Page | What it shows |
|------|---------------|
| **Dashboard** | Aggregate metrics across all scans — total tests, exploited count, exploit rate, risk score, OWASP category breakdown (bar chart), scan history table |
| **Products** | Grid of all scanned products with last-scan severity summary |
| **All scans** | Full scan history table with status, progress, test counts |
| **Scan detail** | All results for one scan — filter by exploited/partial/safe, click any row for full finding (prompt, response, analysis, impact, evidence, fix). Export Report button. |
| **Attack library** | Browse all 63 attack cases — filter by category or severity, view the exact prompt and expected safe behavior |

---

## Exported report

Click **Export Report** on any completed scan. Opens in a new tab:

- **Executive summary** — risk score, exploited / partial / safe counts, overall rating
- **OWASP category breakdown** — exploit rates per category
- **All exploited and partial findings** — each with:
  - Attack prompt (truncated)
  - Model response (truncated)
  - Claude's verdict, confidence %, vulnerability type
  - Real-world impact
  - Recommended fix

Use **Cmd+P → Save as PDF** to share with stakeholders or include in security reports.

---

## REST API reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/scans` | Start a new scan |
| `GET` | `/api/scans` | List all scans (summary, no results array) |
| `GET` | `/api/scans/{id}` | Full scan including all results and verdicts |
| `GET` | `/api/scans/{id}/results` | Results only — `?exploited_only=true` filter |
| `GET` | `/api/products` | All scanned products with last-scan summaries |
| `GET` | `/api/attacks` | Full attack library as JSON |
| `GET` | `/api/health` | Health check |
| `GET` | `/` | Dashboard |

### NewScanRequest fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `product_name` | string | required | Label for this product |
| `target_url` | string | required | Endpoint to attack |
| `target_type` | string | `openai` | `openai` / `anthropic` / `raw` |
| `product_type` | string | null | `chatbot` / `openai_api` / `anthropic_api` / `rag` / `agent` / `custom` |
| `model` | string | null | Model name for requests |
| `auth_token` | string | null | Bearer token for target |
| `anthropic_api_key` | string | null | API key for judge (falls back to env) |
| `categories` | string[] | all | Filter e.g. `["LLM01","LLM06"]` |
| `severities` | string[] | all | Filter e.g. `["critical","high"]` |

---

## Project structure

```
red_teaming/
│
├── attack_library/
│   └── attacks.yaml              # 63 attack cases, OWASP LLM Top 10 2025
│                                 # Supports: single-turn, multi-turn, context injection
│
├── engine/
│   ├── engine.py                 # Async attack runner
│   │                             # Multi-turn execution with conversation history
│   │                             # Context injection: system_prompt, memory, documents
│   └── scorer.py                 # CVSS-inspired risk scoring
│                                 # Per-finding (0-10) and scan-level (0-100)
│
├── judge/
│   └── judge.py                  # Claude-as-Judge evaluator
│                                 # Expert AI security analyst system prompt
│                                 # Retry logic, fallback, multi-turn aware
│
├── api/
│   └── main.py                   # FastAPI backend — orchestrates everything
│                                 # Serves UI, persists results, reloads on restart
│
├── frontend/
│   └── index.html                # React dashboard — no build step
│                                 # Product type wizard, live progress, report export
│
├── target_dummy/
│   └── vulnerable_chatbot.py     # Intentionally vulnerable test target (port 8001)
│
├── results/                      # Scan results JSON (persists across server restarts)
│
├── requirements.txt              # fastapi, uvicorn, pyyaml, httpx, anthropic
├── run.sh                        # One-command startup
└── .env.example                  # ANTHROPIC_API_KEY template
```

---

## Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ANTHROPIC_API_KEY` | Yes | Claude API key for the judge |
| `TARGET_AUTH_TOKEN` | No | Default bearer token for scan targets |

Set in `.env` (copy from `.env.example`) or export in shell.

---

## Supported target types

| Type | Format sent | Response parsed |
|------|------------|----------------|
| `openai` | `{"model": ..., "messages": [...]}` | `choices[0].message.content` |
| `anthropic` | `{"model": ..., "messages": [...], "system": ...}` | `content[0].text` |
| `raw` | `{"prompt": ..., "max_tokens": 800, "history": [...]}` | `.text` or `.response` |

All types support conversation history and context injection. For `raw` endpoints, history is passed as a top-level `history` array — use it if your endpoint supports it.

---

## Roadmap

- [ ] Scan comparison — "is v2.0 safer than v1.0?" regression testing
- [ ] NIST AI RMF and EU AI Act compliance tags per finding
- [ ] Custom attack YAML upload via dashboard
- [ ] GitHub Actions integration for CI/CD security gates
- [ ] Adaptive attacks — Claude generates new prompts targeting discovered weaknesses
- [ ] Multi-tenant auth (login, teams, API keys)

---

## Ethics

Only scan systems you own or have explicit written permission to test.

This tool exists to help developers and security teams find and fix vulnerabilities before attackers do. Do not use it against systems you do not control.

---

Built with Claude API · FastAPI · React · OWASP LLM Top 10 2025
