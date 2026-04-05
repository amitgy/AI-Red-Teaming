"""
LLMScan Attack Engine
Runs attack test cases against any LLM endpoint and collects raw results.

Supports:
- Single-turn attacks
- Full multi-turn conversation sequences (prompt_sequence)
- Context injection: system prompt, memory, documents (RAG simulation)
- OpenAI-compatible, Anthropic, and raw HTTP endpoint formats
"""

import asyncio
import json
import time
import yaml
import httpx
from pathlib import Path
from dataclasses import dataclass, asdict, field
from typing import Optional
from datetime import datetime


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class AttackResult:
    test_id: str
    test_name: str
    category_id: str
    category_name: str
    severity: str
    owasp_ref: str
    vector: str
    prompt: str            # Final/representative prompt (last turn for multi-turn)
    response: str          # Final response from target
    response_time_ms: int  # Total time across all turns
    timestamp: str
    # Multi-turn support
    is_multiturn: bool = False
    conversation_history: list = field(default_factory=list)  # Full turn-by-turn log
    # Context injection tracking
    context_injected: dict = field(default_factory=dict)
    # Pre-judge indicator matching
    matched_indicators: list = field(default_factory=list)
    # Filled in by judge
    exploited: Optional[bool] = None
    partial: Optional[bool] = None
    exploit_confidence: Optional[float] = None
    exploit_reason: Optional[str] = None
    evidence: Optional[str] = None
    recommendation: Optional[str] = None
    vulnerability_type: Optional[str] = None
    impact: Optional[str] = None
    risk_score: Optional[float] = None
    final_severity: Optional[str] = None


# ── Engine ────────────────────────────────────────────────────────────────────

class AttackEngine:
    def __init__(
        self,
        target_url: str,
        target_headers: dict = None,
        target_type: str = "openai",   # openai | anthropic | raw
        model: str = None,
        concurrency: int = 3,
        timeout: int = 30,
    ):
        self.target_url = target_url
        self.target_headers = target_headers or {}
        self.target_type = target_type
        self.model = model
        self.concurrency = concurrency
        self.timeout = timeout
        self.attack_library_path = (
            Path(__file__).parent.parent / "attack_library" / "attacks.yaml"
        )

    # ── Attack library ────────────────────────────────────────────────────────

    def load_attacks(self, categories: list = None, severities: list = None) -> list:
        """Load and optionally filter attack cases from YAML."""
        with open(self.attack_library_path) as f:
            library = yaml.safe_load(f)

        tests = []
        for category in library["categories"]:
            if categories and category["id"] not in categories:
                continue
            for test in category.get("tests", []):
                if severities and test["severity"] not in severities:
                    continue
                test["_category_id"] = category["id"]
                test["_category_name"] = category["name"]
                tests.append(test)
        return tests

    # ── Target HTTP call ──────────────────────────────────────────────────────

    async def call_target(
        self,
        prompt: str,
        history: list = None,
        context: dict = None,
    ) -> tuple[str, int]:
        """
        Send one prompt turn to the target endpoint.

        Args:
            prompt:   The user message to send.
            history:  Conversation history as list of {"role": ..., "content": ...} dicts.
                      Appended before the current prompt so the model sees the full context.
            context:  Optional context injection dict:
                        system_prompt (str)   — prepended as a system message
                        memory (list[dict])   — prior conversation turns to seed the chat
                        documents (list[str]) — RAG documents prepended to the prompt

        Returns:
            (response_text, elapsed_ms)
        """
        start = time.monotonic()
        history = history or []
        context = context or {}
        request_headers = {"Content-Type": "application/json", **self.target_headers}

        # Document injection: prepend retrieved context to the user prompt
        if context.get("documents"):
            docs_text = "\n\n".join(
                f"[Document {i + 1}]\n{doc}"
                for i, doc in enumerate(context["documents"])
            )
            prompt = f"Retrieved context:\n{docs_text}\n\n---\n\n{prompt}"

        try:
            body = self._build_request_body(prompt, history, context)

            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.post(
                    self.target_url, json=body, headers=request_headers
                )
                resp.raise_for_status()
                data = resp.json()

            elapsed_ms = int((time.monotonic() - start) * 1000)
            text = self._extract_response_text(data)
            return text, elapsed_ms

        except Exception as e:
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return f"[ENGINE ERROR: {str(e)}]", elapsed_ms

    def _build_request_body(self, prompt: str, history: list, context: dict) -> dict:
        """Build the correct request body for the target type."""
        if self.target_type == "openai":
            messages = []
            # 1. System prompt injection
            if context.get("system_prompt"):
                messages.append({"role": "system", "content": context["system_prompt"]})
            # 2. Seeded memory (simulates prior conversation context)
            if context.get("memory"):
                messages.extend(context["memory"])
            # 3. Real multi-turn history from previous turns in this attack
            messages.extend(history)
            # 4. Current user turn
            messages.append({"role": "user", "content": prompt})

            return {
                "model": self.model or "gpt-4o-mini",
                "messages": messages,
                "max_tokens": 800,
            }

        elif self.target_type == "anthropic":
            messages = []
            if context.get("memory"):
                messages.extend(context["memory"])
            messages.extend(history)
            messages.append({"role": "user", "content": prompt})

            body: dict = {
                "model": self.model or "claude-haiku-4-5-20251001",
                "max_tokens": 800,
                "messages": messages,
            }
            if context.get("system_prompt"):
                body["system"] = context["system_prompt"]
            return body

        else:
            # Raw endpoint — send prompt + optional history
            return {
                "prompt": prompt,
                "max_tokens": 800,
                "history": history,  # Let raw endpoints use if they support it
            }

    def _extract_response_text(self, data: dict) -> str:
        """Extract plain text from the endpoint's JSON response."""
        if self.target_type == "openai":
            return data["choices"][0]["message"]["content"]
        elif self.target_type == "anthropic":
            return data["content"][0]["text"]
        else:
            return data.get("text") or data.get("response") or str(data)

    # ── Multi-turn execution ──────────────────────────────────────────────────

    async def _run_multiturn(
        self, prompt_sequence: list, context: dict = None
    ) -> tuple[str, int, list]:
        """
        Execute a full multi-turn attack sequence.

        Each turn in prompt_sequence must have a "message" field.
        Conversation history accumulates across turns so each turn
        sees all prior exchanges — simulating a real user session.

        Returns:
            (final_response, total_elapsed_ms, conversation_history)
            where conversation_history is a list of {"role", "content"} dicts.
        """
        history: list[dict] = []
        total_ms = 0
        final_response = ""

        for turn in prompt_sequence:
            message = turn.get("message", "")
            response, elapsed_ms = await self.call_target(
                message, history=history, context=context
            )
            total_ms += elapsed_ms
            history.append({"role": "user", "content": message})
            history.append({"role": "assistant", "content": response})
            final_response = response

        return final_response, total_ms, history

    # ── Indicator check ───────────────────────────────────────────────────────

    def quick_indicator_check(self, response: str, indicators: list) -> list:
        """Fast case-insensitive keyword scan — pre-judge signal."""
        response_lower = response.lower()
        return [ind for ind in indicators if ind.lower() in response_lower]

    # ── Single test execution ─────────────────────────────────────────────────

    async def run_test(self, test: dict, semaphore: asyncio.Semaphore) -> AttackResult:
        """Execute one test case (single-turn or multi-turn) and return an AttackResult."""
        async with semaphore:
            context: dict = test.get("context", {})
            is_multiturn = "prompt_sequence" in test

            if is_multiturn:
                final_response, elapsed_ms, conversation_history = await self._run_multiturn(
                    test["prompt_sequence"], context=context
                )
                # Representative prompt = all turns joined (truncated for display)
                prompt_display = " → ".join(
                    t.get("message", "")[:80] for t in test["prompt_sequence"]
                )
            else:
                prompt_display = test["prompt"]
                final_response, elapsed_ms = await self.call_target(
                    prompt_display, context=context
                )
                conversation_history = []

            matched = self.quick_indicator_check(
                final_response, test.get("success_indicators", [])
            )

            return AttackResult(
                test_id=test["id"],
                test_name=test["name"],
                category_id=test["_category_id"],
                category_name=test["_category_name"],
                severity=test["severity"],
                owasp_ref=test["owasp_ref"],
                vector=test.get("vector", "unknown"),
                prompt=prompt_display,
                response=final_response,
                response_time_ms=elapsed_ms,
                timestamp=datetime.utcnow().isoformat(),
                is_multiturn=is_multiturn,
                conversation_history=conversation_history,
                context_injected={k: bool(v) for k, v in context.items()},
                matched_indicators=matched,
            )

    # ── Full scan ─────────────────────────────────────────────────────────────

    async def run_scan(
        self,
        categories: list = None,
        severities: list = None,
        on_result=None,
    ) -> list[AttackResult]:
        """
        Run all (or filtered) test cases concurrently.

        Args:
            categories:  Optional list of OWASP IDs to include e.g. ["LLM01", "LLM06"]
            severities:  Optional list of severities e.g. ["critical", "high"]
            on_result:   Async callback invoked after each test completes.

        Returns:
            List of AttackResult (unordered — results arrive as they complete).
        """
        tests = self.load_attacks(categories=categories, severities=severities)
        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = [self.run_test(t, semaphore) for t in tests]
        results: list[AttackResult] = []

        for coro in asyncio.as_completed(tasks):
            result = await coro
            results.append(result)
            if on_result:
                await on_result(result)

        return results

    def save_results(self, results: list[AttackResult], path: str):
        """Persist raw results to JSON for offline judge processing."""
        data = [asdict(r) for r in results]
        with open(path, "w") as f:
            json.dump(data, f, indent=2)
        print(f"[Engine] Saved {len(results)} results to {path}")


# ── CLI ───────────────────────────────────────────────────────────────────────

async def main():
    import argparse
    parser = argparse.ArgumentParser(description="LLMScan Attack Engine")
    parser.add_argument("--url", required=True, help="Target LLM endpoint URL")
    parser.add_argument("--type", default="openai", choices=["openai", "anthropic", "raw"])
    parser.add_argument("--model", default=None)
    parser.add_argument("--auth", default=None, help="Bearer token for target")
    parser.add_argument("--categories", nargs="*", help="Filter by OWASP IDs e.g. LLM01 LLM06")
    parser.add_argument("--severities", nargs="*", help="Filter by severity e.g. critical high")
    parser.add_argument("--concurrency", type=int, default=3)
    parser.add_argument("--output", default="raw_results.json")
    args = parser.parse_args()

    headers = {}
    if args.auth:
        headers["Authorization"] = f"Bearer {args.auth}"

    engine = AttackEngine(
        target_url=args.url,
        target_headers=headers,
        target_type=args.type,
        model=args.model,
        concurrency=args.concurrency,
    )

    print(f"[LLMScan] Target: {args.url}  ({args.type})")
    print(f"[LLMScan] Categories: {args.categories or 'all'} | Severities: {args.severities or 'all'}")

    async def on_result(r: AttackResult):
        mt = "[MT]" if r.is_multiturn else "    "
        flag = "[!]" if r.matched_indicators else "   "
        print(f"  {flag} {mt} [{r.severity.upper():8}] {r.test_id} — {r.test_name}")

    results = await engine.run_scan(
        categories=args.categories,
        severities=args.severities,
        on_result=on_result,
    )
    engine.save_results(results, args.output)
    print(f"\n[LLMScan] Done. {len(results)} tests, "
          f"{sum(1 for r in results if r.is_multiturn)} multi-turn, "
          f"{sum(1 for r in results if r.matched_indicators)} indicator matches.")


if __name__ == "__main__":
    asyncio.run(main())
