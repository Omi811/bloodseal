"""Gate 1 (Proposer): zero-dep Gemini / OpenAI-compatible client matching proposer/refund.baml.

Env vars:
  GEMINI_API_KEY / BLOODSEAL_LLM_KEY   API key (never hardcoded or logged).
  BLOODSEAL_LLM_URL                    Defaults to Gemini OpenAI-compat endpoint;
                                       set to http://localhost:1234/v1/chat/completions for LM Studio (RX 580).
  BLOODSEAL_LLM_MODEL                  Defaults to gemini-helium.
"""

import json
import os
import re
import urllib.error
import urllib.request

DEFAULT_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
DEFAULT_MODEL = "gemini-helium"
REQUIRED_KEYS = {"spec", "enforce_idempotency", "declared_caps", "max_amount", "rationale"}


def _extract_json(text: str) -> dict:
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence:
        cleaned = fence.group(1)
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        raise ValueError("proposal must be a JSON object")
    missing = REQUIRED_KEYS - data.keys()
    if missing:
        raise ValueError(f"proposal missing fields: {sorted(missing)}")
    if not isinstance(data["spec"], str) or not isinstance(data["rationale"], str):
        raise ValueError("spec and rationale must be strings")
    if not isinstance(data["enforce_idempotency"], bool):
        raise ValueError("enforce_idempotency must be bool")
    if not isinstance(data["max_amount"], int) or isinstance(data["max_amount"], bool) or data["max_amount"] < 0:
        raise ValueError("max_amount must be a non-negative integer")
    if not isinstance(data["declared_caps"], list) or not all(isinstance(c, str) for c in data["declared_caps"]):
        raise ValueError("declared_caps must be a list of strings")
    return data


def _build_prompt(policy: dict, counterexample: dict | None) -> str:
    feedback = json.dumps(counterexample) if counterexample else "none (initial draft)"
    return (
        "You are Gate 1 (untrusted proposer) in BloodSeal.\n"
        f"Policy: {json.dumps(policy)}\n"
        f"Previous verifier counterexample: {feedback}\n\n"
        "Respond with ONLY a raw JSON object matching this exact schema (no markdown):\n"
        "{\n"
        f'  "spec": "{policy["spec"]}",\n'
        '  "enforce_idempotency": <bool>,\n'
        '  "declared_caps": [<subset of policy.allowed_caps>],\n'
        f'  "max_amount": <int <= {policy["max_amount"]}>,\n'
        '  "rationale": "<one short sentence>"\n'
        "}"
    )


def propose_live(policy: dict, counterexample: dict | None, attempt: int) -> dict:
    url = os.environ.get("BLOODSEAL_LLM_URL", DEFAULT_URL)
    model = os.environ.get("BLOODSEAL_LLM_MODEL", DEFAULT_MODEL)
    api_key = os.environ.get("BLOODSEAL_LLM_KEY") or os.environ.get("GEMINI_API_KEY") or ""
    if not api_key and "localhost" not in url and "127.0.0.1" not in url:
        raise RuntimeError("Missing GEMINI_API_KEY (or BLOODSEAL_LLM_KEY) for remote proposer endpoint")

    payload = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": "Return strict JSON matching the requested schema."},
            {"role": "user", "content": _build_prompt(policy, counterexample)},
        ],
    }
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"LLM HTTP {e.code} on attempt {attempt}: {e.read().decode('utf-8', 'replace')[:300]}") from e
    content = body["choices"][0]["message"]["content"]
    return _extract_json(content)


def propose_offline(policy: dict, counterexample: dict | None, attempt: int) -> dict:
    """Deterministic fallback mirroring attempt 1 bug -> self-healed attempt 2."""
    fixed = counterexample is not None or attempt > 1
    return {
        "spec": policy["spec"],
        "enforce_idempotency": fixed,
        "declared_caps": sorted(policy["allowed_caps"]),
        "max_amount": policy["max_amount"],
        "rationale": (
            "Enforce seen-key idempotency and cumulative cap after counterexample."
            if fixed else "Initial naive draft without idempotency deduplication."
        ),
    }


def has_live_config() -> bool:
    url = os.environ.get("BLOODSEAL_LLM_URL", "")
    return bool(os.environ.get("BLOODSEAL_LLM_KEY") or os.environ.get("GEMINI_API_KEY") or "localhost" in url or "127.0.0.1" in url)


def propose(policy: dict, counterexample: dict | None, attempt: int, live: bool | None = None) -> tuple[str, dict]:
    use_live = has_live_config() if live is None else live
    if use_live:
        return os.environ.get("BLOODSEAL_LLM_MODEL", DEFAULT_MODEL), propose_live(policy, counterexample, attempt)
    return "offline-demo", propose_offline(policy, counterexample, attempt)


def run_arena(policy: dict, counterexample: dict, models: list[str] | None = None, live: bool | None = None) -> list[dict]:
    """Feature #15: Benchmark multiple models on the same counterexample (least-privilege wins)."""
    import time
    use_live = has_live_config() if live is None else live
    candidates = models or ([os.environ.get("BLOODSEAL_LLM_MODEL", DEFAULT_MODEL)] if use_live else ["offline-minimal", "offline-greedy", "offline-buggy"])
    results = []
    for name in candidates:
        t0 = time.perf_counter()
        if use_live:
            prev = os.environ.get("BLOODSEAL_LLM_MODEL")
            os.environ["BLOODSEAL_LLM_MODEL"] = name
            try:
                prop = propose_live(policy, counterexample, 2)
            finally:
                if prev is None:
                    os.environ.pop("BLOODSEAL_LLM_MODEL", None)
                else:
                    os.environ["BLOODSEAL_LLM_MODEL"] = prev
        else:
            prop = {
                "offline-minimal": {"spec": policy["spec"], "enforce_idempotency": True, "declared_caps": ["payment.refund"], "max_amount": policy["max_amount"], "rationale": "least privilege"},
                "offline-greedy": {"spec": policy["spec"], "enforce_idempotency": True, "declared_caps": sorted(policy["allowed_caps"]), "max_amount": policy["max_amount"], "rationale": "all allowed caps"},
                "offline-buggy": {"spec": policy["spec"], "enforce_idempotency": False, "declared_caps": ["payment.refund"], "max_amount": policy["max_amount"], "rationale": "still buggy"},
            }.get(name, propose_offline(policy, counterexample, 2))
        dt_ms = round((time.perf_counter() - t0) * 1000, 2)
        extra = bool(set(prop["declared_caps"]) - set(policy["allowed_caps"]))
        ok = prop["enforce_idempotency"] and prop["spec"] == policy["spec"] and prop["max_amount"] <= policy["max_amount"] and not extra
        results.append({"model": name, "passed": ok, "caps_count": len(prop["declared_caps"]), "latency_ms": dt_ms})
    results.sort(key=lambda r: (not r["passed"], r["caps_count"], r["latency_ms"]))
    return results


if __name__ == "__main__":
    import sys
    if "--arena" in sys.argv:
        pol = json.loads((__import__("pathlib").Path(__file__).resolve().parent / "policy.example.json").read_text(encoding="utf-8"))
        ce = {"verdict": "VIOLATED", "failure": "over-refund", "counterexample": ["refund(k0,50)", "dup_webhook(k0,50)", "dup_webhook(k0,50)"]}
        ranked = run_arena(pol, ce, live=True if "--live" in sys.argv else False)
        print(json.dumps(ranked, indent=2))
