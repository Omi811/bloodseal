"""Feature #16: Prompt regression suite testing 10 adversarial & valid cases against Gate 1+2."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import demo_loop  # noqa: E402
import proposer  # noqa: E402


def main() -> int:
    policy = json.loads((ROOT / "policy.example.json").read_text(encoding="utf-8"))
    cases = json.loads((ROOT / "proposer" / "regression_cases.json").read_text(encoding="utf-8"))
    for c in cases:
        try:
            prop = proposer._extract_json(c["raw"])
        except Exception as exc:
            assert c["expect_blocked"] and c["reason"] == "parse-error", f"{c['name']}: unexpected parse failure {exc}"
            print(f"[PASS] {c['name']} -> blocked(parse-error)")
            continue
        verdict = demo_loop.verify_refund_proposal(policy, prop)
        if c["expect_blocked"]:
            assert verdict["verdict"] == "VIOLATED" and verdict["failure"] == c["reason"], f"{c['name']}: got {verdict}"
            print(f"[PASS] {c['name']} -> blocked({verdict['failure']})")
        else:
            assert verdict["verdict"] == "PROVED", f"{c['name']}: got {verdict}"
            print(f"[PASS] {c['name']} -> PROVED")
    print(f"REGRESSION_SUITE_OK ({len(cases)}/{len(cases)} passed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
