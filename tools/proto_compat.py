"""Feature #13: Schema compatibility checker for contracts/bloodseal.proto.

Fails if any baseline message field is removed, renamed, or changes number/type.
"""

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
PROTO = ROOT / "contracts" / "bloodseal.proto"
BASELINE = ROOT / "contracts" / "bloodseal.proto.baseline.json"


def parse_proto(text: str) -> dict[str, dict[str, str]]:
    msgs: dict[str, dict[str, str]] = {}
    cur = None
    for line in text.splitlines():
        s = line.split("//", 1)[0].strip()
        m_start = re.match(r"message\s+(\w+)\s*\{", s)
        if m_start:
            cur = m_start.group(1)
            msgs[cur] = {}
        elif s == "}":
            cur = None
        elif cur:
            m_field = re.match(r"(?:repeated\s+)?(\w+)\s+(\w+)\s*=\s*(\d+)\s*;", s)
            if m_field:
                ftype, name, num = m_field.groups()
                msgs[cur][num] = f"{ftype}:{name}"
    return msgs


def check_compat() -> list[str]:
    current = parse_proto(PROTO.read_text(encoding="utf-8"))
    base = json.loads(BASELINE.read_text(encoding="utf-8"))
    errors = []
    for msg, fields in base.items():
        if msg not in current:
            errors.append(f"removed message: {msg}")
            continue
        for num, sig in fields.items():
            if current[msg].get(num) != sig:
                errors.append(f"{msg} field #{num}: baseline={sig} current={current[msg].get(num)}")
    return errors


def main() -> int:
    if "--update" in sys.argv:
        BASELINE.write_text(json.dumps(parse_proto(PROTO.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")
        print(f"BASELINE_UPDATED {BASELINE}")
        return 0
    errs = check_compat()
    if errs:
        print("PROTO_COMPAT_FAIL:\n  " + "\n  ".join(errs), file=sys.stderr)
        return 1
    print("PROTO_COMPAT_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
