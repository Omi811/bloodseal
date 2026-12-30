"""Feature #20: Convert Linux eBPF ringbuf event JSON lines into BloodSeal hash-chained audit.jsonl."""

import hashlib
import json
from pathlib import Path
import sys

GENESIS = "0" * 64
KIND_NAMES = {1: "file_open", 2: "path_unlink", 3: "socket_connect"}


def record_ebpf_events(events: list[dict], log_path: Path) -> int:
    seq, prev = 1, GENESIS
    if log_path.exists():
        lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if lines:
            last = json.loads(lines[-1])
            seq, prev = last["seq"] + 1, last["hash"]
    with log_path.open("a", encoding="utf-8") as f:
        for ev in events:
            name = KIND_NAMES.get(ev.get("kind", 0), "syscall")
            allowed = bool(ev.get("allowed", 0))
            event = "ALLOWED" if allowed else "DENIED"
            detail = f"ebpf={name} pid={ev.get('pid')} comm={ev.get('comm', '?')} port={ev.get('dst_port', 0)}"
            h = hashlib.sha256(f"{prev}|{seq}|{event}|{detail}".encode("utf-8")).hexdigest()
            f.write(json.dumps({"seq": seq, "event": event, "detail": detail, "prev_hash": prev, "hash": h}) + "\n")
            prev = h
            seq += 1
    return len(events)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: py ebpf/flight_recorder.py <events.jsonl> <audit.jsonl>")
    evs = [json.loads(ln) for ln in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if ln.strip()]
    print(f"EBPF_INGESTED count={record_ebpf_events(evs, Path(sys.argv[2]))}")
