"""Generates a zero-dep, offline dark-obsidian HTML audit cockpit from audit.db + receipt.json."""

import html
import json
from pathlib import Path
import sqlite3
import sys


def render_cockpit(run_dir: Path, out_html: Path | None = None) -> Path:
    db_path = run_dir / "audit.db"
    receipt_path = run_dir / "receipt.json"
    target = out_html or (run_dir / "audit_cockpit.html")

    receipt = json.loads(receipt_path.read_text(encoding="utf-8")) if receipt_path.exists() else {}
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT seq, event, detail, prev_hash, hash FROM audit_events ORDER BY seq").fetchall()
        broken = conn.execute(
            "WITH chained AS (SELECT seq, prev_hash, LAG(hash, 1, ?) OVER (ORDER BY seq) AS exp FROM audit_events) "
            "SELECT seq FROM chained WHERE prev_hash != exp",
            ("0" * 64,),
        ).fetchall()
    finally:
        conn.close()

    counts = {}
    for _, ev, _, _, _ in rows:
        counts[ev] = counts.get(ev, 0) + 1
    chain_ok = not broken
    data_json = json.dumps([
        {"seq": r[0], "event": r[1], "detail": r[2], "prev": r[3], "hash": r[4]} for r in rows
    ]).replace("</", "<\\/")

    alg = html.escape(str(receipt.get("alg", "ed25519")).upper())
    spec = html.escape(str(receipt.get("spec", "unknown")))
    verdict = html.escape(str(receipt.get("verdict", "N/A")))
    sig_preview = html.escape(str(receipt.get("signature", receipt.get("digest", "")))[:20] + "...")
    chain_badge = "INTACT" if chain_ok else f"BROKEN ({len(broken)})"
    chain_cls = "ok" if chain_ok else "bad"

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>BloodSeal Audit Cockpit</title>
<style>
  :root {{ --bg:#0b0d12; --card:#131720; --line:#252c3b; --fg:#edf2f7; --mut:#8b95a7; --red:#ef4444; --grn:#10b981; --amb:#f59e0b; --cyn:#22d3ee; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font:14px/1.5 ui-sans-serif,system-ui,sans-serif; background:var(--bg); color:var(--fg); padding:28px; }}
  header {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:22px; }}
  h1 {{ margin:0; font-size:22px; letter-spacing:.08em; }}
  .sub {{ color:var(--mut); font-size:12px; letter-spacing:.06em; text-transform:uppercase; }}
  .badge {{ padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; border:1px solid var(--line); }}
  .ok {{ color:var(--grn); border-color:rgba(16,185,129,.4); background:rgba(16,185,129,.08); }}
  .bad {{ color:var(--red); border-color:rgba(239,68,68,.4); background:rgba(239,68,68,.08); }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:12px; padding:14px 16px; }}
  .k {{ color:var(--mut); font-size:11px; text-transform:uppercase; letter-spacing:.07em; }}
  .v {{ font-size:24px; font-weight:700; margin-top:4px; }}
  .bar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:14px; }}
  input {{ background:var(--card); color:var(--fg); border:1px solid var(--line); border-radius:8px; padding:8px 12px; min-width:240px; }}
  button {{ background:var(--card); color:var(--mut); border:1px solid var(--line); border-radius:999px; padding:6px 12px; cursor:pointer; font-size:12px; }}
  button.active {{ color:var(--fg); border-color:var(--cyn); background:rgba(34,211,238,.1); }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:12px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ font-size:11px; color:var(--mut); text-transform:uppercase; letter-spacing:.07em; }}
  code {{ font:12px ui-monospace,SFMono-Regular,Consolas,monospace; color:var(--cyn); }}
  .ev {{ font-weight:700; font-size:12px; }}
  .ev-COMMITTED,.ev-ALLOWED {{ color:var(--grn); }}
  .ev-DENIED,.ev-ROLLED_BACK {{ color:var(--red); }}
  .ev-NOOP_IDEMPOTENT {{ color:var(--amb); }}
</style>
</head>
<body>
<header>
  <div>
    <h1>BLOODSEAL</h1>
    <div class="sub">Offline Audit Cockpit &middot; {spec} &middot; {alg} {sig_preview}</div>
  </div>
  <div style="display:flex;gap:8px;">
    <span class="badge {'ok' if verdict == 'PROVED' else 'bad'}">VERDICT: {verdict}</span>
    <span class="badge {chain_cls}">CHAIN: {chain_badge}</span>
  </div>
</header>
<div class="grid">
  <div class="card"><div class="k">Total Events</div><div class="v">{len(rows)}</div></div>
  <div class="card"><div class="k">Committed / Allowed</div><div class="v" style="color:var(--grn)">{counts.get('COMMITTED',0)+counts.get('ALLOWED',0)}</div></div>
  <div class="card"><div class="k">Idempotent No-Ops</div><div class="v" style="color:var(--amb)">{counts.get('NOOP_IDEMPOTENT',0)}</div></div>
  <div class="card"><div class="k">Denied / Rolled Back</div><div class="v" style="color:var(--red)">{counts.get('DENIED',0)+counts.get('ROLLED_BACK',0)}</div></div>
</div>
<div class="bar">
  <input id="q" placeholder="Search detail, event, or hash..." />
  <div id="pills"></div>
</div>
<div class="bar" style="background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 12px;">
  <span class="k">Snapshot Diff:</span>
  <label class="k">Seq A <input id="seqA" type="number" min="1" max="{max(len(rows),1)}" value="1" style="min-width:68px;width:68px;padding:4px 8px;" /></label>
  <label class="k">Seq B <input id="seqB" type="number" min="1" max="{max(len(rows),1)}" value="{max(len(rows),1)}" style="min-width:68px;width:68px;padding:4px 8px;" /></label>
  <span id="diffOut" style="color:var(--cyn);font:12px ui-monospace,monospace;"></span>
</div>
<table>
  <thead><tr><th>Seq</th><th>Event</th><th>Detail</th><th>Hash</th></tr></thead>
  <tbody id="tb"></tbody>
</table>
<script>
const ROWS = {data_json};
let filter = "ALL";
const types = ["ALL", ...new Set(ROWS.map(r => r.event))];
const pills = document.getElementById("pills");
function renderPills() {{
  pills.innerHTML = "";
  for (const t of types) {{
    const b = document.createElement("button");
    b.textContent = t;
    if (t === filter) b.className = "active";
    b.onclick = () => {{ filter = t; renderPills(); render(); }};
    pills.appendChild(b);
  }}
}}
function render() {{
  const q = document.getElementById("q").value.toLowerCase();
  const tb = document.getElementById("tb");
  tb.innerHTML = "";
  for (const r of ROWS) {{
    if (filter !== "ALL" && r.event !== filter) continue;
    if (q && !(r.event + " " + r.detail + " " + r.hash).toLowerCase().includes(q)) continue;
    const tr = document.createElement("tr");
    const td1 = document.createElement("td"); td1.textContent = r.seq;
    const td2 = document.createElement("td"); td2.innerHTML = `<span class="ev ev-${{r.event}}"></span>`; td2.firstChild.textContent = r.event;
    const td3 = document.createElement("td"); td3.textContent = r.detail;
    const td4 = document.createElement("td"); const c = document.createElement("code"); c.textContent = r.hash.slice(0, 16) + "..."; c.title = "prev=" + r.prev + "\\nhash=" + r.hash; td4.appendChild(c);
    tr.append(td1, td2, td3, td4);
    tb.appendChild(tr);
  }}
}}
function renderDiff() {{
  const a = parseInt(document.getElementById("seqA").value || "1", 10);
  const b = parseInt(document.getElementById("seqB").value || String(ROWS.length), 10);
  const lo = Math.min(a, b), hi = Math.max(a, b);
  const slice = ROWS.filter(r => r.seq >= lo && r.seq <= hi);
  const denied = slice.filter(r => r.event === "DENIED" || r.event === "ROLLED_BACK").length;
  const committed = slice.filter(r => r.event === "COMMITTED" || r.event === "ALLOWED").length;
  let lastRefund = 0;
  for (const r of ROWS) {{
    if (r.seq <= hi && r.event === "COMMITTED") {{
      const m = r.detail.match(/total_refunded=(\\d+)/);
      if (m) lastRefund = parseInt(m[1], 10);
    }}
  }}
  document.getElementById("diffOut").textContent =
    `window=#${{lo}}..#${{hi}} (${{slice.length}} events) | ok=${{committed}} blocked=${{denied}} | refunded@B=${{lastRefund}}`;
}}
document.getElementById("q").addEventListener("input", render);
document.getElementById("seqA").addEventListener("input", renderDiff);
document.getElementById("seqB").addEventListener("input", renderDiff);
renderPills(); render(); renderDiff();
</script>
</body>
</html>
"""
    target.write_text(doc, encoding="utf-8")
    return target


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: py dashboard.py <run_out_dir>")
    print(f"COCKPIT_OK {render_cockpit(Path(sys.argv[1]))}")
