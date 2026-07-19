import os
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path
from storage import ResultStore


CSS = """
:root {
    --neon: #00ff41; --cyan: #00ffff; --magenta: #ff00ff; --yellow: #ffff00;
    --red: #ff3333; --bg: #0a0a0a; --panel: #111; --dim: #555;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body { background: var(--bg); color: var(--neon); font: 14px 'Courier New', monospace; padding: 24px; }
h1 { color: var(--cyan); font-size: 22px; margin-bottom: 4px; }
h2 { color: var(--magenta); font-size: 16px; margin: 20px 0 10px; border-bottom: 1px solid var(--magenta); padding-bottom: 4px; }
.subtitle { color: var(--dim); font-size: 12px; margin-bottom: 16px; }
.panel { background: var(--panel); border: 1px solid var(--cyan); border-radius: 4px; padding: 12px; margin: 10px 0; }
table { width: 100%; border-collapse: collapse; margin: 8px 0; }
th { background: #1a1a1a; color: var(--magenta); padding: 6px 10px; text-align: left; font-size: 13px; border-bottom: 1px solid var(--magenta); }
td { padding: 5px 10px; border-bottom: 1px solid #222; font-size: 13px; }
td.port { color: var(--cyan); } td.service { color: var(--neon); }
td.user { color: var(--yellow); } td.pass { color: var(--neon); }
td.time { color: var(--dim); }
.found { color: var(--neon); } .failed { color: var(--red); }
.stat { display: inline-block; background: var(--panel); border: 1px solid var(--cyan); padding: 8px 16px; margin: 4px; border-radius: 4px; }
.stat .num { font-size: 24px; color: var(--cyan); }
.stat .label { font-size: 10px; color: var(--dim); text-transform: uppercase; }
.warn { background: #1a1a00; border: 1px solid var(--yellow); color: var(--yellow); padding: 10px; margin: 10px 0; border-radius: 4px; font-size: 12px; }
footer { color: var(--dim); font-size: 11px; margin-top: 24px; text-align: center; border-top: 1px solid #222; padding-top: 12px; }
"""


def _esc(text: str) -> str:
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def generate_report(
    db_path: str = "netw_pwn_results.db",
    output_path: str = "report.html",
    title: str = "NETW-PWN Sizma Testi Raporu",
):
    store = ResultStore(db_path)
    scans = store.get_scanned_hosts()
    all_scan_data = {}
    for h in scans:
        all_scan_data[h["host"]] = store.get_scans(h["host"])
    results = store.get_results()
    store.close()

    now = datetime.now().strftime("%Y-%m-%d %H:%M")

    html = f"""<!DOCTYPE html>
<html lang="tr">
<head><meta charset="UTF-8"><title>{_esc(title)}</title><style>{CSS}</style></head>
<body>
<h1>{_esc(title)}</h1>
<div class="subtitle">Olusturma: {now} | NETW-PWN Cyberpunk Sizma Testi Cercevesi</div>

<div class="warn">UYARI: Bu rapor yalnizca yetkili guvenlik testi amaciyla olusturulmustur. Yetkisiz kullanim yasa disidir.</div>

<h2>Ozet</h2>
<div class="panel">
<div class="stat"><div class="num">{len(scans)}</div><div class="label">Taranan Host</div></div>
<div class="stat"><div class="num">{sum(len(v) for v in all_scan_data.values())}</div><div class="label">Acik Port</div></div>
<div class="stat"><div class="num">{len(results)}</div><div class="label">Bulunan Kimlik</div></div>
</div>
"""

    if all_scan_data:
        html += "<h2>Port Tarama Sonuclari</h2>"
        for host_data in scans:
            host = host_data["host"]
            ports = all_scan_data.get(host, [])
            html += f"<div class='panel'><strong style='color:var(--cyan)'>{_esc(host)}</strong> <span style='color:var(--dim)'>| {len(ports)} acik port | Son tarama: {host_data['last_scanned']}</span>"
            if ports:
                html += "<table><tr><th>Port</th><th>Servis / Versiyon</th><th>Tarih</th></tr>"
                for s in ports:
                    html += f"<tr><td class='port'>{s['port']}</td><td class='service'>{_esc(s['service'])}</td><td class='time'>{s['scanned_at']}</td></tr>"
                html += "</table>"
            html += "</div>"

    if results:
        html += "<h2>Bulunan Kimlik Bilgileri</h2>"
        html += "<table><tr><th>Protokol</th><th>Host</th><th>Port</th><th>Kullanici</th><th>Parola</th><th>Sure</th><th>Tarih</th></tr>"
        for r in results:
            html += (
                f"<tr><td style='color:var(--magenta)'>{_esc(r['protocol'])}</td>"
                f"<td class='service'>{_esc(r['host'])}</td>"
                f"<td class='port'>{r['port']}</td>"
                f"<td class='user'>{_esc(r['username'])}</td>"
                f"<td class='pass'>{_esc(r['password'])}</td>"
                f"<td class='time'>{r['elapsed']}s</td>"
                f"<td class='time'>{r.get('found_at', '')}</td></tr>"
            )
        html += "</table>"

    html += f"""
<footer>
NETW-PWN Cyberpunk Sizma Testi Araci | MIT License | {now}<br>
Bu rapor otomatik olarak olusturulmustur.
</footer>
</body></html>"""

    Path(output_path).write_text(html, encoding="utf-8")
    return output_path
