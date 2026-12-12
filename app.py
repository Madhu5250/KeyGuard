from flask import Flask, render_template_string, request, redirect, url_for, Response, flash
import csv
import io
import json
import os
import platform
import sqlite3
import subprocess
from datetime import datetime

app = Flask(__name__)
app.secret_key = "change-this-local-demo-key"
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "keyguard.db")

# These are simple name-based clues, not malware signatures.
INDICATOR_TERMS = (
    "keylogger", "keylog", "pynput", "pyhook",
    "keyboardhook", "keystroke", "logkeys"
)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                process_count INTEGER NOT NULL,
                indicator_count INTEGER NOT NULL,
                startup_count INTEGER NOT NULL,
                status TEXT NOT NULL
            )
        """)

def get_processes():
    """Return visible process names using built-in OS tools."""
    system = platform.system().lower()
    rows = []
    try:
        if system == "windows":
            result = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True, text=True, timeout=15, check=False
            )
            for line in result.stdout.splitlines():
                try:
                    values = next(csv.reader([line]))
                    if values:
                        rows.append({"name": values[0], "pid": values[1] if len(values) > 1 else ""})
                except (csv.Error, StopIteration):
                    continue
        else:
            result = subprocess.run(
                ["ps", "-A", "-o", "pid=,comm="],
                capture_output=True, text=True, timeout=15, check=False
            )
            for line in result.stdout.splitlines():
                parts = line.strip().split(None, 1)
                if parts:
                    rows.append({"pid": parts[0], "name": parts[1] if len(parts) > 1 else ""})
    except (OSError, subprocess.TimeoutExpired):
        pass
    return rows

def get_startup_entries():
    """Read common Windows Run keys; this does not change any settings."""
    if platform.system().lower() != "windows":
        return []
    entries = []
    locations = [
        ("Current user", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
        ("Local machine", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"),
        ("Local machine 32-bit", r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for scope, key in locations:
        try:
            result = subprocess.run(
                ["reg", "query", key],
                capture_output=True, text=True, timeout=10, check=False
            )
            for line in result.stdout.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("HKEY_"):
                    continue
                parts = stripped.split(None, 2)
                if len(parts) >= 3:
                    entries.append({
                        "scope": scope,
                        "name": parts[0],
                        "type": parts[1],
                        "command": parts[2]
                    })
        except (OSError, subprocess.TimeoutExpired):
            continue
    return entries

def latest_scan():
    with db() as conn:
        row = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None

def scan_data():
    processes = get_processes()
    matches = []
    for proc in processes:
        name = proc["name"]
        terms = [term for term in INDICATOR_TERMS if term in name.lower()]
        if terms:
            matches.append({
                "name": name,
                "pid": proc.get("pid", ""),
                "terms": ", ".join(terms),
                "severity": "Review"
            })

    startup = get_startup_entries()
    # A startup entry is shown for review; it is not automatically considered malicious.
    scanned_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    status = "Review recommended" if matches else "No name matches"
    with db() as conn:
        conn.execute(
            "INSERT INTO scans(scanned_at, process_count, indicator_count, startup_count, status) VALUES(?,?,?,?,?)",
            (scanned_at, len(processes), len(matches), len(startup), status)
        )
    return processes, matches, startup

def dashboard_context():
    with db() as conn:
        history = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 8").fetchall()
        total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        total_flags = conn.execute("SELECT COALESCE(SUM(indicator_count),0) FROM scans").fetchone()[0]
    last = latest_scan()
    processes, matches, startup = [], [], []
    if last:
        # Current live lists are loaded on page view so the tables remain useful.
        processes = get_processes()
        startup = get_startup_entries()
        for proc in processes:
            name = proc["name"]
            terms = [term for term in INDICATOR_TERMS if term in name.lower()]
            if terms:
                matches.append({
                    "name": name, "pid": proc.get("pid", ""),
                    "terms": ", ".join(terms), "severity": "Review"
                })
    return {
        "last": last,
        "processes": processes,
        "matches": matches,
        "startup": startup,
        "history": [dict(x) for x in history],
        "total_scans": total_scans,
        "total_flags": total_flags,
        "platform_name": platform.platform(),
        "is_windows": platform.system().lower() == "windows"
    }

PAGE = r"""
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>KeyGuard | Security Operations Center</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
:root{--bg:#070d18;--sidebar:#0a1424;--panel:#101e32;--panel2:#142640;--line:#263d59;--text:#edf5ff;--muted:#91a7c1;--cyan:#36d5f2;--blue:#648cff;--green:#35d6a0;--amber:#ffbd69;--red:#ff7187;--shadow:0 18px 45px rgba(0,0,0,.22)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(ellipse at 78% -12%,rgba(26,105,157,.25),transparent 36%),radial-gradient(ellipse at 12% 70%,rgba(32,74,139,.10),transparent 35%),var(--bg);color:var(--text);font-family:Inter,"Segoe UI",Arial,sans-serif;min-height:100vh}
a{color:inherit}.layout{min-height:100vh}.sidebar{width:258px;position:fixed;inset:0 auto 0 0;background:linear-gradient(180deg,#0b1729,#08111e);border-right:1px solid rgba(113,151,192,.15);padding:25px 17px;z-index:5;display:flex;flex-direction:column}
.brand{display:flex;align-items:center;gap:12px;padding:3px 9px 30px;font-size:19px;font-weight:850;letter-spacing:1.5px}.brandmark{height:40px;width:40px;border-radius:13px;display:grid;place-items:center;background:linear-gradient(145deg,#20d4e8,#416df3);box-shadow:0 8px 24px rgba(31,190,229,.25);font-size:22px}.brand small{display:block;color:#7894b2;font-size:9px;letter-spacing:2px;margin-top:3px;font-weight:700}
.navlabel{font-size:9px;color:#607994;letter-spacing:1.8px;font-weight:800;margin:18px 12px 9px}.nav a{display:flex;align-items:center;gap:13px;padding:12px 13px;margin:4px 0;border-radius:11px;color:#9db2cb;text-decoration:none;font-size:12px;font-weight:650;transition:.2s;border:1px solid transparent}.nav a span:first-child{width:19px;text-align:center;font-size:16px}.nav a.active,.nav a:hover{background:linear-gradient(90deg,rgba(28,176,218,.16),rgba(62,111,225,.08));color:#f5fbff;border-color:rgba(53,194,231,.16)}.nav a.active{box-shadow:inset 3px 0 var(--cyan)}.side-spacer{flex:1}.side-note{padding:14px;border:1px solid #243a55;background:rgba(17,35,57,.75);border-radius:13px;color:#8fa7c2;font-size:10px;line-height:1.7}.side-note strong{color:#d9eaff}.live-dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--green);box-shadow:0 0 10px var(--green);margin-right:7px}
.main{margin-left:258px;padding:28px 34px 35px;max-width:1800px}.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:25px}.eyebrow{font-size:9px;color:var(--cyan);font-weight:850;letter-spacing:2px}.topbar h1{font-size:27px;letter-spacing:-.7px;margin:7px 0 0}.subtitle{color:var(--muted);font-size:12px;margin:7px 0 0}.top-right{display:flex;align-items:center;gap:10px}.pill{border:1px solid #28506b;background:rgba(16,42,62,.75);color:#9ceaff;border-radius:30px;padding:9px 13px;font-size:10px;font-weight:800;letter-spacing:.5px}.user{width:39px;height:39px;border-radius:13px;background:linear-gradient(145deg,#284d76,#26345f);display:grid;place-items:center;font-size:12px;font-weight:850;border:1px solid #426184}
.notice{display:flex;gap:12px;align-items:flex-start;background:linear-gradient(100deg,rgba(115,83,27,.24),rgba(72,56,25,.20));border:1px solid rgba(211,163,73,.42);color:#f0d69d;padding:14px 16px;border-radius:13px;font-size:11px;margin-bottom:19px;line-height:1.7}.notice-icon{font-size:17px}.flash{padding:12px 15px;margin:0 0 17px;border:1px solid rgba(53,214,160,.35);background:rgba(24,117,91,.16);color:#9df0d1;border-radius:11px;font-size:12px}
.grid{display:grid;gap:15px}.stats{grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:16px}.card{background:linear-gradient(145deg,rgba(22,42,67,.96),rgba(14,29,49,.96));border:1px solid rgba(91,127,166,.25);border-radius:17px;padding:19px;box-shadow:var(--shadow);position:relative;overflow:hidden}.stat-card:before{content:"";position:absolute;right:-27px;top:-35px;width:105px;height:105px;border-radius:50%;background:rgba(54,213,242,.055);filter:blur(2px)}.stat-top{display:flex;align-items:center;justify-content:space-between;gap:8px}.stat-label{font-size:10px;color:#a5bad2;font-weight:800;letter-spacing:1px}.stat-icon{width:32px;height:32px;border-radius:10px;display:grid;place-items:center;background:rgba(54,213,242,.11);color:var(--cyan);font-size:15px}.stat-value{font-size:32px;font-weight:850;letter-spacing:-1px;margin:13px 0 4px}.cyan{color:var(--cyan)}.green{color:var(--green)}.orange{color:var(--amber)}.muted{color:var(--muted)}.small{font-size:10px;color:#829bb7}.stat-foot{display:flex;align-items:center;gap:6px;margin-top:11px;color:#7892ae;font-size:9px}
.main-grid{grid-template-columns:1.3fr .9fr;margin-bottom:16px}.section-title{font-size:14px;font-weight:800;margin:0 0 16px;display:flex;justify-content:space-between;align-items:center;gap:10px}.section-title .small{font-weight:500}.chartbox{height:218px;position:relative}.health{display:flex;align-items:center;gap:18px;padding:5px 0 14px}.ring{width:104px;height:104px;border-radius:50%;background:conic-gradient(var(--green) 0 88%,#263e58 88% 100%);display:grid;place-items:center;position:relative;flex-shrink:0}.ring:after{content:"";position:absolute;width:78px;height:78px;background:#14263d;border-radius:50%}.ring span{z-index:1;font-size:15px;font-weight:850}.healthtext strong{font-size:17px;color:var(--green)}.healthtext p{font-size:10px;color:var(--muted);line-height:1.8;margin:6px 0}.system-meta{border-top:1px solid rgba(106,139,174,.18);padding-top:12px;display:flex;justify-content:space-between;gap:10px;font-size:10px;color:#8ba2bd}.actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:13px}.btn{border:0;border-radius:10px;padding:11px 15px;font-weight:800;font-size:11px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:transform .18s,filter .18s}.btn:hover{filter:brightness(1.13);transform:translateY(-1px)}.primary{background:linear-gradient(100deg,#078dbd,#0bb6bd);color:white;box-shadow:0 8px 20px rgba(5,164,190,.18)}.secondary{background:#203b59;color:#eaf4ff;border:1px solid #355474}.two{grid-template-columns:1fr 1fr;margin-bottom:16px}.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:470px}th{text-align:left;color:#7893af;font-size:9px;letter-spacing:1px;padding:11px 9px;border-bottom:1px solid #2b405a;white-space:nowrap}td{font-size:11px;padding:12px 9px;border-bottom:1px solid rgba(46,68,94,.65);color:#d5e3f3;max-width:250px;overflow-wrap:anywhere}tr:last-child td{border-bottom:0}tbody tr:hover{background:rgba(55,104,151,.10)}.tag{font-size:9px;padding:5px 8px;border-radius:20px;background:rgba(255,189,105,.13);color:#ffc77d;white-space:nowrap}.tag.good{background:rgba(53,214,160,.13);color:#72e8bf}.tag.info{background:rgba(100,140,255,.14);color:#a9c0ff}.empty{padding:23px 16px;color:#91a8c2;font-size:11px;text-align:center;background:rgba(8,20,35,.38);border:1px dashed #304967;border-radius:12px;line-height:1.7}.history{margin-bottom:16px}.history-row{display:grid;grid-template-columns:1.2fr 1fr auto;align-items:center;gap:12px;padding:12px 3px;border-bottom:1px solid rgba(46,68,94,.65);font-size:10px;color:#c4d4e7}.history-row:last-child{border:0}.about{margin-bottom:16px}.about p{font-size:11px;line-height:1.9;margin:0;color:#9aafc7}.footer{text-align:center;color:#607995;font-size:9px;letter-spacing:.7px;margin-top:24px;padding:15px 0}.footer span{color:#8ca8c5}
@media(max-width:1150px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.main-grid,.two{grid-template-columns:1fr}.main{padding:24px}}
@media(max-width:720px){.sidebar{width:65px;padding:17px 7px}.brand{padding:2px 5px 25px}.brandmark{width:39px;height:39px}.brand span,.navlabel,.navtxt,.side-note{display:none}.nav a{justify-content:center;padding:13px 4px}.nav a span:first-child{font-size:18px}.main{margin-left:65px;width:calc(100% - 65px);padding:19px 12px 25px}.topbar{align-items:flex-start}.topbar h1{font-size:20px}.subtitle{font-size:10px;max-width:250px}.pill{display:none}.stats{gap:9px}.card{padding:14px;border-radius:14px}.stat-value{font-size:26px}.stat-label{font-size:9px}.stat-icon{width:28px;height:28px}.history-row{grid-template-columns:1fr auto}.history-row span:nth-child(2){grid-column:1/-1;grid-row:2}.history-row span:last-child{grid-column:2;grid-row:1}.notice{font-size:10px}.section-title{font-size:12px}}
@media(max-width:390px){.stats{grid-template-columns:1fr}.topbar h1{font-size:18px}.actions .btn{width:100%}}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
  <div class="brand"><div class="brandmark">🛡</div><span>KEYGUARD<small>SECURITY CONSOLE</small></span></div>
  <div class="navlabel">WORKSPACE</div>
  <nav class="nav">
    <a class="active" href="#overview"><span>▦</span><span class="navtxt">Security Overview</span></a>
    <a href="#processes"><span>◉</span><span class="navtxt">Process Analysis</span></a>
    <a href="#startup"><span>⌁</span><span class="navtxt">Startup Review</span></a>
    <a href="#history"><span>◷</span><span class="navtxt">Scan History</span></a>
    <a href="{{ url_for('report') }}"><span>▤</span><span class="navtxt">Incident Reports</span></a>
  </nav>
  <div class="navlabel">INFORMATION</div>
  <nav class="nav"><a href="#about"><span>ⓘ</span><span class="navtxt">About KeyGuard</span></a></nav>
  <div class="side-spacer"></div>
  <div class="side-note"><span class="live-dot"></span><strong>LOCAL MONITORING</strong><br>Defensive educational scanner. Reviews visible process names and common Windows startup entries. It never records keyboard input.</div>
</aside>
<main class="main" id="overview">
  <header class="topbar">
    <div><div class="eyebrow">ENDPOINT SECURITY&nbsp; / &nbsp;LOCAL DEVICE</div><h1>Security Operations Center</h1><p class="subtitle">Monitor process indicators and review startup activity from one place.</p></div>
    <div class="top-right"><span class="pill"><span class="live-dot"></span>LOCAL SCANNER</span><span class="user">KG</span></div>
  </header>
  <div class="notice"><span class="notice-icon">⚠</span><div><b>Educational detection notice</b><br>Name matches are clues only, not proof of malware. Review unfamiliar items carefully. KeyGuard does not capture keystrokes, inspect typed content, or terminate processes.</div></div>
  {% with messages = get_flashed_messages() %}{% if messages %}{% for message in messages %}<div class="flash">✓ &nbsp;{{ message }}</div>{% endfor %}{% endif %}{% endwith %}
  <section class="grid stats">
    <div class="card stat-card"><div class="stat-top"><div class="stat-label">TOTAL SCANS</div><div class="stat-icon">⌁</div></div><div class="stat-value cyan">{{ total_scans }}</div><div class="small">Saved scan records</div><div class="stat-foot">▰ &nbsp; Scan activity recorded locally</div></div>
    <div class="card stat-card"><div class="stat-top"><div class="stat-label">PROCESSES CHECKED</div><div class="stat-icon">▤</div></div><div class="stat-value">{{ last.process_count if last else '—' }}</div><div class="small">At latest scan</div><div class="stat-foot">◉ &nbsp; Visible process entries</div></div>
    <div class="card stat-card"><div class="stat-top"><div class="stat-label">POSSIBLE INDICATORS</div><div class="stat-icon" style="color:var(--amber);background:rgba(255,189,105,.11)">⚑</div></div><div class="stat-value orange">{{ last.indicator_count if last else '—' }}</div><div class="small">Name matches requiring review</div><div class="stat-foot">⚠ &nbsp; Heuristic clues only</div></div>
    <div class="card stat-card"><div class="stat-top"><div class="stat-label">STARTUP ENTRIES</div><div class="stat-icon" style="color:var(--green);background:rgba(53,214,160,.11)">↗</div></div><div class="stat-value green">{{ last.startup_count if last else '—' }}</div><div class="small">At latest scan</div><div class="stat-foot">⌁ &nbsp; Entries returned by Windows</div></div>
  </section>
  <section class="grid main-grid">
    <div class="card"><h2 class="section-title">📈 Scan activity <span class="small">Recent saved scans</span></h2><div class="chartbox"><canvas id="scanChart"></canvas></div></div>
    <div class="card">
      <h2 class="section-title">🖥 System information <span class="tag info">LOCAL</span></h2>
      <div class="health"><div class="ring"><span>{{ 'READY' if last else 'IDLE' }}</span></div><div class="healthtext"><strong>{{ 'Scanner ready' if last else 'Awaiting first scan' }}</strong><p>{{ platform_name }}<br>{% if last %}Last scan: {{ last.scanned_at }}{% else %}Run a scan to collect local results.{% endif %}</p></div></div>
      <div class="system-meta"><span>Operating system</span><b>{{ 'Windows' if is_windows else 'Other platform' }}</b></div>
      <div class="actions"><form method="post" action="{{ url_for('run_scan') }}"><button class="btn primary" type="submit">⌕ &nbsp; Run Detection Scan</button></form><a class="btn secondary" href="{{ url_for('report') }}">⇩ &nbsp; Export CSV</a></div>
    </div>
  </section>
  <section class="grid two">
    <div class="card" id="processes"><h2 class="section-title">⚠ Possible process indicators <span class="tag">{{ matches|length }} to review</span></h2>
      {% if matches %}<div class="table-wrap"><table><thead><tr><th>PROCESS NAME</th><th>PID</th><th>MATCHED CLUE</th><th>STATUS</th></tr></thead><tbody>{% for p in matches %}<tr><td>{{ p.name }}</td><td>{{ p.pid }}</td><td>{{ p.terms }}</td><td><span class="tag">{{ p.severity }}</span></td></tr>{% endfor %}</tbody></table></div>
      {% else %}<div class="empty">✓ &nbsp; No process names currently match the basic indicator list.<br>This does not prove the device is free of keyloggers.</div>{% endif %}
    </div>
    <div class="card" id="startup"><h2 class="section-title">🚀 Windows startup review <span class="tag info">{{ startup|length }} entries</span></h2>
      {% if startup %}<div class="table-wrap"><table><thead><tr><th>ENTRY</th><th>SCOPE</th><th>COMMAND</th></tr></thead><tbody>{% for s in startup %}<tr><td>{{ s.name }}</td><td>{{ s.scope }}</td><td title="{{ s.command }}">{{ s.command[:55] }}{% if s.command|length > 55 %}…{% endif %}</td></tr>{% endfor %}</tbody></table></div>
      {% elif not is_windows %}<div class="empty">Windows startup registry review is available when this app runs on Windows.</div>
      {% else %}<div class="empty">No startup entries were returned. This section checks common Run registry locations only.</div>{% endif %}
    </div>
  </section>
  <section class="card history" id="history"><h2 class="section-title">🕘 Recent scan history <span class="small">Latest 8 records</span></h2>
    {% if history %}{% for h in history %}<div class="history-row"><span>{{ h.scanned_at }}</span><span>{{ h.process_count }} processes &nbsp;·&nbsp; {{ h.startup_count }} startup entries</span><span class="tag {{ 'good' if h.indicator_count == 0 else '' }}">{{ h.indicator_count }} indicators</span></div>{% endfor %}
    {% else %}<div class="empty">No scan history yet. Select “Run Detection Scan” to begin.</div>{% endif %}
  </section>
  <section class="card about" id="about"><h2 class="section-title">ℹ About KeyGuard</h2><p>KeyGuard is a local educational defensive scanner. It reviews visible process names for a small set of keywords and reads common Windows Run startup entries. A match can be harmless, and malicious software can use names that do not match these clues. Investigate findings with trusted security software or a qualified technician. KeyGuard does not log keystrokes, read passwords, disable programs, or remove files.</p></section>
  <div class="footer">KEYGUARD <span>·</span> LOCAL EDUCATIONAL SECURITY MONITOR <span>·</span> NOT A REPLACEMENT FOR ANTIVIRUS SOFTWARE</div>
</main>
</div>
<script>
const labels = {{ history|map(attribute='scanned_at')|list|tojson }};
const counts = {{ history|map(attribute='indicator_count')|list|tojson }};
const canvas = document.getElementById('scanChart');
if (canvas && window.Chart) {
  new Chart(canvas, {type:'line',data:{labels:labels.slice().reverse(),datasets:[{label:'Possible indicators',data:counts.slice().reverse(),borderColor:'#36d5f2',backgroundColor:'rgba(54,213,242,.12)',fill:true,tension:.38,pointRadius:3,pointHoverRadius:6,pointBackgroundColor:'#36d5f2',borderWidth:2}]},options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{display:false},tooltip:{backgroundColor:'#0b1729',borderColor:'#34516e',borderWidth:1,titleColor:'#edf5ff',bodyColor:'#b9cce2'}},scales:{x:{ticks:{color:'#829bb7',maxTicksLimit:5,font:{size:9}},grid:{color:'rgba(120,150,180,.07)'}},y:{beginAtZero:true,ticks:{color:'#829bb7',precision:0,font:{size:9}},grid:{color:'rgba(120,150,180,.09)'}}}}});
}
</script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(PAGE, **dashboard_context())

@app.route("/scan", methods=["POST"])
def run_scan():
    processes, matches, startup = scan_data()
    flash(f"Scan completed: reviewed {len(processes)} process entries, found {len(matches)} name matches, and returned {len(startup)} startup entries.")
    return redirect(url_for("index"))

@app.route("/report")
def report():
    with db() as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Scan ID", "Scanned At", "Processes Checked", "Possible Indicators", "Startup Entries", "Status"])
    for row in rows:
        writer.writerow([row["id"], row["scanned_at"], row["process_count"], row["indicator_count"], row["startup_count"], row["status"]])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=keyguard_scan_history.csv"}
    )

@app.route("/health")
def health():
    return {"status": "ok", "app": "KeyGuard"}

if __name__ == "__main__":
    init_db()
    print("KeyGuard is running at http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
