import os
import json
import psycopg2
import psycopg2.extras
from flask import Flask, jsonify, request, Response

app = Flask(__name__)

PG_USER = os.environ.get("POSTGRES_USER", "nids")
PG_PASS = os.environ["POSTGRES_PASSWORD"]
PG_HOST = os.environ.get("PG_HOST", "db")
DBS = ["auth_db", "alerts_db"]


def get_con(dbname):
    if dbname not in DBS:
        raise ValueError("Invalid DB")
    return psycopg2.connect(
        host=PG_HOST, port=5432, dbname=dbname, user=PG_USER, password=PG_PASS,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )


@app.get("/api/tables")
def list_tables():
    out = {}
    for dbn in DBS:
        con = get_con(dbn)
        try:
            cur = con.cursor()
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' ORDER BY table_name"
            )
            tbls = []
            for r in cur.fetchall():
                t = r["table_name"]
                cur.execute(f'SELECT COUNT(*) AS n FROM "{t}"')
                cnt = cur.fetchone()["n"]
                tbls.append({"name": t, "count": cnt})
            out[dbn] = tbls
        finally:
            con.close()
    return jsonify(out)


@app.get("/api/rows/<dbname>/<table>")
def get_rows(dbname, table):
    if dbname not in DBS:
        return jsonify(error="Invalid database"), 400
    con = get_con(dbname)
    try:
        cur = con.cursor()
        cur.execute(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = 'public' AND table_name = %s",
            (table,),
        )
        if not cur.fetchone():
            return jsonify(error="Table not found"), 404
        cur.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position",
            (table,),
        )
        cols = [r["column_name"] for r in cur.fetchall()]
        order_col = "id" if "id" in cols else cols[0]
        cur.execute(f'SELECT * FROM "{table}" ORDER BY "{order_col}" DESC LIMIT 100')
        rows = []
        for r in cur.fetchall():
            clean = {}
            for k, v in r.items():
                if v is None:
                    clean[k] = None
                elif isinstance(v, (dict, list)):
                    clean[k] = json.dumps(v)
                else:
                    s = str(v)
                    if "password" in k.lower() and len(s) > 28:
                        s = s[:24] + "…"
                    elif len(s) > 160:
                        s = s[:157] + "…"
                    clean[k] = s
            rows.append(clean)
        cur.execute(f'SELECT COUNT(*) AS n FROM "{table}"')
        total = cur.fetchone()["n"]
        return jsonify(database=dbname, table=table, columns=cols, rows=rows, total=total)
    finally:
        con.close()


HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SentinelIQ · Database Explorer</title>
<style>
  :root {
    --bg:#0b0f14; --sidebar:#0f141b; --card:#131922; --surface:#18202c;
    --border:#232d3b; --text:#f1f5f9; --muted:#8b97a8; --accent:#14b8a6;
    --accent-soft:rgba(20,184,166,0.14);
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;display:flex;height:100vh;overflow:hidden}
  aside{width:270px;background:var(--sidebar);border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0}
  .brand{padding:18px 20px;border-bottom:1px solid var(--border);font-size:18px;font-weight:700;letter-spacing:-0.3px}
  .brand span{color:var(--accent)}
  .brand small{display:block;font-size:11px;font-weight:500;color:var(--muted);margin-top:3px}
  .nav{flex:1;overflow-y:auto;padding:12px}
  .db-label{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted);padding:12px 10px 6px}
  .tbl-btn{width:100%;display:flex;align-items:center;justify-content:space-between;background:transparent;border:1px solid transparent;color:var(--text);padding:8px 11px;border-radius:9px;cursor:pointer;font-size:13.5px;text-align:left;margin-bottom:2px;transition:0.15s}
  .tbl-btn:hover{background:var(--surface)}
  .tbl-btn.active{background:var(--accent-soft);border-color:rgba(20,184,166,0.45);color:var(--accent);font-weight:600}
  .cnt{font-family:Consolas,monospace;font-size:11.5px;color:var(--muted);background:var(--surface);padding:2px 7px;border-radius:999px}
  .tbl-btn.active .cnt{color:var(--accent);background:rgba(20,184,166,0.18)}
  main{flex:1;display:flex;flex-direction:column;min-width:0}
  header{padding:16px 24px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:14px;background:var(--sidebar)}
  .title-wrap{display:flex;align-items:center;gap:10px}
  .db-pill{font-family:Consolas,monospace;font-size:12px;color:var(--accent);background:var(--accent-soft);border:1px solid rgba(20,184,166,0.35);padding:3px 9px;border-radius:999px}
  h1{margin:0;font-size:19px;font-weight:700}
  .tools{display:flex;align-items:center;gap:10px}
  .search{background:var(--card);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:9px;font-size:13px;width:240px;outline:none}
  .search:focus{border-color:var(--accent)}
  .btn{background:var(--surface);border:1px solid var(--border);color:var(--text);padding:8px 13px;border-radius:9px;font-size:13px;font-weight:600;cursor:pointer}
  .btn:hover{border-color:var(--accent);color:var(--accent)}
  .content{flex:1;overflow:auto;padding:18px 24px}
  .card{background:var(--card);border:1px solid var(--border);border-radius:14px;overflow:hidden}
  .scroll{overflow-x:auto}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th{position:sticky;top:0;background:var(--surface);color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:0.6px;text-align:left;padding:11px 14px;border-bottom:1px solid var(--border);white-space:nowrap}
  td{padding:10px 14px;border-bottom:1px solid rgba(35,45,59,0.65);color:var(--text);max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:Consolas,monospace;font-size:12.5px}
  tr:hover td{background:rgba(20,184,166,0.05)}
  .null{color:#4b5563;font-style:italic}
  .empty{padding:48px;text-align:center;color:var(--muted);font-size:14px}
</style>
</head>
<body>
  <aside>
    <div class="brand">Sentinel<span>IQ</span><small>PostgreSQL 16 Live Explorer</small></div>
    <div class="nav" id="nav"></div>
  </aside>
  <main>
    <header>
      <div class="title-wrap">
        <span class="db-pill" id="cur-db">auth_db</span>
        <h1 id="cur-tbl">users</h1>
        <span class="cnt" id="cur-cnt">0 rows</span>
      </div>
      <div class="tools">
        <input class="search" id="q" placeholder="Filter visible rows..." oninput="renderRows()" />
        <button class="btn" onclick="loadTable(state.db, state.tbl)">↻ Refresh</button>
      </div>
    </header>
    <div class="content">
      <div class="card"><div class="scroll" id="grid"></div></div>
    </div>
  </main>
<script>
const state = { db: 'auth_db', tbl: 'users', data: null };
async function init() {
  const res = await fetch('/api/tables');
  const dbs = await res.json();
  const nav = document.getElementById('nav');
  nav.innerHTML = '';
  for (const [db, tables] of Object.entries(dbs)) {
    const lbl = document.createElement('div');
    lbl.className = 'db-label';
    lbl.textContent = db;
    nav.appendChild(lbl);
    for (const t of tables) {
      const b = document.createElement('button');
      b.className = 'tbl-btn' + (db === state.db && t.name === state.tbl ? ' active' : '');
      b.dataset.db = db; b.dataset.tbl = t.name;
      b.innerHTML = `<span>${t.name}</span><span class="cnt">${t.count}</span>`;
      b.onclick = () => loadTable(db, t.name);
      nav.appendChild(b);
    }
  }
  loadTable(state.db, state.tbl);
}
async function loadTable(db, tbl) {
  state.db = db; state.tbl = tbl;
  document.querySelectorAll('.tbl-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.db === db && b.dataset.tbl === tbl)
  );
  document.getElementById('cur-db').textContent = db;
  document.getElementById('cur-tbl').textContent = tbl;
  document.getElementById('grid').innerHTML = '<div class="empty">Loading...</div>';
  const res = await fetch(`/api/rows/${db}/${tbl}`);
  state.data = await res.json();
  document.getElementById('cur-cnt').textContent = `${state.data.total} rows`;
  renderRows();
}
function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function renderRows() {
  const d = state.data;
  if (!d || !d.rows || !d.rows.length) {
    document.getElementById('grid').innerHTML = '<div class="empty">No records in this table.</div>';
    return;
  }
  const q = document.getElementById('q').value.trim().toLowerCase();
  const rows = q ? d.rows.filter(r => Object.values(r).some(v => v !== null && String(v).toLowerCase().includes(q))) : d.rows;
  if (!rows.length) {
    document.getElementById('grid').innerHTML = '<div class="empty">No matching rows.</div>';
    return;
  }
  const head = d.columns.map(c => `<th>${esc(c)}</th>`).join('');
  const body = rows.map(r => '<tr>' + d.columns.map(c => {
    const v = r[c];
    return v === null ? '<td class="null">null</td>' : `<td title="${esc(v)}">${esc(v)}</td>`;
  }).join('') + '</tr>').join('');
  document.getElementById('grid').innerHTML = `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}
init();
</script>
</body>
</html>"""


@app.get("/")
def index():
    return Response(HTML, mimetype="text/html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
