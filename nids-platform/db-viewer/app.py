import csv
import io
import json
import os
import re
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
        host=PG_HOST,
        port=5432,
        dbname=dbname,
        user=PG_USER,
        password=PG_PASS,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )


def _format_cell(col, val, truncate=True):
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        s = json.dumps(val, ensure_ascii=False)
    else:
        s = str(val)
    if "password" in col.lower() and len(s) > 28:
        return s[:20] + "••••••••"
    if truncate and len(s) > 180:
        return s[:177] + "…"
    return s


@app.get("/api/overview")
def overview():
    dbs = {}
    total_tables = 0
    total_rows = 0
    pg_version = "PostgreSQL 16"
    for dbn in DBS:
        con = get_con(dbn)
        try:
            cur = con.cursor()
            if dbn == DBS[0]:
                cur.execute("SHOW server_version")
                pg_version = "PostgreSQL " + cur.fetchone()["server_version"].split()[0]
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' ORDER BY table_name"
            )
            tbls = []
            for r in cur.fetchall():
                t = r["table_name"]
                cur.execute(f'SELECT COUNT(*) AS n FROM "{t}"')
                cnt = int(cur.fetchone()["n"])
                total_tables += 1
                total_rows += cnt
                tbls.append({"name": t, "count": cnt})
            dbs[dbn] = tbls
        finally:
            con.close()
    return jsonify(
        version=pg_version,
        databases=dbs,
        total_tables=total_tables,
        total_rows=total_rows,
    )


@app.get("/api/tables")
def list_tables():
    data = overview().get_json()
    return jsonify(data["databases"])


@app.get("/api/rows/<dbname>/<table>")
def get_rows(dbname, table):
    if dbname not in DBS:
        return jsonify(error="Invalid database"), 400
    limit = min(200, max(10, int(request.args.get("limit", 50) or 50)))
    offset = max(0, int(request.args.get("offset", 0) or 0))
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
            "SELECT column_name, data_type, is_nullable, column_default "
            "FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s ORDER BY ordinal_position",
            (table,),
        )
        schema = [dict(r) for r in cur.fetchall()]
        cols = [r["column_name"] for r in schema]
        order_col = "id" if "id" in cols else cols[0]
        cur.execute(
            f'SELECT * FROM "{table}" ORDER BY "{order_col}" DESC LIMIT %s OFFSET %s',
            (limit, offset),
        )
        raw_rows = cur.fetchall()
        rows = []
        full_rows = []
        for r in raw_rows:
            rows.append({k: _format_cell(k, v, truncate=True) for k, v in r.items()})
            full_rows.append({k: _format_cell(k, v, truncate=False) for k, v in r.items()})
        cur.execute(f'SELECT COUNT(*) AS n FROM "{table}"')
        total = int(cur.fetchone()["n"])
        return jsonify(
            database=dbname,
            table=table,
            columns=cols,
            schema=schema,
            rows=rows,
            full_rows=full_rows,
            total=total,
            limit=limit,
            offset=offset,
        )
    finally:
        con.close()


@app.get("/api/export/<dbname>/<table>.csv")
def export_csv(dbname, table):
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
        cur.execute(f'SELECT * FROM "{table}" ORDER BY "{order_col}" DESC LIMIT 1000')
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(cols)
        for r in cur.fetchall():
            writer.writerow([_format_cell(c, r.get(c), truncate=False) or "" for c in cols])
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{dbname}_{table}.csv"'},
        )
    finally:
        con.close()


_FORBIDDEN_SQL = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE|COPY|VACUUM|EXECUTE)\b",
    re.IGNORECASE,
)


@app.post("/api/query")
def run_readonly_sql():
    d = request.get_json(silent=True) or {}
    dbname = str(d.get("database") or "alerts_db").strip()
    sql = str(d.get("sql") or "").strip().rstrip(";")
    if dbname not in DBS:
        return jsonify(error="Invalid database"), 400
    if not sql:
        return jsonify(error="Please enter a SELECT query"), 400
    if not re.match(r"^(SELECT|WITH|EXPLAIN|SHOW)\b", sql, re.IGNORECASE) or _FORBIDDEN_SQL.search(sql):
        return jsonify(error="Read-only mode: only SELECT / WITH / EXPLAIN / SHOW queries are allowed."), 400
    con = get_con(dbname)
    try:
        con.set_session(readonly=True, autocommit=True)
        cur = con.cursor()
        cur.execute(sql)
        fetched = cur.fetchmany(200)
        cols = [desc[0] for desc in (cur.description or [])]
        rows = [{k: _format_cell(k, v, truncate=True) for k, v in dict(r).items()} for r in fetched]
        return jsonify(columns=cols, rows=rows, count=len(rows))
    except Exception as e:
        return jsonify(error=str(e)), 400
    finally:
        con.close()


HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SentinelIQ · Database Studio</title>
<style>
  :root {
    --bg:#080c11; --sidebar:#0c1118; --card:#101720; --surface:#16202d; --surface-2:#1b2838;
    --border:#1f2c3c; --border-strong:#2c3e54; --text:#f1f5f9; --text-2:#94a3b8; --muted:#64748b;
    --accent:#14b8a6; --accent-hi:#2dd4bf; --accent-soft:rgba(20,184,166,0.13);
    --danger:#f87171; --danger-soft:rgba(248,113,113,0.14);
    --warn:#fbbf24; --warn-soft:rgba(251,191,36,0.14);
    --ok:#34d399; --ok-soft:rgba(52,211,153,0.14);
    --blue:#60a5fa; --blue-soft:rgba(96,165,250,0.14);
    --shadow:0 16px 40px rgba(0,0,0,0.45);
  }
  [data-theme="light"] {
    --bg:#f4f7fa; --sidebar:#ffffff; --card:#ffffff; --surface:#f1f5f9; --surface-2:#e2e8f0;
    --border:#e2e8f0; --border-strong:#cbd5e1; --text:#0f172a; --text-2:#475569; --muted:#64748b;
    --accent:#0d9488; --accent-hi:#0f766e; --accent-soft:rgba(13,148,136,0.10);
    --shadow:0 12px 30px rgba(15,23,42,0.08);
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;display:flex;height:100vh;overflow:hidden;-webkit-font-smoothing:antialiased}

  /* Sidebar */
  aside{width:276px;background:var(--sidebar);border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0}
  .brand{padding:18px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:12px}
  .brand-mark{width:34px;height:34px;border-radius:10px;background:linear-gradient(135deg,#14b8a6,#0f766e);display:flex;align-items:center;justify-content:center;color:#fff;box-shadow:0 4px 14px rgba(20,184,166,0.3);flex-shrink:0}
  .brand-text{font-size:17px;font-weight:700;letter-spacing:-0.3px;line-height:1.2}
  .brand-text span{color:var(--accent)}
  .brand-sub{font-size:11px;font-weight:500;color:var(--text-2);display:flex;align-items:center;gap:6px;margin-top:2px}
  .dot-live{width:7px;height:7px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok);display:inline-block}

  .side-search{padding:12px 14px 4px}
  .side-search input{width:100%;background:var(--surface);border:1px solid var(--border);color:var(--text);padding:7px 10px;border-radius:8px;font-size:12.5px;outline:none}
  .side-search input:focus{border-color:var(--accent)}

  .nav{flex:1;overflow-y:auto;padding:8px 12px 16px}
  .db-group{margin-top:10px}
  .db-label{display:flex;align-items:center;justify-content:space-between;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:var(--muted);padding:8px 10px 6px}
  .db-label-tag{font-family:Consolas,monospace;font-size:10px;color:var(--accent);background:var(--accent-soft);padding:1px 6px;border-radius:999px}
  .tbl-btn{width:100%;display:flex;align-items:center;justify-content:space-between;gap:8px;background:transparent;border:1px solid transparent;color:var(--text-2);padding:8px 10px;border-radius:9px;cursor:pointer;font-size:13px;text-align:left;margin-bottom:2px;transition:all 0.14s ease}
  .tbl-btn:hover{background:var(--surface);color:var(--text)}
  .tbl-btn.active{background:var(--accent-soft);border-color:rgba(20,184,166,0.4);color:var(--accent-hi);font-weight:600}
  .tbl-left{display:flex;align-items:center;gap:8px;min-width:0}
  .tbl-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .cnt{font-family:Consolas,monospace;font-size:11px;color:var(--muted);background:var(--surface);padding:2px 7px;border-radius:999px;flex-shrink:0}
  .tbl-btn.active .cnt{color:var(--accent-hi);background:rgba(20,184,166,0.18)}

  .side-foot{padding:12px 14px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:8px}
  .foot-link{color:var(--text-2);text-decoration:none;font-size:12px;font-weight:600;display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border-radius:8px;border:1px solid var(--border);background:var(--surface);transition:0.15s}
  .foot-link:hover{border-color:var(--accent);color:var(--accent)}

  /* Main */
  main{flex:1;display:flex;flex-direction:column;min-width:0;background:var(--bg)}
  header{padding:14px 24px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:14px;background:var(--sidebar);flex-wrap:wrap}
  .title-wrap{display:flex;align-items:center;gap:10px;min-width:0}
  .db-pill{font-family:Consolas,monospace;font-size:12px;font-weight:600;color:var(--accent-hi);background:var(--accent-soft);border:1px solid rgba(20,184,166,0.35);padding:3px 10px;border-radius:999px}
  h1{margin:0;font-size:18px;font-weight:700;letter-spacing:-0.2px}
  .tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .tabs{display:inline-flex;background:var(--surface);border:1px solid var(--border);border-radius:9px;padding:3px;gap:2px}
  .tab{background:transparent;border:none;color:var(--text-2);padding:5px 12px;border-radius:7px;font-size:12.5px;font-weight:600;cursor:pointer;transition:0.14s}
  .tab.active{background:var(--card);color:var(--accent-hi);box-shadow:0 1px 4px rgba(0,0,0,0.2)}
  .search{background:var(--card);border:1px solid var(--border);color:var(--text);padding:7px 12px;border-radius:9px;font-size:12.5px;width:210px;outline:none}
  .search:focus{border-color:var(--accent)}
  .btn{background:var(--surface);border:1px solid var(--border);color:var(--text);padding:7px 12px;border-radius:9px;font-size:12.5px;font-weight:600;cursor:pointer;display:inline-flex;align-items:center;gap:6px;transition:0.14s}
  .btn:hover{border-color:var(--accent);color:var(--accent-hi)}
  .btn.primary{background:var(--accent);border-color:var(--accent);color:#042f2e}
  .btn.primary:hover{filter:brightness(1.08);color:#042f2e}
  .btn:disabled{opacity:0.45;cursor:not-allowed}

  .content{flex:1;overflow:auto;padding:18px 24px 28px}

  /* KPI Strip */
  .kpi-row{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:16px}
  .kpi{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:13px 16px}
  .kpi small{display:block;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.6px;color:var(--muted)}
  .kpi strong{display:block;font-size:20px;font-weight:700;margin-top:4px;font-family:Consolas,monospace;color:var(--text)}
  .kpi span{font-size:11.5px;color:var(--text-2)}

  /* Table Card */
  .card{background:var(--card);border:1px solid var(--border);border-radius:14px;overflow:hidden;box-shadow:0 2px 12px rgba(0,0,0,0.12)}
  .card-bar{padding:10px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--sidebar);font-size:12px;color:var(--text-2)}
  .scroll{overflow-x:auto;max-height:calc(100vh - 285px)}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th{position:sticky;top:0;z-index:2;background:var(--surface);color:var(--text-2);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.6px;text-align:left;padding:11px 14px;border-bottom:1px solid var(--border);white-space:nowrap;cursor:pointer;user-select:none}
  th:hover{color:var(--accent-hi)}
  td{padding:10px 14px;border-bottom:1px solid var(--border);color:var(--text);max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:'JetBrains Mono',Consolas,monospace;font-size:12px}
  tbody tr{cursor:pointer;transition:background 0.1s}
  tbody tr:hover td{background:rgba(20,184,166,0.06)}
  .null{color:var(--muted);font-style:italic}
  .empty{padding:48px;text-align:center;color:var(--text-2);font-size:13.5px}

  /* Semantic Pills */
  .pill{display:inline-flex;align-items:center;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:0.2px}
  .pill.ok{background:var(--ok-soft);color:var(--ok)}
  .pill.danger{background:var(--danger-soft);color:var(--danger)}
  .pill.warn{background:var(--warn-soft);color:var(--warn)}
  .pill.blue{background:var(--blue-soft);color:var(--blue)}

  /* Pagination */
  .pager{padding:10px 16px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;font-size:12px;color:var(--text-2);background:var(--sidebar)}

  /* SQL Console */
  .sql-box{padding:16px}
  .sql-presets{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
  .sql-presets button{font-size:11.5px;padding:4px 10px;border-radius:999px;border:1px solid var(--border);background:var(--surface);color:var(--text-2);cursor:pointer}
  .sql-presets button:hover{border-color:var(--accent);color:var(--accent-hi)}
  textarea.sql-input{width:100%;min-height:110px;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:12px;font-family:'JetBrains Mono',Consolas,monospace;font-size:13px;outline:none;resize:vertical}
  textarea.sql-input:focus{border-color:var(--accent)}
  .sql-err{margin-top:10px;padding:10px 12px;border-radius:9px;background:var(--danger-soft);color:var(--danger);font-size:12.5px;font-family:Consolas,monospace}

  /* Row Inspector Modal */
  .backdrop{position:fixed;inset:0;background:rgba(4,8,14,0.72);backdrop-filter:blur(4px);display:none;align-items:center;justify-content:center;z-index:50;padding:20px}
  .backdrop.open{display:flex}
  .modal{width:min(740px,100%);max-height:85vh;background:var(--card);border:1px solid var(--border-strong);border-radius:16px;box-shadow:var(--shadow);display:flex;flex-direction:column;overflow:hidden}
  .modal-head{padding:14px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;background:var(--sidebar)}
  .modal-body{padding:16px 20px;overflow-y:auto;display:flex;flex-direction:column;gap:10px}
  .field-row{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:10px 12px}
  .field-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:4px}
  .field-key{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.6px;color:var(--accent-hi)}
  .field-val{font-family:'JetBrains Mono',Consolas,monospace;font-size:12px;color:var(--text);white-space:pre-wrap;word-break:break-word;margin:0}
  .copy-mini{background:transparent;border:1px solid var(--border);color:var(--text-2);font-size:11px;padding:2px 8px;border-radius:6px;cursor:pointer}
  .copy-mini:hover{border-color:var(--accent);color:var(--accent-hi)}

  @media (max-width: 960px) {
    .kpi-row{grid-template-columns:repeat(2,minmax(0,1fr))}
    aside{width:220px}
  }
</style>
</head>
<body>
  <aside>
    <div class="brand">
      <div class="brand-mark">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
          <path d="M12 2L4 5.5v6c0 5.3 3.4 9.9 8 11.5 4.6-1.6 8-6.2 8-11.5v-6L12 2z"/>
          <polyline points="9 12 11 14 15 10"/>
        </svg>
      </div>
      <div>
        <div class="brand-text">Sentinel<span>IQ</span></div>
        <div class="brand-sub"><span class="dot-live"></span><span id="pg-ver">PostgreSQL 16</span></div>
      </div>
    </div>
    <div class="side-search">
      <input id="tbl-filter" placeholder="Search tables..." oninput="renderSidebar()" />
    </div>
    <div class="nav" id="nav"></div>
    <div class="side-foot">
      <a class="foot-link" href="http://localhost:8088" target="_blank" rel="noreferrer">← Dashboard</a>
      <button class="btn" style="padding:6px 10px" onclick="toggleTheme()" id="theme-btn" title="Toggle light/dark theme">☀</button>
    </div>
  </aside>

  <main>
    <header>
      <div class="title-wrap">
        <span class="db-pill" id="cur-db">auth_db</span>
        <h1 id="cur-tbl">users</h1>
        <span class="cnt" id="cur-cnt">0 rows</span>
      </div>
      <div class="tools">
        <div class="tabs">
          <button class="tab active" data-tab="data" onclick="setTab('data')">Data</button>
          <button class="tab" data-tab="schema" onclick="setTab('schema')">Schema</button>
          <button class="tab" data-tab="sql" onclick="setTab('sql')">SQL Query</button>
        </div>
        <input class="search" id="q" placeholder="Filter visible rows..." oninput="renderView()" />
        <button class="btn" onclick="exportCsv()">⬇ CSV</button>
        <button class="btn" onclick="refreshAll()">↻ Refresh</button>
      </div>
    </header>

    <div class="content">
      <div class="kpi-row">
        <div class="kpi"><small>Databases</small><strong id="kpi-dbs">2</strong><span>auth_db · alerts_db</span></div>
        <div class="kpi"><small>Total Tables</small><strong id="kpi-tables">—</strong><span>Public schema</span></div>
        <div class="kpi"><small>Selected Table</small><strong id="kpi-rows">—</strong><span id="kpi-tbl-name">users</span></div>
        <div class="kpi"><small>Engine Status</small><strong style="color:var(--ok)">Healthy</strong><span id="kpi-sync">Live connection</span></div>
      </div>

      <div class="card" id="main-card"></div>
    </div>
  </main>

  <div class="backdrop" id="modal-bg" onclick="if(event.target===this) closeModal()">
    <div class="modal" role="dialog" aria-modal="true">
      <div class="modal-head">
        <strong id="modal-title" style="font-size:15px">Row Inspector</strong>
        <button class="btn" style="padding:4px 10px" onclick="closeModal()">✕</button>
      </div>
      <div class="modal-body" id="modal-body"></div>
    </div>
  </div>

<script>
const state = {
  overview: null,
  db: 'auth_db',
  tbl: 'users',
  tab: 'data',
  data: null,
  offset: 0,
  limit: 50,
  sortCol: null,
  sortAsc: true,
  sqlText: 'SELECT id, time, type, src, dst, dport, detail FROM alerts ORDER BY id DESC LIMIT 25;',
  sqlRes: null,
  sqlErr: ''
};

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme');
  const next = cur === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  document.getElementById('theme-btn').textContent = next === 'light' ? '☾' : '☀';
  localStorage.setItem('siq_db_theme', next);
}
(function initTheme(){
  const saved = localStorage.getItem('siq_db_theme');
  if (saved === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
    document.getElementById('theme-btn').textContent = '☾';
  }
})();

function esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function pillHtml(col, val) {
  const c = col.toLowerCase();
  const v = String(val).toLowerCase();
  if (c === 'status' || c === 'role' || c === 'is_verified' || c === 'action') {
    if (['active','online','applied','true','resolved','admin'].includes(v)) return `<span class="pill ok">${esc(val)}</span>`;
    if (['blocked','critical','failed','block','false'].includes(v)) return `<span class="pill danger">${esc(val)}</span>`;
    if (['pending_apply','investigating','unblock_requested','high','unblock'].includes(v)) return `<span class="pill warn">${esc(val)}</span>`;
    return `<span class="pill blue">${esc(val)}</span>`;
  }
  return esc(val);
}

async function init() {
  const res = await fetch('/api/overview');
  state.overview = await res.json();
  document.getElementById('pg-ver').textContent = state.overview.version;
  document.getElementById('kpi-dbs').textContent = Object.keys(state.overview.databases).length;
  document.getElementById('kpi-tables').textContent = state.overview.total_tables;
  renderSidebar();
  await loadTable(state.db, state.tbl, 0);
}

async function refreshAll() {
  const res = await fetch('/api/overview');
  state.overview = await res.json();
  document.getElementById('kpi-tables').textContent = state.overview.total_tables;
  renderSidebar();
  if (state.tab === 'sql') return runSql();
  await loadTable(state.db, state.tbl, state.offset);
}

function renderSidebar() {
  const dbs = state.overview?.databases || {};
  const f = (document.getElementById('tbl-filter').value || '').trim().toLowerCase();
  const nav = document.getElementById('nav');
  nav.innerHTML = '';
  for (const [db, tables] of Object.entries(dbs)) {
    const filtered = f ? tables.filter(t => t.name.toLowerCase().includes(f) || db.includes(f)) : tables;
    if (!filtered.length) continue;
    const grp = document.createElement('div');
    grp.className = 'db-group';
    grp.innerHTML = `<div class="db-label"><span>${esc(db)}</span><span class="db-label-tag">${filtered.length}</span></div>`;
    for (const t of filtered) {
      const b = document.createElement('button');
      b.className = 'tbl-btn' + (db === state.db && t.name === state.tbl ? ' active' : '');
      b.innerHTML = `<span class="tbl-left"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M9 21V9"/></svg><span class="tbl-name">${esc(t.name)}</span></span><span class="cnt">${t.count}</span>`;
      b.onclick = () => { state.tab = 'data'; updateTabs(); loadTable(db, t.name, 0); };
      grp.appendChild(b);
    }
    nav.appendChild(grp);
  }
}

function updateTabs() {
  document.querySelectorAll('.tab').forEach(b => b.classList.toggle('active', b.dataset.tab === state.tab));
}

function setTab(t) {
  state.tab = t;
  updateTabs();
  renderView();
}

async function loadTable(db, tbl, offset = 0) {
  state.db = db;
  state.tbl = tbl;
  state.offset = offset;
  state.sortCol = null;
  renderSidebar();
  document.getElementById('cur-db').textContent = db;
  document.getElementById('cur-tbl').textContent = tbl;
  document.getElementById('kpi-tbl-name').textContent = `${db}.${tbl}`;
  document.getElementById('main-card').innerHTML = '<div class="empty">Loading table data...</div>';
  const res = await fetch(`/api/rows/${db}/${tbl}?limit=${state.limit}&offset=${offset}`);
  state.data = await res.json();
  document.getElementById('cur-cnt').textContent = `${state.data.total.toLocaleString()} rows`;
  document.getElementById('kpi-rows').textContent = state.data.total.toLocaleString();
  document.getElementById('kpi-sync').textContent = 'Updated ' + new Date().toLocaleTimeString();
  renderView();
}

function sortBy(col) {
  if (state.sortCol === col) state.sortAsc = !state.sortAsc;
  else { state.sortCol = col; state.sortAsc = true; }
  renderView();
}

function exportCsv() {
  window.open(`/api/export/${state.db}/${state.tbl}.csv`, '_blank');
}

function openInspector(idx) {
  const row = state.data?.full_rows?.[idx];
  if (!row) return;
  document.getElementById('modal-title').textContent = `${state.db}.${state.tbl} · Row Inspector`;
  const body = document.getElementById('modal-body');
  body.innerHTML = Object.entries(row).map(([k, v]) => {
    let pretty = v === null ? 'null' : String(v);
    if (v && (pretty.startsWith('{') || pretty.startsWith('['))) {
      try { pretty = JSON.stringify(JSON.parse(pretty), null, 2); } catch {}
    }
    return `<div class="field-row">
      <div class="field-top">
        <span class="field-key">${esc(k)}</span>
        <button class="copy-mini" onclick="navigator.clipboard.writeText(${JSON.stringify(pretty)}); this.textContent='Copied'">Copy</button>
      </div>
      <pre class="field-val ${v === null ? 'null' : ''}">${esc(pretty)}</pre>
    </div>`;
  }).join('');
  document.getElementById('modal-bg').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-bg').classList.remove('open');
}

function renderDataView() {
  const d = state.data;
  if (!d || !d.rows || !d.rows.length) {
    return '<div class="empty">No records in this table yet.</div>';
  }
  const q = (document.getElementById('q').value || '').trim().toLowerCase();
  let indexed = d.rows.map((r, i) => ({ r, i }));
  if (q) {
    indexed = indexed.filter(({ r }) => Object.values(r).some(v => v !== null && String(v).toLowerCase().includes(q)));
  }
  if (state.sortCol) {
    const col = state.sortCol;
    const dir = state.sortAsc ? 1 : -1;
    indexed.sort((a, b) => {
      const av = a.r[col] ?? '', bv = b.r[col] ?? '';
      return String(av).localeCompare(String(bv), undefined, { numeric: true }) * dir;
    });
  }
  const head = d.columns.map(c => {
    const arrow = state.sortCol === c ? (state.sortAsc ? ' ▲' : ' ▼') : '';
    return `<th onclick="sortBy('${esc(c)}')">${esc(c)}${arrow}</th>`;
  }).join('');
  const body = indexed.length
    ? indexed.map(({ r, i }) => `<tr onclick="openInspector(${i})">` + d.columns.map(c => {
        const v = r[c];
        return v === null ? '<td class="null">null</td>' : `<td title="${esc(v)}">${pillHtml(c, v)}</td>`;
      }).join('') + '</tr>').join('')
    : `<tr><td colspan="${d.columns.length}" class="empty">No matching rows on this page.</td></tr>`;

  const start = d.offset + 1;
  const end = Math.min(d.offset + d.rows.length, d.total);
  const prevDis = d.offset <= 0 ? 'disabled' : '';
  const nextDis = d.offset + d.limit >= d.total ? 'disabled' : '';
  return `
    <div class="card-bar">
      <span>Showing <strong>${start}–${end}</strong> of <strong>${d.total.toLocaleString()}</strong> records · Click any row to inspect full details</span>
      <span class="cnt">${d.columns.length} columns</span>
    </div>
    <div class="scroll"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>
    <div class="pager">
      <span>Page ${Math.floor(d.offset / d.limit) + 1} of ${Math.max(1, Math.ceil(d.total / d.limit))}</span>
      <div style="display:flex;gap:8px">
        <button class="btn" ${prevDis} onclick="loadTable(state.db, state.tbl, Math.max(0, state.offset - state.limit))">← Prev</button>
        <button class="btn" ${nextDis} onclick="loadTable(state.db, state.tbl, state.offset + state.limit)">Next →</button>
      </div>
    </div>`;
}

function renderSchemaView() {
  const schema = state.data?.schema || [];
  const rows = schema.map(c => `<tr>
    <td><strong>${esc(c.column_name)}</strong></td>
    <td><span class="pill blue">${esc(c.data_type)}</span></td>
    <td>${c.is_nullable === 'YES' ? '<span class="pill warn">NULLABLE</span>' : '<span class="pill ok">NOT NULL</span>'}</td>
    <td class="${c.column_default ? '' : 'null'}">${c.column_default ? esc(c.column_default) : 'none'}</td>
  </tr>`).join('');
  return `
    <div class="card-bar"><span>Column structure for <strong>${esc(state.db)}.${esc(state.tbl)}</strong></span><span class="cnt">${schema.length} columns</span></div>
    <div class="scroll"><table><thead><tr><th>Column</th><th>Type</th><th>Constraint</th><th>Default</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

function setPreset(db, sql) {
  state.db = db;
  state.sqlText = sql;
  document.getElementById('cur-db').textContent = db;
  renderView();
  runSql();
}

async function runSql() {
  const ta = document.getElementById('sql-ta');
  if (ta) state.sqlText = ta.value;
  state.sqlErr = '';
  const res = await fetch('/api/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ database: state.db, sql: state.sqlText })
  });
  const j = await res.json();
  if (!res.ok) {
    state.sqlErr = j.error || 'Query failed';
    state.sqlRes = null;
  } else {
    state.sqlRes = j;
  }
  renderView();
}

function renderSqlView() {
  let tableHtml = '';
  if (state.sqlRes) {
    const head = state.sqlRes.columns.map(c => `<th>${esc(c)}</th>`).join('');
    const body = state.sqlRes.rows.map(r => '<tr>' + state.sqlRes.columns.map(c => {
      const v = r[c];
      return v === null ? '<td class="null">null</td>' : `<td>${pillHtml(c, v)}</td>`;
    }).join('') + '</tr>').join('');
    tableHtml = `<div class="card-bar"><span>Query returned <strong>${state.sqlRes.count}</strong> rows</span></div>
      <div class="scroll"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }
  return `
    <div class="sql-box">
      <div class="sql-presets">
        <button onclick="setPreset('alerts_db', 'SELECT id, time, type, src, dst, dport, detail FROM alerts ORDER BY id DESC LIMIT 25;')">Recent Alerts</button>
        <button onclick="setPreset('alerts_db', 'SELECT id, ip, status, reason, blocked_by FROM blocked_ips ORDER BY id DESC LIMIT 20;')">Blocked IPs</button>
        <button onclick="setPreset('alerts_db', 'SELECT id, ip, label, created_at FROM allowlist ORDER BY id DESC;')">Trusted IPs</button>
        <button onclick="setPreset('auth_db', 'SELECT id, username, email, role, is_verified, created_at FROM users ORDER BY id DESC;')">Users</button>
      </div>
      <textarea id="sql-ta" class="sql-input">${esc(state.sqlText)}</textarea>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:10px">
        <span style="font-size:12px;color:var(--text-2)">Running read-only on <strong style="color:var(--accent-hi)">${esc(state.db)}</strong></span>
        <button class="btn primary" onclick="runSql()">▶ Run Query</button>
      </div>
      ${state.sqlErr ? `<div class="sql-err">${esc(state.sqlErr)}</div>` : ''}
    </div>
    ${tableHtml}`;
}

function renderView() {
  const card = document.getElementById('main-card');
  if (state.tab === 'schema') card.innerHTML = renderSchemaView();
  else if (state.tab === 'sql') card.innerHTML = renderSqlView();
  else card.innerHTML = renderDataView();
}

window.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
init();
</script>
</body>
</html>"""


@app.get("/")
def index():
    return Response(HTML, mimetype="text/html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
