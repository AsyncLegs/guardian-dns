pub const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Guardian DNS</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
.header{background:#1e293b;padding:1rem 2rem;border-bottom:1px solid #334155;display:flex;align-items:center;gap:1rem}
.header h1{font-size:1.5rem;color:#38bdf8}
.header .version{color:#64748b;font-size:0.875rem}
.container{max-width:1200px;margin:0 auto;padding:1.5rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:1rem;margin-bottom:1.5rem}
.card{background:#1e293b;border-radius:0.75rem;padding:1.25rem;border:1px solid #334155}
.card h3{font-size:0.75rem;text-transform:uppercase;letter-spacing:0.05em;color:#64748b;margin-bottom:0.5rem}
.card .value{font-size:2rem;font-weight:700;color:#f8fafc}
.card .value.green{color:#4ade80}
.card .value.red{color:#f87171}
.card .value.blue{color:#38bdf8}
.card .value.yellow{color:#facc15}
.section{background:#1e293b;border-radius:0.75rem;padding:1.25rem;border:1px solid #334155;margin-bottom:1.5rem}
.section h2{font-size:1rem;color:#94a3b8;margin-bottom:1rem;display:flex;align-items:center;justify-content:space-between}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:0.5rem 0.75rem;border-bottom:1px solid #334155;font-size:0.875rem}
th{color:#64748b;font-weight:500}
td{color:#cbd5e1}
.badge{display:inline-block;padding:0.125rem 0.5rem;border-radius:9999px;font-size:0.75rem;font-weight:500}
.badge.blocked{background:#7f1d1d;color:#fca5a5}
.badge.allowed{background:#14532d;color:#86efac}
.badge.cached{background:#1e3a5f;color:#93c5fd}
.badge.error{background:#78350f;color:#fde68a}
.badge.rate_limited{background:#581c87;color:#d8b4fe}
.badge.allowlisted{background:#065f46;color:#6ee7b7}
.tag{display:inline-block;background:#334155;padding:0.25rem 0.75rem;border-radius:0.375rem;margin:0.125rem;font-size:0.8125rem;color:#e2e8f0}
.info-row{display:flex;justify-content:space-between;padding:0.375rem 0;border-bottom:1px solid #334155;font-size:0.875rem}
.info-row:last-child{border-bottom:none}
.info-label{color:#64748b}
.info-value{color:#e2e8f0}
.empty{color:#475569;text-align:center;padding:1rem;font-style:italic}
.refresh-info{font-size:0.75rem;color:#475569}
</style>
</head>
<body>
<div class="header">
  <h1>Guardian DNS</h1>
  <span class="version" id="version"></span>
  <span class="refresh-info" style="margin-left:auto">Auto-refresh: 5s</span>
</div>
<div class="container">
  <div class="grid">
    <div class="card"><h3>Total Queries</h3><div class="value blue" id="total">-</div></div>
    <div class="card"><h3>Blocked</h3><div class="value red" id="blocked">-</div></div>
    <div class="card"><h3>Cached</h3><div class="value green" id="cached">-</div></div>
    <div class="card"><h3>Forwarded</h3><div class="value" id="forwarded">-</div></div>
    <div class="card"><h3>Blocked %</h3><div class="value yellow" id="pct">-</div></div>
  </div>

  <div class="grid" style="grid-template-columns:1fr 1fr">
    <div class="section">
      <h2>Server Info</h2>
      <div class="info-row"><span class="info-label">Uptime</span><span class="info-value" id="uptime">-</span></div>
      <div class="info-row"><span class="info-label">Block Mode</span><span class="info-value" id="mode">-</span></div>
      <div class="info-row"><span class="info-label">Blocklist Size</span><span class="info-value" id="blsize">-</span></div>
      <div class="info-row"><span class="info-label">Cache Size</span><span class="info-value" id="csize">-</span></div>
      <div class="info-row"><span class="info-label">Upstream</span><span class="info-value" id="upstream">-</span></div>
    </div>
    <div class="section">
      <h2>Lists</h2>
      <div class="info-row"><span class="info-label">Allowlist</span><span class="info-value" id="al-count">-</span></div>
      <div id="al-tags" style="margin-bottom:0.75rem"></div>
      <div class="info-row"><span class="info-label">Denylist</span><span class="info-value" id="dl-count">-</span></div>
      <div id="dl-tags"></div>
    </div>
  </div>

  <div class="section">
    <h2>Recent Queries <span class="refresh-info">(last 50)</span></h2>
    <table>
      <thead><tr><th>Time</th><th>Domain</th><th>Type</th><th>Client</th><th>Action</th></tr></thead>
      <tbody id="qlog"></tbody>
    </table>
    <div class="empty" id="qlog-empty">No query log data (TiKV store not connected)</div>
  </div>
</div>

<script>
function fmt(n){return n.toLocaleString()}
function fmtUptime(s){const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d>0?d+'d '+h+'h':h>0?h+'h '+m+'m':m+'m '+s%60+'s'}
function badge(action){return '<span class="badge '+action+'">'+action+'</span>'}
function fmtTime(ts){if(!ts)return'-';const d=new Date(ts*1000);return d.toLocaleTimeString()}

async function refresh(){
  try{
    const [st,mt,al,dl,ql]=await Promise.all([
      fetch('/api/status').then(r=>r.json()),
      fetch('/api/metrics').then(r=>r.json()),
      fetch('/api/allowlist').then(r=>r.json()),
      fetch('/api/denylist').then(r=>r.json()),
      fetch('/api/querylog').then(r=>r.json()).catch(()=>[])
    ]);
    document.getElementById('version').textContent='v'+st.version;
    document.getElementById('uptime').textContent=fmtUptime(st.uptime_secs);
    document.getElementById('mode').textContent=st.block_mode;
    document.getElementById('blsize').textContent=fmt(st.blocklist_size);
    document.getElementById('csize').textContent=fmt(st.cache_size);
    document.getElementById('upstream').textContent=st.upstream_servers.join(', ');

    document.getElementById('total').textContent=fmt(mt.total_queries);
    document.getElementById('blocked').textContent=fmt(mt.blocked_queries);
    document.getElementById('cached').textContent=fmt(mt.cached_queries);
    document.getElementById('forwarded').textContent=fmt(mt.forwarded_queries);
    document.getElementById('pct').textContent=mt.blocked_percentage.toFixed(1)+'%';

    document.getElementById('al-count').textContent=al.domains.length;
    document.getElementById('al-tags').innerHTML=al.domains.map(d=>'<span class="tag">'+d+'</span>').join('')||'<span class="empty">empty</span>';
    document.getElementById('dl-count').textContent=dl.domains.length;
    document.getElementById('dl-tags').innerHTML=dl.domains.map(d=>'<span class="tag">'+d+'</span>').join('')||'<span class="empty">empty</span>';

    const tbody=document.getElementById('qlog');
    const empty=document.getElementById('qlog-empty');
    if(ql.length>0){
      empty.style.display='none';
      tbody.innerHTML=ql.map(e=>'<tr><td>'+fmtTime(e.timestamp)+'</td><td>'+e.domain+'</td><td>'+e.query_type+'</td><td>'+e.client_addr+'</td><td>'+badge(e.action)+'</td></tr>').join('');
    }else{
      empty.style.display='block';
      tbody.innerHTML='';
    }
  }catch(e){console.error('refresh failed:',e)}
}
refresh();
setInterval(refresh,5000);
</script>
</body>
</html>"##;
