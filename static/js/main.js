/* ── State ── */
let currentMode = 'sqli';
let scanAbort = null;
let exploitAbort = null;
let sqliResults = [];
let xssResults = [];
let exploitData = null;

/* ── Particles ── */
(function initParticles() {
  const canvas = document.getElementById('particles');
  const ctx = canvas.getContext('2d');
  let W, H, pts;

  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
  }

  function randPt() {
    return {
      x: Math.random() * W, y: Math.random() * H,
      vx: (Math.random() - .5) * .3,
      vy: (Math.random() - .5) * .3,
      r: Math.random() * 1.5 + .4,
      a: Math.random(),
    };
  }

  function init() {
    resize();
    pts = Array.from({ length: 80 }, randPt);
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    const N = pts.length;
    for (let i = 0; i < N; i++) {
      const p = pts[i];
      p.x += p.vx; p.y += p.vy;
      if (p.x < 0 || p.x > W) p.vx *= -1;
      if (p.y < 0 || p.y > H) p.vy *= -1;

      ctx.beginPath();
      ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(0,212,255,${p.a * .6})`;
      ctx.fill();

      for (let j = i + 1; j < N; j++) {
        const q = pts[j];
        const dx = p.x - q.x, dy = p.y - q.y;
        const d = Math.sqrt(dx * dx + dy * dy);
        if (d < 120) {
          ctx.beginPath();
          ctx.moveTo(p.x, p.y);
          ctx.lineTo(q.x, q.y);
          ctx.strokeStyle = `rgba(0,212,255,${(1 - d / 120) * .12})`;
          ctx.lineWidth = .5;
          ctx.stroke();
        }
      }
    }
    requestAnimationFrame(draw);
  }

  window.addEventListener('resize', resize);
  init();
  draw();
})();

/* ── Nav ── */
document.querySelectorAll('.nav-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('panel-' + btn.dataset.panel).classList.add('active');
  });
});

/* ── Mode toggle ── */
document.querySelectorAll('.toggle').forEach(t => {
  t.addEventListener('click', () => {
    document.querySelectorAll('.toggle').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    currentMode = t.dataset.mode;
  });
});

/* ── Helpers ── */
function ts() {
  const d = new Date();
  return `${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}:${String(d.getSeconds()).padStart(2,'0')}`;
}

function appendLog(container, kind, text) {
  const line = document.createElement('div');
  line.className = `log-line ${kind}`;
  line.innerHTML = `<span class="ts">[${ts()}]</span><span class="msg">${escHtml(text)}</span>`;
  container.appendChild(line);
  container.scrollTop = container.scrollHeight;

  // Mirror to full log
  const fl = document.getElementById('full-log');
  const clone = line.cloneNode(true);
  fl.appendChild(clone);
  fl.scrollTop = fl.scrollHeight;
}

function escHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function setStatus(text, color) {
  const dot = document.getElementById('status-dot');
  dot.textContent = '● ' + text;
  dot.style.color = color || 'var(--green)';
}

function clearLog() {
  document.getElementById('full-log').innerHTML = '';
}

/* ── Scan ── */
function startScan() {
  const url     = document.getElementById('url').value.trim();
  const cookie  = document.getElementById('cookie').value.trim();
  const timeout = parseInt(document.getElementById('timeout').value) || 10;

  if (!url) { alert('请输入目标 URL'); return; }

  document.getElementById('btn-scan').disabled = true;
  document.getElementById('btn-stop').disabled = false;
  document.getElementById('progress-card').style.display = '';
  document.getElementById('result-banner').style.display = 'none';
  document.getElementById('results-content').innerHTML = '<div class="empty-state">扫描中…</div>';
  document.getElementById('schema-content').innerHTML  = '<div class="empty-state">暂无数据</div>';

  const logEl = document.getElementById('progress-log');
  logEl.innerHTML = '';
  const badge = document.getElementById('scan-badge');
  badge.textContent = '运行中'; badge.className = 'scan-badge';

  const pb = document.getElementById('progress-bar').parentElement;
  pb.classList.add('progress-indeterminate');

  setStatus('扫描中…', 'var(--accent)');
  sqliResults = []; xssResults = []; exploitData = null;

  const ctrl = new AbortController();
  scanAbort = ctrl;

  fetch('/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, cookie, mode: currentMode, timeout }),
    signal: ctrl.signal,
  }).then(resp => {
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';

    function pump() {
      reader.read().then(({ done, value }) => {
        if (done) { finalizeScan(logEl, badge, pb); return; }
        buf += dec.decode(value, { stream: true });
        const parts = buf.split('\n\n');
        buf = parts.pop();
        parts.forEach(part => {
          const line = part.replace(/^data: /, '').trim();
          if (!line) return;
          try { handleScanEvent(JSON.parse(line), logEl); } catch {}
        });
        pump();
      }).catch(() => finalizeScan(logEl, badge, pb));
    }
    pump();
  }).catch(() => finalizeScan(logEl, badge, pb));
}

function stopScan() {
  if (scanAbort) { scanAbort.abort(); scanAbort = null; }
}

function finalizeScan(logEl, badge, pb) {
  document.getElementById('btn-scan').disabled = false;
  document.getElementById('btn-stop').disabled = true;
  pb.classList.remove('progress-indeterminate');
  document.getElementById('progress-bar').style.width = '100%';
  badge.textContent = '完成'; badge.className = 'scan-badge done';
  setStatus('就绪', 'var(--green)');
  scanAbort = null;
}

function handleScanEvent(ev, logEl) {
  if (ev.type === 'done') return;

  if (['info','warn','error','vuln','success','section'].includes(ev.type)) {
    appendLog(logEl, ev.type, ev.text);
  }

  if (ev.type === 'sqli_detected') {
    sqliResults = ev.results;
    renderSqliResults(ev.results);
    showBanner('sqli', ev.results);
    showSuccessModal(
      '⚡ SQL 注入漏洞确认',
      ev.results.map(r => `参数: ${r.param}  方式: ${r.method}-based\nPayload: ${r.payload_used}`).join('\n\n')
    );
    switchPanel('results');
  }

  if (ev.type === 'xss_detected') {
    xssResults = ev.results;
    renderXssResults(ev.results);
    showBanner('xss', ev.results);
    showSuccessModal(
      '🔥 XSS 漏洞确认',
      ev.results.map(r => `[${r.severity}] 参数: ${r.param}  向量: ${r.label}\n上下文: ${r.context}`).join('\n\n')
    );
    switchPanel('results');
  }
}

/* ── Banners ── */
function showBanner(type, results) {
  const el = document.getElementById('result-banner');
  el.style.display = '';
  if (type === 'sqli') {
    el.innerHTML = `
      <div class="banner-success">
        <div class="banner-title">⚡ SQL INJECTION VULNERABILITY CONFIRMED</div>
        <div class="banner-items">
          ${results.map(r => `<div class="banner-item">参数: <b>${escHtml(r.param)}</b> &nbsp;|&nbsp; 方式: ${escHtml(r.method)}-based &nbsp;|&nbsp; Payload: <code>${escHtml(r.payload_used)}</code></div>`).join('')}
        </div>
      </div>`;
  } else {
    const sevColor = { CRITICAL:'var(--red)', HIGH:'var(--orange)', MEDIUM:'var(--yellow)', LOW:'var(--accent)' };
    el.innerHTML = `
      <div class="banner-success">
        <div class="banner-title">🔥 REFLECTED XSS VULNERABILITY CONFIRMED</div>
        <div class="banner-items">
          ${results.map(r => `<div class="banner-item" style="border-left-color:${sevColor[r.severity]||'var(--green)'}">
            <span style="color:${sevColor[r.severity]||'var(--green)'}">[${escHtml(r.severity)}]</span>
            &nbsp;参数: <b>${escHtml(r.param)}</b> &nbsp;|&nbsp; ${escHtml(r.label)} &nbsp;|&nbsp; ${escHtml(r.context)}
          </div>`).join('')}
        </div>
      </div>`;
  }
}

/* ── Results rendering ── */
function renderSqliResults(results) {
  const el = document.getElementById('results-content');
  el.innerHTML = `<div class="result-section">
    <div class="result-section-title">SQL 注入 — 可注入参数 (${results.length})</div>
    ${results.map(r => `
      <div class="vuln-card">
        <div class="vuln-card-header">
          <span class="vuln-card-title">参数: ${escHtml(r.param)}</span>
          <span class="severity sev-critical">SQLi</span>
        </div>
        <div class="vuln-meta">
          <span><span class="key">方式</span> ${escHtml(r.method)}-based</span>
          <span><span class="key">Payload</span> ${escHtml(r.payload_used)}</span>
        </div>
        <button class="btn-exploit" onclick="runExploit(${escHtml(JSON.stringify(r))})">
          ⚡ 执行利用 &amp; 枚举 Schema
        </button>
      </div>
    `).join('')}
  </div>`;
}

function renderXssResults(results) {
  const sevClass = { CRITICAL:'sev-critical', HIGH:'sev-high', MEDIUM:'sev-medium', LOW:'sev-low' };
  const el = document.getElementById('results-content');
  el.innerHTML = `<div class="result-section">
    <div class="result-section-title">反射型 XSS — 向量 (${results.length})</div>
    ${results.map(r => `
      <div class="vuln-card">
        <div class="vuln-card-header">
          <span class="vuln-card-title">参数: ${escHtml(r.param)}</span>
          <span class="severity ${sevClass[r.severity]||'sev-low'}">${escHtml(r.severity)}</span>
        </div>
        <div class="vuln-meta">
          <span><span class="key">向量</span> ${escHtml(r.label)}</span>
          <span><span class="key">上下文</span> ${escHtml(r.context)}</span>
          <span><span class="key">Payload</span> ${escHtml(r.payload)}</span>
          <span><span class="key">证据</span> ${escHtml(r.evidence)}</span>
        </div>
      </div>
    `).join('')}
  </div>`;
}

/* ── Exploit ── */
function runExploit(result) {
  const url    = document.getElementById('url').value.trim();
  const cookie = document.getElementById('cookie').value.trim();

  switchPanel('schema');
  const el = document.getElementById('schema-content');
  el.innerHTML = `<div class="card"><div class="card-header">利用进度 <span class="scan-badge" id="exploit-badge">运行中</span></div>
    <div class="progress-bar-wrap progress-indeterminate"><div class="progress-bar" id="exploit-pb"></div></div>
    <div class="log-stream" id="exploit-log"></div>
  </div>`;

  const logEl = document.getElementById('exploit-log');

  fetch('/exploit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url, cookie, timeout: 10,
      param: result.param, method: result.method, payload_used: result.payload_used,
    }),
  }).then(resp => {
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    function pump() {
      reader.read().then(({ done, value }) => {
        if (done) { finalizeExploit(); return; }
        buf += dec.decode(value, { stream: true });
        const parts = buf.split('\n\n');
        buf = parts.pop();
        parts.forEach(part => {
          const line = part.replace(/^data: /, '').trim();
          if (!line) return;
          try { handleExploitEvent(JSON.parse(line), logEl); } catch {}
        });
        pump();
      }).catch(finalizeExploit);
    }
    pump();
  });
}

function finalizeExploit() {
  const badge = document.getElementById('exploit-badge');
  if (badge) { badge.textContent = '完成'; badge.className = 'scan-badge done'; }
  const pbWrap = document.querySelector('.progress-indeterminate');
  if (pbWrap) pbWrap.classList.remove('progress-indeterminate');
}

function handleExploitEvent(ev, logEl) {
  if (ev.type === 'done') return;

  if (['info','warn','error','vuln','success','section'].includes(ev.type)) {
    appendLog(logEl, ev.type, ev.text);
  }

  if (ev.type === 'exploit_result') {
    exploitData = ev;
    renderSchema(ev);
  }
}

/* ── Schema rendering ── */
function renderSchema(data) {
  const el = document.getElementById('schema-content');

  const dbInfoRows = Object.entries(data.db_info)
    .map(([k,v]) => `<tr><td>${escHtml(k)}</td><td>${escHtml(v)}</td></tr>`)
    .join('');

  const dbList = data.databases.map(db =>
    `<span class="col-badge" style="${db === data.current_db ? 'border-color:var(--green);color:var(--green)' : ''}">${escHtml(db)}</span>`
  ).join('');

  const tableNodes = Object.entries(data.schema).map(([tbl, cols]) => `
    <div class="table-node" id="tnode-${escHtml(tbl)}">
      <div class="table-node-header" onclick="toggleTable('${escHtml(tbl)}')">
        <span class="table-name">📋 ${escHtml(tbl)}</span>
        <span class="table-col-count">${cols.length} 列</span>
        <span class="table-chevron">▶</span>
      </div>
      <div class="table-node-body">
        <div class="col-list">
          ${cols.map(c => `<span class="col-badge">${escHtml(c.name)}<span class="col-type">(${escHtml(c.type)})</span></span>`).join('')}
        </div>
        <button class="btn-dump" onclick="dumpTable('${escHtml(tbl)}')">⬇ Dump 数据</button>
        <div id="dump-${escHtml(tbl)}"></div>
      </div>
    </div>
  `).join('');

  el.innerHTML = `
    <div class="card">
      <div class="card-header">数据库信息</div>
      <table class="db-info-table">${dbInfoRows}</table>
    </div>
    <div class="card">
      <div class="card-header">可访问数据库</div>
      <div class="col-list">${dbList}</div>
    </div>
    <div class="card">
      <div class="card-header">表结构 — ${escHtml(data.current_db)}</div>
      <div class="db-tree">${tableNodes}</div>
    </div>
  `;
}

function toggleTable(name) {
  const node = document.getElementById('tnode-' + name);
  if (node) node.classList.toggle('open');
}

/* ── Dump ── */
function dumpTable(table) {
  if (!exploitData) return;
  const url    = document.getElementById('url').value.trim();
  const cookie = document.getElementById('cookie').value.trim();
  const dumpEl = document.getElementById('dump-' + table);
  dumpEl.innerHTML = '<span style="color:var(--text-dim);font-size:12px">正在 Dump…</span>';

  fetch('/dump', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url, cookie,
      param:   exploitData.param,
      n_cols:  exploitData.n_cols,
      str_col: exploitData.str_col,
      db:      exploitData.current_db,
      table,
      timeout: 10,
    }),
  }).then(resp => {
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    function pump() {
      reader.read().then(({ done, value }) => {
        if (done) return;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split('\n\n');
        buf = parts.pop();
        parts.forEach(part => {
          const line = part.replace(/^data: /, '').trim();
          if (!line) return;
          try {
            const ev = JSON.parse(line);
            if (ev.type === 'dump_result') renderDumpTable(dumpEl, ev);
            if (ev.type === 'error') dumpEl.innerHTML = `<span style="color:var(--red)">${escHtml(ev.text)}</span>`;
          } catch {}
        });
        pump();
      });
    }
    pump();
  });
}

function renderDumpTable(el, ev) {
  if (!ev.rows || !ev.rows.length) {
    el.innerHTML = '<span style="color:var(--text-dim);font-size:12px">无数据</span>';
    return;
  }
  const headers = ev.columns.map(c => `<th>${escHtml(c)}</th>`).join('');
  const rows = ev.rows.map(r =>
    `<tr>${ev.columns.map((_, i) => `<td>${escHtml(r[i] ?? '')}</td>`).join('')}</tr>`
  ).join('');
  el.innerHTML = `<div class="data-table-wrap"><table class="data-table"><thead><tr>${headers}</tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* ── Modal ── */
function showSuccessModal(title, body) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').textContent = body;
  document.getElementById('modal-overlay').style.display = 'flex';
}

function closeModal() {
  document.getElementById('modal-overlay').style.display = 'none';
}

/* ── Panel switch ── */
function switchPanel(name) {
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  const btn = document.querySelector(`[data-panel="${name}"]`);
  if (btn) btn.classList.add('active');
  const panel = document.getElementById('panel-' + name);
  if (panel) panel.classList.add('active');
}
