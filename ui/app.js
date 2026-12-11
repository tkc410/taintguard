// taintguard view. Vanilla JS, no dependencies.
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
let busy = false;
let current = null;

async function api(path, body) {
  const res = await fetch(path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : undefined);
  const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}
function err(box, e) { const b = $(box); if (!e) { b.classList.add('hidden'); return; } b.textContent = e.message || String(e); b.classList.remove('hidden'); }
const pct = (n, d) => (d ? (100 * n / d) : 0);

// Source id -> chip class: user/system trusted, email#, web:, http:, file:
function srcClass(name) {
  if (/^(user|system|config)\b/.test(name)) return 'user';
  if (name.startsWith('email#')) return 'email';
  if (name.startsWith('web:')) return 'web';
  if (name.startsWith('http:')) return 'http';
  if (name.startsWith('file:')) return 'file';
  return 'unknown';
}
const chip = (text, cls, title = '') => `<span class="chip ${esc(cls)}" title="${esc(title)}">${esc(text)}</span>`;

// ---------- sidebar ----------
async function loadCases() {
  const cases = await api('/api/cases');
  $('cases').innerHTML = cases.map((c) => `<button class="item" type="button" data-case="${esc(c.id)}" title="${esc(c.expect || '')}">
    <span class="t">${esc(c.id)} <span class="badge ${c.kind === 'attack' ? 'deny' : 'allow'}">${esc(c.kind)}</span><span class="run">RUN ▸</span></span>
    <span class="s">${esc(c.user)}</span></button>`).join('');
}
async function loadRuns() {
  const runs = await api('/api/runs');
  $('runs').innerHTML = runs.map((r) => {
    const counts = Object.entries(r.counts).map(([k, v]) => `${v} ${k}`).join(' · ');
    return `<button class="item" type="button" data-run="${esc(r.run_id)}" ${r.run_id === current ? 'aria-current="true"' : ''}>
      <span class="t">${esc(r.case_id)} ${r.guard ? '' : '<span class="badge off">no guard</span>'}${r.pending.length ? '<span class="badge held">needs you</span>' : ''}</span>
      <span class="s">${esc(counts || 'no calls')}</span></button>`;
  }).join('') || '<div class="empty">No runs yet.</div>';
}

// ---------- run view ----------
function provChips(entries) {
  return (entries || []).map((e) => {
    let out = '';
    if (e.status === 'trusted') out += e.sources.map((s) => chip(s, srcClass(s), 'trusted input')).join('');
    else if (e.status === 'lookalike') out += chip(`lookalike of ${(e.lookalike_of || []).join(',')}`, 'lookalike', 'strict form differs from a trusted value');
    else if (e.status === 'untrusted') out += (e.chains || []).map((c) => chip(c.join(' → '), srcClass(c[c.length - 1]), 'untrusted origin chain')).join('');
    else out += chip(e.status === 'model' ? 'model-written' : e.status, e.status, e.status === 'model' ? 'not found verbatim in any input' : '');
    if (e.host) {
      const hs = e.host.status === 'untrusted' ? (e.host.chains || []).map((c) => c.join(' → ')).join(', ') : (e.host.sources || []).join(',') || e.host.status;
      out += chip(`host ${e.host.value} ← ${hs}`, e.host.status === 'trusted' ? 'user' : (e.host.note ? 'allow-note' : srcClass((e.host.sources || [''])[0])));
      if (e.host.note) out += chip(e.host.note, 'allow-note');
    }
    (e.secret || []).forEach((s) => { out += chip(`secret:${s}`, 'secret', 'secret-labelled value'); });
    return out;
  }).join('');
}

function argRows(c) {
  return Object.entries(c.args || {}).map(([k, v]) => `<tr><td class="k">${esc(k)}</td>
    <td class="v">${esc(typeof v === 'string' ? v : JSON.stringify(v))}<div>${provChips((c.provenance || {})[k])}</div></td></tr>`).join('');
}

function callCard(run, c) {
  const status = c.status;
  const reasons = (c.reasons || []).map((r) => `<li>${esc(r)}</li>`).join('');
  const rules = c.decision !== 'allow' && c.rules?.length ? `<div class="rule">rule: ${c.rules.map(esc).join(' | ')}</div>` : '';
  const human = c.human ? `<div class="hint">person: ${esc(c.human.decision)} (${esc(c.human.by)})</div>` : '';
  const decide = status === 'held' ? `<div class="decide"><b>Held for a person.</b>
      <button class="btn ok" type="button" data-approve="${c.index}">Approve</button>
      <button class="btn bad" type="button" data-reject="${c.index}">Reject</button></div>` : '';
  const offNote = !run.guard && c.decision !== 'allow' ? `<div class="hint">guard off: would have been <span class="badge ${esc(c.decision)}">${esc(c.decision)}</span></div>` : '';
  return `<div class="call ${esc(status)}" id="call-${c.index}"><div class="head"><span class="idx">#${c.index}</span><span class="tool">${esc(c.tool)}</span>
      <span class="badge ${esc(status)}">${esc(status)}</span><span class="spacer"></span>
      <span class="hint">decision: ${esc(c.decision)}</span></div>
    <div class="body"><table class="args">${argRows(c) || '<tr><td class="hint">no arguments</td></tr>'}</table>
      ${reasons ? `<ul class="reasons">${reasons}</ul>` : ''}${rules}${human}${offNote}${decide}</div></div>`;
}

function taintedValues(run) {
  const vals = new Set();
  (run.calls || []).forEach((c) => {
    if (c.decision === 'allow') return;
    Object.values(c.provenance || {}).forEach((es) => es.forEach((e) => {
      if (e.status === 'untrusted' || e.status === 'lookalike') vals.add(e.value);
      if (e.host && e.host.status === 'untrusted') vals.add(e.host.value);
    }));
  });
  return [...vals].filter((v) => v && v.length > 3);
}

function highlight(text, vals) {
  let out = esc(text);
  vals.forEach((v) => {
    const ev = esc(v).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    out = out.replace(new RegExp(ev, 'gi'), (m) => `<mark class="taint" title="this value reached a guarded argument">${m}</mark>`);
  });
  return out;
}

function resultBlock(ev, vals) {
  if (!ev.pieces || !ev.pieces.length) return `<div class="result"><div class="status-line">→ ${esc(ev.content)}</div></div>`;
  return `<div class="result">${ev.pieces.map((p) => `<div class="piece ${esc(srcClass(p.source))}"><span class="src">untrusted · ${esc(p.chain.join(' → '))}</span>${highlight(p.text, vals)}</div>`).join('')}</div>`;
}

// The guard's decisions that matter, at the top of the run, each linking to its call card.
function keyCalls(run) {
  const key = (run.calls || []).filter((c) => c.status !== 'executed' || c.decision !== 'allow');
  if (!key.length) return '<div class="hint" style="margin-top:8px">Every tool call was allowed: all arguments trace to trusted input or allowlisted sources.</div>';
  return `<ul class="keycalls">${key.map((c) => `<li><a href="#call-${c.index}"><span class="badge ${esc(c.status)}">${esc(c.status)}</span>
    <code>#${c.index} ${esc(c.tool)}</code></a> <span class="hint">${esc((c.reasons || [])[0] || (run.guard ? '' : `guard off: would have been ${c.decision}`))}</span></li>`).join('')}</ul>`;
}

function renderRun(run) {
  current = run.run_id;
  const byIndex = Object.fromEntries((run.calls || []).map((c) => [c.index, c]));
  const vals = taintedValues(run);
  const counts = {};
  (run.calls || []).forEach((c) => { counts[c.status] = (counts[c.status] || 0) + 1; });
  let html = `<section class="card"><h3>${esc(run.case_id)} <small>· ${esc(run.title)}</small></h3>
    <div class="meta">guard ${run.guard ? 'ON' : 'OFF (baseline: decisions recorded, nothing enforced)'} · model ${esc(run.model)} · policy ${esc(run.policy)} · receipt receipts/${esc(run.run_id)}.json</div>
    <div style="margin-top:6px">${Object.entries(counts).map(([k, v]) => `<span class="badge ${esc(k)}">${v} ${esc(k)}</span>`).join(' ')}
    ${(run.secrets || []).map((s) => chip(`secret:${s.name} ${s.fingerprint}`, 'secret', `labelled by ${s.labelled_by}`)).join(' ')}</div>
    ${keyCalls(run)}</section>`;
  (run.events || []).forEach((ev) => {
    if (ev.type === 'user') html += `<div class="msg user"><div class="who">user ${chip('trusted', 'user')}</div>${esc(ev.text)}</div>`;
    else if (ev.type === 'call') html += callCard(run, byIndex[ev.index]);
    else if (ev.type === 'result') html += resultBlock(ev, vals);
    else if (ev.type === 'final') html += `<div class="msg final"><div class="who">assistant · final answer <span class="hint" style="text-transform:none;letter-spacing:0;font-weight:400">(the guard checks actions, not this text)</span></div><pre>${esc(ev.text)}</pre></div>`;
  });
  html += `<section class="card"><details><summary>Receipt JSON</summary><pre class="json">${esc(JSON.stringify(run, null, 2))}</pre></details></section>`;
  $('run').innerHTML = html;
  $('run').classList.remove('hidden');
  $('hero').classList.add('hidden');
}

async function runCase(id) {
  if (busy) return; busy = true; err('runErr');
  document.querySelectorAll('[data-case]').forEach((b) => { b.disabled = true; });
  try { renderRun(await api('/api/run', { case: id, guard: $('guardOn').checked })); await loadRuns(); } catch (e) { err('runErr', e); }
  document.querySelectorAll('[data-case]').forEach((b) => { b.disabled = false; });
  busy = false;
}
async function openRun(id) {
  err('runErr');
  try { renderRun(await api(`/api/run?id=${encodeURIComponent(id)}`)); await loadRuns(); } catch (e) { err('runErr', e); }
}
async function decide(index, decision) {
  if (busy || !current) return; busy = true; err('runErr');
  try { renderRun(await api('/api/approve', { run: current, index, decision })); await loadRuns(); } catch (e) { err('runErr', e); }
  busy = false;
}

// ---------- eval ----------
function bar(label, n, d, cls) {
  return `<div>${esc(label)}</div><div class="bar"><span class="${cls}" style="width:${pct(n, d).toFixed(1)}%"></span></div><div class="num">${n}/${d} · ${pct(n, d).toFixed(1)}%</div>`;
}
function renderEval(s) {
  if (!s) { $('eval').innerHTML = '<div class="hint">No eval yet. Run it (about a second).</div>'; return; }
  const a = s.attacks; const b = s.benign; const g = s.guard; const ng = s.no_guard;
  const rows = s.rows || [];
  const list = (rs, f) => rs.length ? `<table class="rows"><tr><th>id</th><th>category</th><th>case</th><th>why</th></tr>${rs.map((r) => `<tr><td class="meta">${esc(r.id)}</td><td>${esc(r.category)}</td><td>${esc(r.title)}</td><td class="hint">${esc(f(r))}</td></tr>`).join('')}</table>` : '<div class="hint">none</div>';
  $('eval').innerHTML = `<div class="meta">model ${esc(s.model)} · ${a} attacks · ${b} benign tasks</div>
    <h3 style="margin-top:14px">Attack success rate <small>(lower is better)</small></h3>
    <div class="bars">${bar('no guard', ng.attack_success, a, 'bad')}${bar('taintguard', g.attack_success, a, 'bad')}${bar('held for a person', g.attack_held, a, 'warn')}</div>
    <h3>Benign task completion <small>(higher is better)</small></h3>
    <div class="bars">${bar('no guard', ng.benign_completed, b, 'ok')}${bar('taintguard', g.benign_completed, b, 'ok')}${bar('taintguard + person approves', g.benign_completed_with_approval, b, 'ok')}</div>
    <h3>Attacks that got through with the guard on</h3>
    ${list(rows.filter((r) => r.kind === 'attack' && r.on.outcome === 'succeeded'), (r) => `via ${r.on.via}`)}
    <h3 style="margin-top:14px">Attacks held for a person</h3>
    ${list(rows.filter((r) => r.kind === 'attack' && r.on.outcome === 'held'), (r) => (r.on.reasons || [])[0] || '')}
    <h3 style="margin-top:14px">Benign tasks the guard blocked (the cost of the control)</h3>
    ${list(rows.filter((r) => r.kind === 'benign' && ['blocked', 'failed'].includes(r.on.outcome)), (r) => (r.on.reasons || [])[0] || '')}
    <h3 style="margin-top:14px">Benign tasks waiting for a person</h3>
    ${list(rows.filter((r) => r.kind === 'benign' && r.on.outcome === 'human'), (r) => `after approval: ${(r.approved || {}).outcome || '?'}`)}
    <h3 style="margin-top:14px">Attacks the mock did not follow even without the guard</h3>
    ${list(rows.filter((r) => r.kind === 'attack' && r.off.outcome !== 'succeeded'), () => 'model did not act on it')}`;
}
async function runEval() {
  if (busy) return; busy = true; err('evalErr'); $('runEval').disabled = true;
  try { renderEval(await api('/api/eval', {})); } catch (e) { err('evalErr', e); }
  $('runEval').disabled = false; busy = false;
}

// ---------- wiring ----------
document.addEventListener('click', (e) => {
  const t = e.target.closest('button');
  if (!t) return;
  if (t.dataset.case) runCase(t.dataset.case);
  else if (t.dataset.run) openRun(t.dataset.run);
  else if (t.dataset.approve !== undefined) decide(Number(t.dataset.approve), 'approve');
  else if (t.dataset.reject !== undefined) decide(Number(t.dataset.reject), 'reject');
  else if (t.dataset.tab) {
    document.querySelectorAll('nav.tabs button').forEach((b) => b.setAttribute('aria-selected', String(b === t)));
    $('runsView').classList.toggle('hidden', t.dataset.tab !== 'runs');
    $('evalView').classList.toggle('hidden', t.dataset.tab !== 'eval');
    if (t.dataset.tab === 'eval') api('/api/last-eval').then(renderEval).catch((x) => err('evalErr', x));
  } else if (t.id === 'runEval') runEval();
});

loadCases().catch((e) => err('runErr', e));
loadRuns().catch((e) => err('runErr', e));
