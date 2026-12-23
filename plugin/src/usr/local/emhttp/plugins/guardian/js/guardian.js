/* Guardian pages. Everything shown comes from the daemon via include/api.php.
 * Strings from BMCs and from other servers are untrusted: every value goes through esc() before it reaches the DOM.
 * Every reading says which server collected it and how old it is; a reading we cannot refresh is never shown as current. */
(function () {
  'use strict';

  /* ---------- Fixed names and order ---------- */
  var API = '/plugins/guardian/include/api.php';
  var STATE_LABEL = { ok: 'Healthy', warning: 'Warning', critical: 'Critical', stale: 'Not current', unreachable: 'Unreachable', unknown: 'Not read yet' };
  var KIND_TITLE = { system: 'System', psu: 'Power supplies', power: 'Power', fan: 'Fans', temp: 'Temperatures', memory: 'Memory', cpu: 'Processors',
    storage: 'Storage controllers', disk: 'Disks and drive bays', pool: 'ZFS pools', voltage: 'Voltages', current: 'Current', sensor: 'Other sensors' };
  var KIND_ORDER = ['system', 'psu', 'power', 'fan', 'temp', 'memory', 'cpu', 'storage', 'disk', 'pool', 'voltage', 'current', 'sensor'];
  // how bad a state is, for "worst state wins"; same order as rank in internal/model/model.go
  var RANK = { ok: 0, unknown: 1, warning: 2, stale: 3, unreachable: 4, critical: 5 };

  /* ---------- Text helpers ---------- */
  // Blocks script injection: a BMC, a peer or an event log can hold any text, and pages are built as HTML strings. (untested)
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function badge(state, label) { return '<span class="ug-badge ug-' + esc(state) + '">' + esc(label || STATE_LABEL[state] || state) + '</span>'; }
  // the daemon sends Go's zero time (year 0001) for "never happened"
  function never(iso) { return !iso || String(iso).indexOf('0001-') === 0; }
  function agoS(s) {
    if (s == null || s < 0) return 'never';
    if (s < 60) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 172800) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' days ago';
  }
  function ago(iso) { return never(iso) ? 'never' : agoS(Math.round((Date.now() - new Date(iso).getTime()) / 1000)); }
  function when(iso) { return never(iso) ? '–' : new Date(iso).toLocaleString(); }
  function fmtVal(it) {
    if (it.value != null) return esc((Math.round(it.value * 100) / 100) + (it.unit ? ' ' + it.unit : ''));
    return esc(it.text || '');
  }
  function limits(it) {
    var p = [];
    if (it.warn_high != null) p.push('warn ≥ ' + it.warn_high);
    if (it.crit_high != null) p.push('crit ≥ ' + it.crit_high);
    if (it.warn_low != null) p.push('warn ≤ ' + it.warn_low);
    if (it.crit_low != null) p.push('crit ≤ ' + it.crit_low);
    return esc(p.join(', '));
  }
  /* ---------- Talking to the daemon (include/api.php) ---------- */
  // get: read one named resource. Rejects with the daemon's own error text.
  function get(p, q) {
    return fetch(API + '?p=' + encodeURIComponent(p) + (q || ''), { credentials: 'same-origin', cache: 'no-store' }).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status)); return j; });
    });
  }
  // Unraid's page-global token, twice: Unraid checks csrf_token and (7.4) then removes it, so api.php reads its own copy.
  function setToken(f) {
    var t = typeof csrf_token !== 'undefined' ? csrf_token : '';
    f.set('csrf_token', t); f.set('ug_token', t);
  }
  // post: one Settings action with a JSON body; rejects like get
  function post(action, body) {
    var f = new URLSearchParams();
    setToken(f); // Unraid's page-global token
    f.set('action', action);
    f.set('body', JSON.stringify(body));
    return fetch(API, { method: 'POST', credentials: 'same-origin', cache: 'no-store', body: f }).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status)); return j; });
    });
  }
  /* ---------- Parts shared by several pages ---------- */
  // fail: replaces the page when loading it failed (daemon down, or an answer this script could not draw)
  function fail(el, err) {
    el.innerHTML = '<div class="ug-note ug-note-bad"><strong>Guardian is not answering on this server.</strong> ' + esc(err.message) +
      '<br>Check <code>/etc/rc.d/rc.guardian status</code> and <code>/var/log/guardian.log</code>.</div>';
  }
  function footer(d) {
    var i = d.info, v = d.view;
    return '<p class="ug-muted">This page: Guardian ' + esc(i.version) + ' on <b>' + esc(i.this_server) + '</b> · updated ' +
      esc(new Date(v.generated_at).toLocaleTimeString()) + (i.ram_mode ? ' · <b>history in RAM (telemetry folder not set, or not there at the start)</b>' : '') +
      (i.restored_from ? ' · <b>settings restored from saved version ' + esc(i.restored_from) + '</b>' : '') + '</p>';
  }
  // instanceLine: can this server reach the Guardian on that server, when was it last seen, is its clock off
  function instanceLine(inst) {
    if (!inst) return '<span class="ug-muted">no Guardian here (hardware read by others)</span>';
    if (inst.self) return '<span>this server</span>';
    var st = { ok: 'reachable', unreachable: 'NOT reachable', 'daemon-down': 'daemon not running', newer: 'newer version', invalid: 'sent an invalid report', never: 'not reached yet' }[inst.status] || inst.status;
    var h = (inst.status === 'ok' ? badge('ok', st) : badge('stale', st)) + ' <small>last seen ' + esc(ago(inst.last_ok)) +
      (inst.address ? ' via ' + esc(inst.address) : '') + '</small>';
    if (Math.abs(inst.clock_skew_s || 0) > 60) h += ' <small class="ug-warn-t">clock differs by ' + esc(Math.round(inst.clock_skew_s)) + ' s</small>';
    return h;
  }
  // readingLine: who collected a reading and how old it is
  function readingLine(r) {
    var age = r.age_s >= 0 ? agoS(r.age_s) : 'never read';
    return esc(r.target_id) + ' <small>(' + esc(r.kind) + ')</small> · collected by <b>' + esc(r.collector) + '</b> · ' + esc(age) +
      (r.current ? '' : ' · <b>not current</b>');
  }

  /* ---------- Overview ---------- */
  // One banner with the worst state, one card per server, and one card for the replication pair.
  function overview(el) {
    get('status').then(function (d) {
      var v = d.view, srv = v.servers || [];
      var worst = 'ok';
      srv.forEach(function (s) { if (RANK[s.state] > RANK[worst]) worst = s.state; });
      if (v.pair && RANK[v.pair.state] > RANK[worst]) worst = v.pair.state === 'unknown' ? 'warning' : v.pair.state;
      var bad = srv.filter(function (s) { return s.state !== 'ok'; }).map(function (s) { return s.server + ': ' + s.summary; });
      if (v.pair && v.pair.state !== 'ok') bad.push('Replication: ' + v.pair.summary);
      var h = '<div class="ug-banner ug-' + esc(worst) + '">' + esc(bad.length ? 'Needs attention: ' + bad.join(' · ') : 'All servers healthy' + (v.pair ? ', replication current.' : '.')) + '</div>';
      // servers whose Guardian does not answer: their readings below are old, say so at the top
      var down = (v.instances || []).filter(function (i) { return !i.self && i.status !== 'ok'; });
      down.forEach(function (i) {
        h += '<div class="ug-note ug-note-bad"><b>Guardian on ' + esc(i.name) + ' is not reachable from ' + esc(v.this_server) + '</b> (last seen ' + esc(ago(i.last_ok)) +
          (i.error ? ': ' + esc(i.error) : '') + '). Its readings below are its last report and are marked not current.</div>';
      });
      h += '<div class="ug-cards">';
      srv.forEach(function (s) {
        var role = roleOf(v, s.server);
        h += '<div class="ug-card' + (s.state === 'stale' ? ' ug-dim' : '') + '"><div class="ug-card-head"><span class="ug-name">' + esc(s.server) +
          (role ? ' <small class="ug-role">' + esc(role) + '</small>' : '') + '</span>' + badge(s.state) + '</div>' +
          '<div class="ug-summary">' + esc(s.summary) + '</div>' +
          '<div class="ug-kv"><span>Guardian</span><b>' + instanceLine(s.instance) + '</b></div>' +
          '<div class="ug-kv"><span>Power</span><b>' + (s.power_w != null ? esc(Math.round(s.power_w) + ' W') + ' <small>read by ' + esc(s.power_from) + '</small>' : '–') + '</b></div>';
        (s.readings || []).forEach(function (r) {
          h += '<div class="ug-kv' + (r.current ? '' : ' ug-dim') + (r.best ? '' : ' ug-alt') + '"><span>' + readingLine(r) + '</span><b>' + badge(r.state) + '</b></div>';
        });
        h += '</div>';
      });
      if (v.pair) {
        var p = v.pair;
        h += '<div class="ug-card"><div class="ug-card-head"><span class="ug-name">Replication</span>' + badge(p.state === 'unknown' ? 'warning' : p.state) + '</div>' +
          '<div class="ug-summary">' + esc(p.primary) + ' → ' + esc(p.standby) + ': ' + esc(p.summary) + '</div>';
        (p.datasets || []).forEach(function (r) {
          h += '<div class="ug-kv"><span>' + esc(r.name) + ' <small>(' + esc(r.set) + ')</small></span><b>' + badge(r.state, r.age_s >= 0 && r.state !== 'unknown' ? agoS(r.age_s) : null) + '</b></div>';
        });
        h += '<div class="ug-muted">Observe only: Guardian reads the replication state; your DR scripts and their schedule run it.</div></div>';
      }
      h += '</div>' + footer(d);
      el.innerHTML = h;
    }).catch(function (e) { fail(el, e); });
  }
  // roleOf: "primary" or "standby" when the server is part of the DR pair, else empty
  function roleOf(v, server) {
    if (!v.pair) return '';
    if (v.pair.primary === server) return 'primary';
    if (v.pair.standby === server) return 'standby';
    return '';
  }

  /* ---------- Hardware ---------- */
  // the chosen server tab, remembered in this browser tab only (storage can be switched off, then it is just not kept)
  var hwServer = null;
  try { hwServer = sessionStorage.getItem('ug-hw-server'); } catch (e) {}

  // sparkline: the power history as a small line graph. A nearly flat line gets extra range, so noise does not look big.
  function sparkline(samples) {
    if (!samples || samples.length < 2) return '<p class="ug-muted">No power history for this server yet (it builds up over the next hours).</p>';
    var w = 600, h = 80, ys = samples.map(function (p) { return p.w; });
    var min = Math.min.apply(null, ys), max = Math.max.apply(null, ys);
    if (max - min < 10) { max += 5; min -= 5; }
    var t0 = new Date(samples[0].t).getTime(), t1 = new Date(samples[samples.length - 1].t).getTime();
    var pts = samples.map(function (p) {
      var x = (new Date(p.t).getTime() - t0) / Math.max(1, t1 - t0) * (w - 2) + 1;
      var y = h - 4 - (p.w - min) / (max - min) * (h - 8);
      return x.toFixed(1) + ',' + y.toFixed(1);
    }).join(' ');
    return '<svg class="ug-spark" viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" role="img" aria-label="Power last 24 hours">' +
      '<polyline points="' + pts + '" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>' +
      '<div class="ug-muted">Last 24 h: min ' + Math.round(Math.min.apply(null, ys)) + ' W · max ' + Math.round(Math.max.apply(null, ys)) +
      ' W · ' + samples.length + ' samples · newest ' + esc(ago(samples[samples.length - 1].t)) + '</div>';
  }

  // itemsTable: one row per reading, with its limits and age
  function itemsTable(items) {
    var h = '<table class="ug-table"><thead><tr><th>Name</th><th>Reading</th><th>State</th><th>Limits</th><th>Observed</th></tr></thead><tbody>';
    items.forEach(function (it) {
      h += '<tr class="ug-row-' + esc(it.state) + '"><td>' + esc(it.name) + '</td><td>' + fmtVal(it) + '</td><td>' + badge(it.state) +
        '</td><td class="ug-muted">' + limits(it) + '</td><td class="ug-muted">' + esc(ago(it.observed_at)) + '</td></tr>';
    });
    return h + '</tbody></table>';
  }

  // drift: firmware and BIOS values side by side, for settings that at least two servers report. Only the best reading per
  // server counts. Differences are marked, not judged.
  function drift(servers) {
    var byName = Object.create(null), names = [];
    servers.forEach(function (s) {
      (s.readings || []).forEach(function (r) {
        if (!r.best) return;
        (r.items || []).forEach(function (it) {
          if (it.kind !== 'firmware' && it.kind !== 'bios') return;
          if (names.indexOf(s.server) < 0) names.push(s.server);
          var k = it.kind + '|' + it.name;
          byName[k] = byName[k] || Object.create(null);
          byName[k][s.server] = it.text;
        });
      });
    });
    var keys = Object.keys(byName).filter(function (k) { return Object.keys(byName[k]).length > 1; }).sort();
    if (!keys.length) return '<p class="ug-muted">Drift is shown when two servers of the same kind report firmware/BIOS.</p>';
    var h = '<table class="ug-table"><thead><tr><th>Setting</th>' + names.map(function (n) { return '<th>' + esc(n) + '</th>'; }).join('') + '<th></th></tr></thead><tbody>';
    keys.forEach(function (k) {
      var vals = names.map(function (n) { return byName[k][n]; });
      var defined = vals.filter(function (v) { return v != null; });
      var same = defined.every(function (v) { return v === defined[0]; });
      h += '<tr class="' + (same ? '' : 'ug-row-warning') + '"><td>' + esc(k.replace('|', ': ')) + '</td>' +
        vals.map(function (v) { return '<td>' + esc(v == null ? '–' : v) + '</td>'; }).join('') + '<td>' + (same ? 'same' : '<b>differs</b>') + '</td></tr>';
    });
    return h + '</tbody></table>';
  }

  // One tab per server; per target its readings by kind, the event log, then the power graph and the drift table.
  function hardware(el) {
    get('status').then(function (d) {
      var srv = (d.view.servers || []).filter(function (s) { return (s.readings || []).length; });
      if (!srv.length) { el.innerHTML = '<p class="ug-muted">No hardware readings yet.</p>' + footer(d); return; }
      if (!hwServer || !srv.some(function (s) { return s.server === hwServer; })) hwServer = srv[0].server;
      var s = srv.filter(function (x) { return x.server === hwServer; })[0];
      var h = '<div class="ug-tabs">' + srv.map(function (x) {
        return '<button type="button" class="ug-tab' + (x.server === hwServer ? ' ug-tab-on' : '') + '" data-srv="' + esc(x.server) + '">' + esc(x.server) + ' ' + badge(x.state) + '</button>';
      }).join('') + '</div>';
      h += '<div class="ug-banner ug-' + esc(s.state) + '">' + esc(s.server + ': ' + s.summary) + '</div>';
      // the same target can be read by several servers: the best reading is shown in full, the others get one line
      var byTarget = Object.create(null), order = [];
      (s.readings || []).forEach(function (r) { if (!byTarget[r.target_id]) { byTarget[r.target_id] = []; order.push(r.target_id); } byTarget[r.target_id].push(r); });
      order.forEach(function (id) {
        var rs = byTarget[id], t = rs.filter(function (r) { return r.best; })[0] || rs[0];
        h += '<h3 class="ug-h' + (t.current ? '' : ' ug-dim') + '">' + esc(t.target_id) + ' ' + badge(t.state) + ' <small class="ug-muted">' + esc(t.kind) +
          ' · collected by <b>' + esc(t.collector) + '</b> · last good ' + esc(t.age_s >= 0 ? agoS(t.age_s) : 'never') +
          (t.model ? ' · ' + esc(t.model) : '') + (t.power_on != null ? ' · power ' + (t.power_on ? 'on' : 'OFF') : '') + '</small></h3>';
        rs.filter(function (r) { return r !== t; }).forEach(function (r) {
          h += '<div class="ug-muted">Also read by <b>' + esc(r.collector) + '</b>: ' + badge(r.state) + ' last good ' + esc(r.age_s >= 0 ? agoS(r.age_s) : 'never') +
            (r.error ? ' · ' + esc(r.error) : '') + (r.current ? '' : ' · not current') + '</div>';
        });
        // say why the values below may be old or incomplete
        if (t.note) h += '<div class="ug-note ug-note-bad">' + esc(t.note) + '. Values below are as of ' + esc(when(t.as_of)) + ', via ' + esc(t.collector) + '.</div>';
        if (t.error) h += '<div class="ug-note ug-note-bad">Last attempt by ' + esc(t.collector) + ' failed: ' + esc(t.error) + '</div>';
        (t.notes || []).forEach(function (n) { h += '<div class="ug-note ug-note-bad">' + esc(n) + '</div>'; });
        if (t.current && (t.state === 'stale' || t.state === 'unreachable')) h += '<div class="ug-note ug-note-bad">The readings below are the last known values, not current.</div>';
        // readings by kind; a group with a problem starts open
        var groups = Object.create(null);
        (t.items || []).forEach(function (it) { if (it.kind !== 'firmware' && it.kind !== 'bios') (groups[it.kind] = groups[it.kind] || []).push(it); });
        KIND_ORDER.concat(Object.keys(groups).filter(function (k) { return KIND_ORDER.indexOf(k) < 0; })).forEach(function (k) {
          if (!groups[k]) return;
          var bad = groups[k].filter(function (i) { return i.state === 'warning' || i.state === 'critical'; }).length;
          h += '<details class="ug-group' + (t.current ? '' : ' ug-dim') + '"' + (bad || ['system', 'psu', 'power'].indexOf(k) >= 0 ? ' open' : '') + '><summary>' + esc(KIND_TITLE[k] || k) +
            ' <span class="ug-muted">(' + groups[k].length + (bad ? ', ' + bad + ' need attention' : '') + ')</span></summary>' + itemsTable(groups[k]) + '</details>';
        });
        if (t.events && t.events.length) {
          h += '<details class="ug-group"><summary>Event log <span class="ug-muted">(newest ' + t.events.length + ' of ' + esc(t.events_total) + ')</span></summary>' +
            '<table class="ug-table"><thead><tr><th>Time</th><th>Severity</th><th>Message</th></tr></thead><tbody>' +
            t.events.map(function (e) { return '<tr class="ug-row-' + esc(e.severity) + '"><td>' + esc(when(e.time)) + '</td><td>' + esc(e.severity) + '</td><td>' + esc(e.message) + '</td></tr>'; }).join('') +
            '</tbody></table></details>';
        } else if (String(t.kind || '').match(/^(redfish|ipmi)/)) {
          h += '<p class="ug-muted">Event log: ' + (t.events_total ? esc(t.events_total) + ' entries' : 'empty') + '.</p>';
        }
      });
      h += '<details class="ug-group" open><summary>Power, last 24 hours</summary><div id="ug-power">Loading…</div></details>';
      h += '<details class="ug-group"><summary>Firmware and BIOS drift</summary>' + drift(d.view.servers || []) + '</details>' + footer(d);
      el.innerHTML = h;
      // tab clicks redraw the page with fresh data
      Array.prototype.forEach.call(el.querySelectorAll('.ug-tab'), function (b) {
        b.addEventListener('click', function () {
          hwServer = b.getAttribute('data-srv');
          try { sessionStorage.setItem('ug-hw-server', hwServer); } catch (e) {}
          hardware(el);
        });
      });
      // the graph loads after the page; without it the page is still complete
      get('power', '&server=' + encodeURIComponent(s.server) + '&hours=24').then(function (p) {
        var pe = document.getElementById('ug-power'); if (pe) pe.innerHTML = sparkline(p.samples);
      }).catch(function (e) { var pe = document.getElementById('ug-power'); if (pe) pe.textContent = 'Not available: ' + e.message; });
    }).catch(function (e) { fail(el, e); });
  }

  /* ---------- Replication (observe only) ---------- */
  // Shows the pair as the observer sees it: members, datasets, scheduled jobs, checks, and whether standby-check agrees.
  function replication(el) {
    get('status').then(function (d) {
      var v = d.view, p = v.pair;
      var h = '<div class="ug-note"><b>Observe only.</b> Guardian reads what your DR scripts leave behind (role files, state files, logs, ZFS snapshot lists). ' +
        'It does not run, schedule or change replication.</div>';
      if (!p) {
        h += '<p class="ug-muted">No DR pair found. A pair appears when the DR observer is enabled on both pair members (Settings → DR observer) and they are paired with this server.</p>';
        el.innerHTML = h + footer(d); return;
      }
      h += '<div class="ug-banner ug-' + esc(p.state === 'unknown' ? 'warning' : p.state) + '">' + esc(p.primary + ' → ' + p.standby + ': ' + p.summary) + '</div>';
      h += '<table class="ug-table"><thead><tr><th>Member</th><th>Role</th><th>Facts</th></tr></thead><tbody>';
      (p.members || []).forEach(function (m, i) {
        h += '<tr><td>' + esc(m.server) + '</td><td>' + (i === 0 ? 'primary' : 'standby') + '</td><td>' + (m.reachable ? badge('ok', 'current') : badge('stale', 'not current')) +
          ' <small>' + (never(m.generated_at) ? 'no report' : 'as of ' + esc(when(m.fetched_at))) + '</small></td></tr>';
      });
      h += '</tbody></table>';
      h += '<h3 class="ug-h">Datasets</h3><table class="ug-table"><thead><tr><th>Dataset</th><th>Set</th><th>Newest on standby</th><th>Age / limit</th><th>Same snapshot (GUID)</th><th>Standby read-only</th><th>Last replication (primary)</th><th>State</th></tr></thead><tbody>';
      (p.datasets || []).forEach(function (r) {
        h += '<tr class="ug-row-' + esc(r.state) + '"><td>' + esc(r.name) + '</td><td>' + esc(r.set) + '</td><td>' + esc(r.standby_latest || '–') + '</td><td>' +
          esc(r.age_s >= 0 ? agoS(r.age_s) : '–') + ' / ' + esc(Math.round(r.limit_s / 60) + ' min') + '</td><td>' + esc(r.guid_match) + '</td><td>' + esc(r.standby_readonly || '–') +
          '</td><td>' + esc(ago(r.last_replication)) + '</td><td>' + badge(r.state) + '</td></tr>';
      });
      h += '</tbody></table>';
      h += '<h3 class="ug-h">Scheduled jobs (from your DR schedule)</h3><table class="ug-table"><thead><tr><th>Job</th><th>Schedule</th><th>Last success</th><th>Next run</th><th>Runs on</th><th>State</th></tr></thead><tbody>';
      (p.jobs || []).forEach(function (j) {
        h += '<tr class="ug-row-' + esc(j.state) + '"><td>' + esc(j.name) + '</td><td><code>' + esc(j.spec) + '</code>' + (j.schedule_on_both === 'differs' ? ' <b>differs between servers</b>' : '') +
          '</td><td>' + esc(ago(j.last_ok)) + '</td><td>' + esc(when(j.next_scheduled)) + '</td><td>' + esc(j.runs_on) + '</td><td>' + badge(j.state, j.overdue ? 'Overdue' : null) +
          (j.detail ? ' <small>' + esc(j.detail) + '</small>' : '') + '</td></tr>';
      });
      h += '</tbody></table>';
      h += '<h3 class="ug-h">Checks</h3><table class="ug-table"><thead><tr><th>Check</th><th>State</th><th>Detail</th></tr></thead><tbody>';
      (p.checks || []).slice().sort(function (a, b) { return RANK[b.state] - RANK[a.state]; }).forEach(function (c) {
        h += '<tr class="ug-row-' + esc(c.state) + '"><td>' + esc(c.name) + (c.standby_check ? '' : ' <small class="ug-muted">(observer)</small>') + '</td><td>' + badge(c.state) + '</td><td>' + esc(c.detail) + '</td></tr>';
      });
      h += '</tbody></table>';
      if (p.last_check) {
        var lc = p.last_check, a = p.agreement;
        h += '<h3 class="ug-h">Last standby-check run</h3><div>' + esc(when(lc.at)) + ' on ' + esc(p.primary) + ': ' +
          (lc.problems.length ? esc(lc.problems.length + ' problem(s): ' + lc.problems.join('; ')) : 'all good') + '</div>';
        if (a) h += '<div class="ug-note' + (a.agree ? '' : ' ug-note-bad') + '">Observer vs standby-check: ' + (a.agree ? '<b>agree</b>' : '<b>differ</b>') +
          ' (standby-check: ' + esc(a.check_problems.join(', ') || 'none') + ' · observer now: ' + esc(a.observer_problems.join(', ') || 'none') + ')' +
          (a.unmatched && a.unmatched.length ? ' · lines without an observer check: ' + esc(a.unmatched.join('; ')) : '') + '</div>';
        else h += '<p class="ug-muted">The observer is compared with standby-check during the 30 minutes after each standby-check run (the results are recorded below).</p>';
      }
      // earlier comparisons between the observer and standby-check, recorded by the pair members
      var g = d.gate || [];
      h += '<h3 class="ug-h">Observer vs standby-check, recorded</h3>';
      if (!g.length) h += '<p class="ug-muted">No comparison recorded on this server yet (recorded by the pair members after each standby-check run).</p>';
      else h += '<table class="ug-table"><thead><tr><th>standby-check run</th><th>Result</th><th>standby-check problems</th><th>Observer problems</th><th>Recorded by</th></tr></thead><tbody>' +
        g.map(function (x) {
          var a = x.agreement;
          return '<tr class="' + (a.agree ? '' : 'ug-row-warning') + '"><td>' + esc(when(a.check_at)) + '</td><td>' + (a.agree ? badge('ok', 'agree') : badge('warning', 'differ')) +
            '</td><td>' + esc(a.check_problems.join(', ') || 'none') + (a.unmatched && a.unmatched.length ? ' · unmatched: ' + esc(a.unmatched.join('; ')) : '') +
            '</td><td>' + esc(a.observer_problems.join(', ') || 'none') + '</td><td>' + esc(x.server) + '</td></tr>';
        }).join('') + '</tbody></table>';
      el.innerHTML = h + footer(d);
    }).catch(function (e) { fail(el, e); });
  }

  /* ---------- Settings ---------- */
  // field, check, targetRow: HTML for one text input, one checkbox and one row of the hardware table
  function field(label, name, value, help, type) {
    return '<label class="ug-field"><span>' + esc(label) + '</span><input type="' + (type || 'text') + '" name="' + esc(name) + '" value="' + esc(value == null ? '' : value) + '">' +
      (help ? '<small class="ug-muted">' + esc(help) + '</small>' : '') + '</label>';
  }
  function check(label, name, on, help) {
    return '<label class="ug-field ug-check"><input type="checkbox" name="' + esc(name) + '"' + (on ? ' checked' : '') + '> <span>' + esc(label) + '</span>' +
      (help ? '<small class="ug-muted">' + esc(help) + '</small>' : '') + '</label>';
  }
  function targetRow(t) {
    var types = ['host', 'ipmi-local', 'ipmi-lan', 'redfish'];
    return '<tr class="ug-trow"' + (t.id ? ' data-orig="' + esc(t.id) + '"' : '') + '>' +
      '<td><input name="id" value="' + esc(t.id) + '" size="14"></td><td><input name="server" value="' + esc(t.server) + '" size="9"></td>' +
      '<td><select name="type">' + types.map(function (x) { return '<option' + (x === t.type ? ' selected' : '') + '>' + x + '</option>'; }).join('') + '</select></td>' +
      '<td><input name="addr" value="' + esc(t.url || t.host || '') + '" size="22" placeholder="https://bmc or host"></td>' +
      '<td><input name="credential" value="' + esc(t.credential || '') + '" size="16"></td>' +
      '<td><input name="tls_sha256" value="' + esc(t.tls_sha256 || '') + '" size="10" placeholder="optional"></td>' +
      '<td><input name="cipher" value="' + esc(t.cipher || '') + '" size="2"></td>' +
      '<td><button type="button" class="ug-del">Remove</button></td></tr>';
  }
  // msg: a short result line; the text is escaped here, so callers pass plain text
  function msg(el, ok, text) { el.innerHTML = '<div class="ug-note' + (ok ? '' : ' ug-note-bad') + '">' + esc(text) + '</div>'; }

  // Draws the whole Settings page: form, credentials, peers, saved versions, and the other servers' settings (read-only).
  // A pairing string that cannot be read does not stop the page; its error is shown in the Peers part.
  function settings(el) {
    Promise.all([get('config'), get('status'), get('versions'), get('pairing').catch(function (e) { return { error: e.message }; })]).then(function (r) {
      var oc = r[0], d = r[1], vers = r[2], pairing = r[3], c = oc.config, v = d.view;
      var h = '<div class="ug-note">Each server edits <b>only its own settings</b>; the other servers show them read-only. ' +
        'Credentials stay on the server that uses them and are never shown, synced or exported. ' +
        'Readings and power history are disposable telemetry (not backed up); settings are versioned on the flash drive and included in your flash backups.</div>';
      if (oc.restored_from) h += '<div class="ug-note ug-note-bad">config.json was not valid at start; running on saved version ' + esc(oc.restored_from) + '. Saving below writes a valid config.json again.</div>';

      // --- the settings form of this server
      h += '<form id="ug-cfg" class="ug-form"><h3 class="ug-h">This server: ' + esc(c.this_server) + '</h3>' +
        field('Addresses (how other servers reach this one, in order)', 'addresses', (c.addresses || []).join(', '), 'IP addresses only, comma separated. Include every address this server can have (e.g. a failover service IP and its fallback).') +
        field('Web UI address', 'web_url', c.web_url, 'Used for "Edit on this server" links on the other servers, e.g. http://192.0.2.1:8080') +
        field('Telemetry folder', 'data_dir', c.data_dir, 'Its own dataset outside replicated datasets; never backed up (disposable).') +
        '<div class="ug-row3">' + field('Sensor interval (s)', 'sensors_s', c.intervals.sensors_s, '', 'number') + field('Event/storage interval (s)', 'events_s', c.intervals.events_s, '', 'number') +
        field('Inventory interval (s)', 'inventory_s', c.intervals.inventory_s, '', 'number') + field('Stale after (× sensor interval)', 'stale_factor', c.stale_factor, '', 'number') + '</div>' +
        '<h4>Hardware this server reads</h4><table class="ug-table ug-targets"><thead><tr><th>Id</th><th>Server (hardware of)</th><th>Type</th><th>Address</th><th>Credential name</th><th>TLS pin</th><th>Cipher</th><th></th></tr></thead><tbody>' +
        (c.targets || []).map(targetRow).join('') + '</tbody></table><button type="button" id="ug-addt">Add target</button>' +
        '<h4>Stackbrief (optional)</h4>' + check('Write a status summary for Stackbrief', 'sb_enabled', c.stackbrief.enabled, 'Off by default. Neither app needs the other.') +
        field('Summary file', 'sb_path', c.stackbrief.path, 'Under /mnt/… (never the flash drive), e.g. /mnt/user/appdata/stackbrief/status/guardian.json') + // guard:allow (example path)
        '<h4>DR observer (read-only)</h4>' + check('Observe the DR scripts on this server', 'dr_enabled', c.dr.enabled, 'Reads only; never runs or schedules anything.') +
        field('DR scripts folder', 'dr_scripts', c.dr.scripts_dir) + field('DR settings folder (role, peer, dr.conf)', 'dr_dir', c.dr.dr_dir || '/boot/config/guardian') +
        field('DR schedule file', 'dr_cron', c.dr.cron_file) + field('Containers allowed on the standby', 'dr_allow', (c.dr.allow_standby_containers || []).join(', '), 'Name patterns, e.g. qa-*') +
        field('DR pair member', 'dr_pair', c.dr.pair_peer, 'The paired server that is this server\'s DR partner. Only it may lock DR actions here. Empty = DR actions off.') +
        field('Pair member\'s BMC (evidence)', 'dr_evidence', c.dr.evidence_target, 'Optional: id of a target above that reads the pair member\'s BMC. Used to tell "confirmed off" from "only unreachable" before an emergency promote.');
      h += '<h4>Settings backups</h4>' + field('Keep versions', 'keep', c.backup.keep_versions, '', 'number') +
        field('Also copy each version to', 'copy_to', c.backup.copy_to, 'Optional folder under /mnt/…; off when empty.') +
        '<p><button type="submit" class="ug-primary">Save settings</button> <span id="ug-cfg-msg"></span></p></form>';

      // --- credentials: only the name and whether it is set; the daemon never sends a value back
      var creds = oc.credentials || [];
      h += '<h3 class="ug-h">Credentials on this server</h3>';
      if (!creds.length) h += '<p class="ug-muted">No target here needs a credential.</p>';
      else {
        h += '<table class="ug-table"><thead><tr><th>Name</th><th>Status</th><th>Set or replace (write-only)</th></tr></thead><tbody>';
        creds.forEach(function (cr) {
          h += '<tr><td>' + esc(cr.name) + '</td><td>' + (cr.set ? badge('ok', 'set') + ' <small>' + esc(when(cr.updated)) + '</small>' : badge('warning', 'missing')) + '</td>' +
            '<td><form class="ug-cred" data-name="' + esc(cr.name) + '"><input name="user" placeholder="user" size="12" autocomplete="off"> <input name="password" type="password" placeholder="password" size="16" autocomplete="new-password"> <button type="submit">Save</button> <span class="ug-cmsg"></span></form></td></tr>';
        });
        h += '</tbody></table><p class="ug-muted">Use a read-only BMC account. Values are stored on this server only.</p>';
      }

      // --- peers: this server's pairing string, paired servers, and the form to pair another one
      h += '<h3 class="ug-h">Peers</h3>';
      if (pairing.error) h += '<div class="ug-note ug-note-bad">' + esc(pairing.error) + '</div>';
      else h += '<div>This server\'s pairing string (paste it on the other server):</div><textarea readonly class="ug-pair" rows="2">' + esc(pairing.pairing) + '</textarea>' +
        '<div class="ug-muted">Host key ' + esc(pairing.host_key_fingerprint) + '</div>';
      h += '<table class="ug-table"><thead><tr><th>Peer</th><th>Addresses</th><th>Link</th><th></th></tr></thead><tbody>';
      (c.peers || []).forEach(function (p) {
        var inst = (v.instances || []).filter(function (i) { return i.name === p.name; })[0];
        h += '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.addresses.join(', ')) + '</td><td>' + instanceLine(inst) + '</td><td><button type="button" class="ug-unpair" data-name="' + esc(p.name) + '">Unpair</button></td></tr>';
      });
      h += '</tbody></table>';
      h += '<form id="ug-pairf"><div>Add or re-pair a server: paste <b>its</b> pairing string</div><textarea name="pairing" rows="2" class="ug-pair"></textarea>' +
        '<p><button type="submit">Check pairing string</button></p><div id="ug-pair-msg"></div></form>' +
        '<p class="ug-muted">Pairing works in both directions: paste each server\'s string on the other. It adds one restricted SSH key line (read-only status command, from its addresses only) and changes no other SSH access.</p>';

      // --- saved versions, export and import
      h += '<h3 class="ug-h">Saved versions</h3><table class="ug-table"><thead><tr><th>Version</th><th>Saved</th><th>Reason</th><th></th></tr></thead><tbody>' +
        (vers.versions || []).map(function (x) {
          return '<tr><td><code>' + esc(x.id) + '</code></td><td>' + esc(when(x.at)) + '</td><td>' + esc(x.reason) + '</td><td><button type="button" class="ug-restore" data-id="' + esc(x.id) + '">Preview restore</button></td></tr>';
        }).join('') + '</tbody></table>' +
        '<p><button type="button" id="ug-export">Download settings export</button> <label class="ug-file">Import settings file <input type="file" id="ug-import" accept=".json,application/json"></label></p>' +
        '<div id="ug-vmsg"></div>';

      // --- other servers, from their own reports
      h += '<h3 class="ug-h">Other servers (read-only)</h3>';
      (v.servers || []).filter(function (s) { return s.config && !(s.instance && s.instance.self); }).forEach(function (s) {
        // The address comes from a peer: only http(s) becomes a link, so "javascript:" never runs. (untested here; the daemon
        // also cleans it. Proven: internal/cluster/cluster_test.go TestReportWithBadLinkOrPatternIsCleaned)
        var pc = s.config, link = /^https?:\/\//i.test(pc.web_url || '') ? pc.web_url.replace(/\/$/, '') + '/Guardian' : '';
        h += '<details class="ug-group"><summary>' + esc(s.server) + ' ' + instanceLine(s.instance) + '</summary>' +
          (link ? '<p><a href="' + esc(link) + '" target="_blank" rel="noopener">Edit on ' + esc(s.server) + '</a></p>' : '<p class="ug-muted">Edit these settings on ' + esc(s.server) + ' itself (no web address set there).</p>') +
          '<table class="ug-table"><tbody><tr><td>Addresses</td><td>' + esc((pc.addresses || []).join(', ')) + '</td></tr>' +
          '<tr><td>Sensor interval</td><td>' + esc(pc.intervals.sensors_s) + ' s · stale after ×' + esc(pc.stale_factor) + '</td></tr>' +
          '<tr><td>Stackbrief summary</td><td>' + (pc.stackbrief_enabled ? 'on' : 'off') + '</td></tr><tr><td>DR observer</td><td>' + (pc.dr_enabled ? 'on' : 'off') + '</td></tr>' +
          '<tr><td>Peers</td><td>' + esc((pc.peers || []).join(', ')) + '</td></tr></tbody></table>' +
          '<table class="ug-table"><thead><tr><th>Reads</th><th>Hardware of</th><th>Type</th><th>Address</th><th>Credential</th></tr></thead><tbody>' +
          (pc.targets || []).map(function (t) {
            return '<tr><td>' + esc(t.id) + '</td><td>' + esc(t.server) + '</td><td>' + esc(t.type) + '</td><td>' + esc(t.url || t.host || '') + '</td><td>' +
              (t.needs_credential ? (t.credential_set ? 'set there' : '<b>missing there</b>') : '–') + '</td></tr>';
          }).join('') + '</tbody></table></details>';
      });
      el.innerHTML = h + footer(d);
      wireSettings(el, oc);
    }).catch(function (e) { fail(el, e); });
  }

  // list: comma-separated text to an array; num: text to a number, 0 when it is not one (the daemon then uses its default
  // or refuses the settings)
  function list(s) { return String(s || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean); }
  function num(s) { var n = parseInt(s, 10); return isNaN(n) ? 0 : n; }

  // wireSettings: connects the buttons and forms of the Settings page. oc is the settings answer the page was drawn from.
  function wireSettings(el, oc) {
    var form = el.querySelector('#ug-cfg');
    var tbody = el.querySelector('.ug-targets tbody');
    function bindDel() { Array.prototype.forEach.call(el.querySelectorAll('.ug-del'), function (b) { b.onclick = function () { b.closest('tr').remove(); }; }); }
    bindDel();
    el.querySelector('#ug-addt').onclick = function () { tbody.insertAdjacentHTML('beforeend', targetRow({ server: oc.config.this_server, type: 'host' })); bindDel(); };
    // Save: start from a copy of the loaded settings, so fields this form does not show are sent back unchanged
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var f = form.elements, c = JSON.parse(JSON.stringify(oc.config));
      c.addresses = list(f.addresses.value); c.web_url = f.web_url.value.trim(); c.data_dir = f.data_dir.value.trim();
      c.intervals = { sensors_s: num(f.sensors_s.value), events_s: num(f.events_s.value), inventory_s: num(f.inventory_s.value) };
      c.stale_factor = num(f.stale_factor.value);
      c.stackbrief = { enabled: f.sb_enabled.checked, path: f.sb_path.value.trim() };
      c.dr = { enabled: f.dr_enabled.checked, scripts_dir: f.dr_scripts.value.trim(), dr_dir: f.dr_dir.value.trim(), cron_file: f.dr_cron.value.trim(),
        allow_standby_containers: list(f.dr_allow.value), pair_peer: f.dr_pair.value.trim(), evidence_target: f.dr_evidence.value.trim() };
      c.backup = { keep_versions: num(f.keep.value), copy_to: f.copy_to.value.trim() };
      // the profile, port and plain-http choice are not in the table: take them from the target with the same id
      var old = Object.create(null);
      (oc.config.targets || []).forEach(function (t) { old[t.id] = t; });
      c.targets = Array.prototype.map.call(tbody.querySelectorAll('tr'), function (tr) {
        var q = function (n) { return tr.querySelector('[name="' + n + '"]').value.trim(); };
        var t = { id: q('id'), server: q('server'), type: q('type') }, addr = q('addr');
        var prev = old[tr.getAttribute('data-orig') || t.id] || {}; // data-orig: the id before it was renamed here
        if (prev.type !== t.type) prev = {};
        if (t.type === 'redfish') { t.url = addr; t.profile = prev.profile || 'generic'; if (prev.insecure_http) t.insecure_http = true; }
        if (t.type === 'ipmi-lan') { t.host = addr; t.cipher = num(q('cipher')) || 3; if (prev.port) t.port = prev.port; }
        if (q('credential')) t.credential = q('credential');
        if (q('tls_sha256')) t.tls_sha256 = q('tls_sha256');
        return t;
      });
      var out = el.querySelector('#ug-cfg-msg');
      out.textContent = 'Saving…';
      post('config', { config: c }).then(function (r) {
        msg(out, true, 'Saved (version ' + (r.version || 'unchanged') + ').' + (r.warning ? ' Note: ' + r.warning : ''));
        setTimeout(function () { settings(el); }, r.warning ? 15000 : 1200); // time to read the note
      }).catch(function (e) { msg(out, false, 'Not saved: ' + e.message); });
    });
    // Credentials: sent once, then the fields are emptied
    Array.prototype.forEach.call(el.querySelectorAll('.ug-cred'), function (cf) {
      cf.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var out = cf.querySelector('.ug-cmsg');
        post('credential', { name: cf.getAttribute('data-name'), user: cf.elements.user.value, password: cf.elements.password.value }).then(function () { // guard:allow (form field, no value)
          cf.reset(); out.textContent = 'Saved.';
        }).catch(function (e) { out.textContent = 'Not saved: ' + e.message; });
      });
    });
    // Pairing in two steps: preview shows the host key and the SSH line, then the confirmation sends that same host key
    // back. The daemon refuses when it does not match the pairing string.
    var pf = el.querySelector('#ug-pairf'), pm = el.querySelector('#ug-pair-msg');
    pf.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var s = pf.elements.pairing.value;
      post('peer-preview', { pairing: s }).then(function (p) {
        pm.innerHTML = '<div class="ug-note">Pair with <b>' + esc(p.name) + '</b> at ' + esc(p.addresses.join(', ')) + (p.replaces_existing ? ' (replaces the existing pairing)' : '') +
          '.<br>Its host key: <code>' + esc(p.host_key_fingerprint) + '</code> — compare it with the fingerprint shown on ' + esc(p.name) + '\'s Settings page.' +
          '<br>This adds to root\'s authorized_keys on this server:<br><code class="ug-wrap">' + esc(p.line) + '</code>' +
          '<p><button type="button" id="ug-pair-ok" class="ug-primary">Confirm pairing</button> <button type="button" id="ug-pair-no">Cancel</button></p></div>';
        pm.querySelector('#ug-pair-no').onclick = function () { pm.innerHTML = ''; };
        pm.querySelector('#ug-pair-ok').onclick = function () {
          post('peer-add', { pairing: s, confirm_host_key_fingerprint: p.host_key_fingerprint }).then(function () {
            msg(pm, true, 'Paired with ' + p.name + '. Paste this server\'s pairing string on ' + p.name + ' too, if not done yet. The first status arrives within a minute.');
            setTimeout(function () { settings(el); }, 2500);
          }).catch(function (e) { msg(pm, false, 'Not paired: ' + e.message); });
        };
      }).catch(function (e) { msg(pm, false, e.message); });
    });
    // Unpair: asks once more, in the same row
    Array.prototype.forEach.call(el.querySelectorAll('.ug-unpair'), function (b) {
      b.onclick = function () {
        var n = b.getAttribute('data-name');
        var row = b.closest('td');
        row.innerHTML = 'Unpair ' + esc(n) + '? It disappears from this view and must be paired again on both servers to come back. ' +
          '<button type="button" class="ug-yes">Unpair</button> <button type="button" class="ug-no">Cancel</button>';
        row.querySelector('.ug-no').onclick = function () { settings(el); };
        row.querySelector('.ug-yes').onclick = function () {
          post('peer-remove', { name: n }).then(function () { settings(el); }).catch(function (e) { row.textContent = 'Not unpaired: ' + e.message; });
        };
      };
    });
    // Restore and import share one step: show the changes first, apply only after a click
    var vm = el.querySelector('#ug-vmsg');
    function previewThen(changes, label, apply) {
      vm.innerHTML = '<div class="ug-note"><b>' + esc(label) + '</b> — changes to this server\'s settings (peers and credentials are not changed):<pre class="ug-diff">' +
        esc(changes.length ? changes.join('\n') : '(no changes)') + '</pre><button type="button" class="ug-primary" id="ug-apply">Apply</button> <button type="button" id="ug-cancel">Cancel</button></div>';
      vm.querySelector('#ug-cancel').onclick = function () { vm.innerHTML = ''; };
      vm.querySelector('#ug-apply').onclick = function () {
        apply().then(function (r) { msg(vm, true, 'Applied (version ' + (r.version || 'unchanged') + '). The previous settings stay in Saved versions.' + (r.warning ? ' Note: ' + r.warning : '')); setTimeout(function () { settings(el); }, r.warning ? 15000 : 1500); })
          .catch(function (e) { msg(vm, false, 'Not applied: ' + e.message); });
      };
    }
    Array.prototype.forEach.call(el.querySelectorAll('.ug-restore'), function (b) {
      b.onclick = function () {
        var id = b.getAttribute('data-id');
        post('restore', { id: id, preview: true }).then(function (p) {
          previewThen(p.changes, 'Restore ' + id, function () { return post('restore', { id: id, preview: false }); });
        }).catch(function (e) { msg(vm, false, e.message); });
      };
    });
    // Export: the browser saves the answer as a file; it holds settings only, no credentials
    el.querySelector('#ug-export').onclick = function () {
      get('export').then(function (doc) {
        var a = document.createElement('a');
        a.href = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 1)], { type: 'application/json' }));
        a.download = 'guardian-' + doc.server + '-' + new Date().toISOString().slice(0, 10) + '.json';
        document.body.appendChild(a); a.click(); a.remove();
      }).catch(function (e) { msg(vm, false, e.message); });
    };
    // Import: the size limit keeps the request below the limit in api.php
    el.querySelector('#ug-import').onchange = function (ev) {
      var file = ev.target.files[0];
      if (!file) return;
      if (file.size > 200000) { msg(vm, false, 'File too large for a settings export.'); return; }
      file.text().then(function (txt) {
        var doc;
        try { doc = JSON.parse(txt); } catch (e) { msg(vm, false, 'The file is not JSON.'); return; }
        post('import-preview', { doc: doc }).then(function (p) {
          previewThen(p.changes, 'Import ' + file.name, function () { return post('import-apply', { doc: doc }); });
        }).catch(function (e) { msg(vm, false, e.message); });
      });
    };
  }

  // ---- Disaster Recovery (M3a): runs the existing DR scripts; every action is previewed, then confirmed ----
  var ACTION_LABEL = { 'drill': 'Drill (failover test)', 'promote-dry-run': 'Promote dry run', 'promote': 'Promote', 'demote': 'Demote' };
  var RUN_LABEL = { running: 'Running', finished: 'Finished', failed: 'Failed', 'outcome-unknown': 'Outcome unknown' };
  var RUN_STATE = { running: 'unknown', finished: 'ok', failed: 'critical', 'outcome-unknown': 'warning' };
  // runName: the action with its mode, as shown in the history
  function runName(r) { var q = r.start.request; return (ACTION_LABEL[q.action] || q.action) + (q.mode ? ' (' + q.mode + (q.force ? ', force' : '') + ')' : ''); }
  // The FORCE button appears only after an emergency dry run, at most 15 minutes old, that was refused because the old
  // primary still answers. This only hides the button; the daemon checks the same rule again.
  // Proven for the daemon's rule, not for this button: internal/dr/gate_test.go TestForce
  function lastEmergencyDryStill(runs) {
    for (var i = 0; i < runs.length; i++) {
      var r = runs[i], q = r.start.request;
      if (q.action === 'promote-dry-run' && q.mode === 'emergency' && r.finish)
        return r.finish.still_answers && (Date.now() - new Date(r.finish.at).getTime()) < 15 * 60000;
    }
    return false;
  }
  // Draws the DR page: role, lock, the actions that fit the role, history and the schedule. Redraws every 5 s during a run.
  function dr(el) {
    // never refresh away an open confirmation, or the check that leads to one (also when it opened during the request)
    var busy = function () { return el.querySelector('.ug-dr-confirm, .ug-dr-busy'); };
    clearTimeout(el.ugTimer); // one timer per page: the minute refresh must not start a second chain
    if (busy()) { el.ugTimer = setTimeout(function () { dr(el); }, 5000); return; }
    get('dr').then(function (v) {
      clearTimeout(el.ugTimer);
      if (busy()) { el.ugTimer = setTimeout(function () { dr(el); }, 5000); return; }
      var h = '<div class="ug-note">Guardian runs your existing DR scripts here, unchanged. Every action is checked first ' +
        '(preview), then needs your confirmation. Only one DR action can run on the pair at a time.</div>';
      h += '<p><b>This server:</b> ' + esc(v.server) + ' · <b>role:</b> ' + esc(v.role) + ' · <b>DR pair member:</b> ' + esc(v.pair_peer || 'not set (Settings)') + '</p>';
      if (v.lock) h += '<div class="ug-note' + (v.lock.state === 'stale' ? ' ug-note-bad' : '') + '"><b>DR lock ' + (v.lock.state === 'stale' ? 'STALE' : 'held') + ':</b> ' +
        esc(v.lock.lease.holder + ' – ' + v.lock.lease.action + ' (' + v.lock.lease.id + ') since ' + when(v.lock.lease.acquired)) + '</div>';
      (v.warnings || []).forEach(function (w) { h += '<div class="ug-note ug-note-bad">' + esc(w) + '</div>'; });
      // the action, mode and force of a button are fixed words from this file; api.php checks them again
      var btn = function (a, mode, force, label) {
        return '<button type="button" class="ug-dr-btn" data-a="' + a + '" data-m="' + (mode || '') + '" data-f="' + (force ? '1' : '') + '">' + esc(label) + '</button> ';
      };
      h += '<h3 class="ug-h">Actions</h3><div class="ug-dr-actions">';
      if (v.role === 'standby' || v.role === 'fenced') {
        if (v.role === 'standby') h += btn('drill', '', false, 'Run the drill');
        h += btn('promote-dry-run', 'planned', false, 'Dry run: planned promote') + btn('promote-dry-run', 'emergency', false, 'Dry run: emergency promote') +
          '<br>' + btn('promote', 'planned', false, 'Promote (planned)') + btn('promote', 'emergency', false, 'Promote (emergency)');
        if (lastEmergencyDryStill(v.runs || [])) h += btn('promote', 'emergency', true, 'Promote (emergency, FORCE)');
      } else if (v.role === 'primary') {
        h += btn('demote', '', false, 'Demote this server');
        h += '<p class="ug-muted">Promote, dry runs and the drill are started on the standby (' + esc(v.pair_peer || 'pair member') + ').</p>';
      } else h += '<p class="ug-muted">No DR role on this server.</p>';
      h += '</div><div id="ug-dr-panel"></div><h3 class="ug-h">History</h3>';
      var runs = v.runs || [];
      h += runs.length ? '<table class="ug-table"><thead><tr><th>Started</th><th>Action</th><th>State</th><th>Exit</th><th>Took</th><th></th></tr></thead><tbody>' +
        runs.map(function (r) {
          return '<tr><td>' + esc(when(r.start.at)) + '</td><td>' + esc(runName(r)) + '</td><td>' + badge(RUN_STATE[r.state], RUN_LABEL[r.state]) + '</td><td>' +
            esc(r.finish && r.finish.exit != null ? r.finish.exit : '–') + '</td><td>' + esc(r.finish ? (r.finish.seconds || 0) + ' s' : '') + '</td><td><a href="#" class="ug-dr-log" data-id="' + esc(r.start.id) + '">Output</a></td></tr>' +
            (r.finish && r.finish.after && r.finish.after.length ? '<tr><td></td><td colspan="5" class="ug-note-bad">' + r.finish.after.map(esc).join('<br>') + '</td></tr>' : '');
        }).join('') + '</tbody></table>' : '<p class="ug-muted">No DR actions yet.</p>';
      h += '<pre id="ug-dr-out" class="ug-pre" style="display:none"></pre>';
      h += schedHTML(v.schedule, v.role);
      if (v.schedule && v.schedule.paused && v.schedule.state !== 'guardian') h = '<div class="ug-note ug-note-bad"><b>A pause is set, but plain cron runs this schedule</b>, so its DR jobs still run. Resume below to clear it.</div>' + h;
      else if (v.schedule && v.schedule.paused) h = '<div class="ug-note ug-note-bad"><b>DR schedule PAUSED on this server</b> since ' + esc(when(v.schedule.paused_at)) +
        ': its scheduled DR jobs are skipped (and their Uptime Kuma heartbeats stop) until you resume below.</div>' + h;
      el.innerHTML = h;
      wireDR(el);
      wireSched(el, v);
      // follow a running action: show its output and look again in 5 s
      var running = runs.some(function (r) { return r.state === 'running'; });
      if (running) { var open = runs.filter(function (r) { return r.state === 'running'; })[0]; showLog(el, open.start.id); el.ugTimer = setTimeout(function () { dr(el); }, 5000); }
    }).catch(function (e) { fail(el, e); });
  }
  // ---- DR schedule (M3b): who runs the DR cron jobs, last runs, switch + pause ----
  var JOB_LABEL = { frequent: 'Replication (frequent)', nightly: 'Replication (nightly)', sync: 'Config copy to the standby', check: 'Daily standby check' };
  // schedHTML: the schedule part of the DR page. s.state says who runs the jobs: cron, guardian, missing or unknown-lines.
  function schedHTML(s, role) {
    if (!s) return '';
    var h = '<h3 class="ug-h">DR schedule</h3>';
    var how = { cron: 'plain cron (the original schedule file)', guardian: 'Guardian (same times and scripts, every run recorded)',
      missing: 'no DR schedule file found', 'unknown-lines': 'plain cron, with lines Guardian does not know (it will not take this file over)' }[s.state] || s.state;
    h += '<p><b>Runs from:</b> ' + esc(how) + ' · <code>' + esc(s.file || 'not set') + '</code></p>';
    if (s.live_error) h += '<div class="ug-note ug-note-bad"><b>The live schedule does not match the file:</b> ' + esc(s.live_error) + '</div>';
    (s.unknown || []).forEach(function (u) { h += '<div class="ug-note">Unknown line: <code>' + esc(u) + '</code></div>'; });
    if ((s.jobs || []).length) {
      h += '<table class="ug-table"><thead><tr><th>Job</th><th>When (cron)</th><th>Runs</th><th>Last run</th><th>Result</th><th>Last success</th></tr></thead><tbody>' +
        s.jobs.map(function (j) {
          var l = j.last && j.last.last, res = '<span class="ug-muted">' + (s.state === 'guardian' ? 'not run yet' : 'recorded once Guardian runs it') + '</span>';
          // exit 75 = skipped (paused, or a promote/demote was running): not a failure
          var skip = l && (l.paused || l.exit === 75);
          if (l) res = skip ? badge('warning', l.paused ? 'skipped (paused)' : esc((l.note || 'skipped').replace(/^skipped: /, 'skipped: '))) : (l.exit === 0 ? badge('ok', 'ok') : badge('critical', 'exit ' + l.exit) +
            ((l.tail || []).length || l.note ? '' : ' <small class="ug-muted">details in the script\'s own log</small>'));
          return '<tr><td>' + esc(JOB_LABEL[j.job] || j.job) + '</td><td><code>' + esc(j.spec) + '</code></td><td><code>' + esc(j.script) + '</code></td><td>' +
            esc(l ? when(l.start) + ' (' + l.seconds + ' s)' : '–') + '</td><td>' + res + '</td><td>' + esc(j.last && j.last.last_ok ? when(j.last.last_ok) : '–') + '</td></tr>' +
            (l && l.exit !== 0 && !skip && ((l.tail || []).length || l.note) ? '<tr><td></td><td colspan="5"><pre class="ug-pre">' + esc([l.note || ''].concat(l.tail || []).join('\n').trim()) + '</pre></td></tr>' : '');
        }).join('') + '</tbody></table>';
      h += '<p class="ug-muted">Each script still checks the server role itself: on the standby, replication and the config copy end at once (they run from the primary).</p>';
    }
    h += '<div class="ug-dr-actions">';
    if (s.state === 'cron') h += '<button type="button" class="ug-sch-btn" data-a="schedule-on">Let Guardian run this schedule</button> ';
    if (s.state === 'guardian' && s.has_copy) h += '<button type="button" class="ug-sch-btn" data-a="schedule-off">Switch back to plain cron</button> ';
    // only a schedule that runs through Guardian can be paused
    if (s.paused || s.state === 'guardian') h += s.paused ? '<button type="button" class="ug-sch-btn" data-a="schedule-resume">Resume the DR schedule</button>' :
      '<button type="button" class="ug-sch-btn" data-a="schedule-pause">Pause this server\'s DR jobs</button>';
    h += '</div><div id="ug-sch-panel"></div>';
    return h;
  }
  // wireSched: each switch opens a panel that explains the change. All but Resume need the server's name typed; the
  // daemon compares it.
  function wireSched(el, v) {
    var s = v.schedule || {};
    Array.prototype.forEach.call(el.querySelectorAll('.ug-sch-btn'), function (b) {
      b.onclick = function () {
        var a = b.getAttribute('data-a'), panel = el.querySelector('#ug-sch-panel'), h = '<div class="ug-form ug-dr-confirm"><h3 class="ug-h">' + esc(b.textContent) + '</h3>';
        if (a === 'schedule-on') h += '<p>The DR cron file is rewritten so each job runs through Guardian: same times, same scripts, same Uptime Kuma pushes. ' +
          'If Guardian is missing or cannot start a job, the line runs the script itself. The original file is kept and can be switched back here.</p>' +
          '<p><b>New schedule file:</b></p><pre class="ug-pre">' + esc(s.preview || '') + '</pre>';
        if (a === 'schedule-off') h += '<p>The original DR cron file is written back and checked in the live schedule. Job history stays.</p>';
        if (a === 'schedule-pause') h += '<p>' + (v.role === 'primary' ? '<b>This is the primary:</b> replication and the config copy to the standby STOP until you resume, so the standby falls behind.' :
          'This server is not the primary: only its daily standby check is skipped (replication runs from the primary).') +
          ' Paused jobs are recorded as skipped and send no Uptime Kuma heartbeat. Nothing resumes by itself.</p>';
        if (a !== 'schedule-resume') h += '<label>Type this server\'s name to confirm<br><input type="text" class="ug-sch-name" autocomplete="off" style="width:60%"></label>' +
          '<p class="ug-muted">Type: ' + esc(v.server) + '</p>';
        h += '<button type="button" class="ug-sch-go">' + (a === 'schedule-resume' ? 'Resume' : 'Confirm') + '</button> <button type="button" class="ug-sch-cancel">Cancel</button><div class="ug-sch-msg"></div></div>';
        panel.innerHTML = h;
        panel.querySelector('.ug-sch-cancel').onclick = function () { panel.innerHTML = ''; dr(el); };
        panel.querySelector('.ug-sch-go').onclick = function () {
          var f = new URLSearchParams(), n = panel.querySelector('.ug-sch-name');
          setToken(f); f.set('action', a); f.set('confirm', n ? n.value : '');
          postForm(f).then(function () { panel.innerHTML = ''; dr(el); })
            .catch(function (e) { panel.querySelector('.ug-sch-msg').innerHTML = '<div class="ug-note ug-note-bad">' + esc(e.message) + '</div>'; });
        };
      };
    });
  }
  // showLog: the output of one action, as plain text (textContent, so nothing in it can run)
  function showLog(el, id) {
    get('drlog', '&id=' + encodeURIComponent(id)).then(function (j) {
      var pre = el.querySelector('#ug-dr-out');
      pre.style.display = ''; pre.textContent = j.lines.join('\n');
      pre.scrollTop = pre.scrollHeight;
    });
  }
  // wireDR: the history links, and the action buttons. A button only asks for a preview; nothing runs yet.
  function wireDR(el) {
    Array.prototype.forEach.call(el.querySelectorAll('.ug-dr-log'), function (a) {
      a.onclick = function (e) { e.preventDefault(); showLog(el, a.getAttribute('data-id')); };
    });
    Array.prototype.forEach.call(el.querySelectorAll('.ug-dr-btn'), function (b) {
      b.onclick = function () {
        var panel = el.querySelector('#ug-dr-panel');
        panel.innerHTML = '<p class="ug-muted ug-dr-busy">Checking both servers…</p>';
        var f = new URLSearchParams();
        setToken(f); f.set('action', 'dr-prepare');
        f.set('dr_action', b.getAttribute('data-a')); f.set('mode', b.getAttribute('data-m')); f.set('force', b.getAttribute('data-f'));
        postForm(f).then(function (p) { preview(el, panel, b.textContent, p); }).catch(function (e) { panel.innerHTML = '<div class="ug-note ug-note-bad">' + esc(e.message) + '</div>'; });
      };
    });
  }
  // postForm: like post, for actions whose fields api.php checks one by one
  function postForm(f) {
    return fetch(API, { method: 'POST', credentials: 'same-origin', cache: 'no-store', body: f }).then(function (r) {
      return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status)); return j; });
    });
  }
  // preview: what the daemon found out and decided. Refused = only the reason. Allowed = the exact command, notes, warnings
  // and the texts to type; Start sends them with the one-time code of this preview.
  // Proven for the one-time code and the typed texts: internal/dr/store_test.go TestNoncesSingleUse, TestCheckTokens
  function preview(el, panel, title, p) {
    var d = p.decision, h = '<div class="ug-form ug-dr-confirm"><h3 class="ug-h">' + esc(title) + '</h3>';
    if (p.evidence) {
      var e = p.evidence;
      h += '<h4>What is known about the other server</h4><table class="ug-table"><tbody>' + e.checks.map(function (c) {
        return '<tr><td>' + esc(c.name) + '</td><td>' + badge(c.result === 'answers' ? 'ok' : c.result === 'silent' ? 'unreachable' : 'unknown', c.result) + '</td><td>' + esc(c.detail || '') + '</td></tr>';
      }).join('') + '<tr><td>BMC power state</td><td>' + esc(e.bmc) + '</td><td>' + esc(e.bmc_age || '') + '</td></tr></tbody></table>' +
        '<div class="ug-note' + (e.verdict === 'conflict' || e.verdict === 'unknown' ? ' ug-note-bad' : '') + '"><b>' + esc(e.verdict) + ':</b> ' + esc(e.explain) + '</div>';
    }
    if (!d.allowed) {
      h += '<div class="ug-note ug-note-bad"><b>Not possible now:</b> ' + esc(d.reason) + '</div><button type="button" class="ug-dr-cancel">Close</button></div>';
      panel.innerHTML = h; panel.querySelector('.ug-dr-cancel').onclick = function () { panel.innerHTML = ''; };
      return;
    }
    h += '<p>Runs: <code>' + esc(d.script + ' ' + (d.args || []).join(' ')) + '</code></p>';
    (d.notes || []).forEach(function (n) { h += '<div class="ug-note">' + esc(n) + '</div>'; });
    (d.warnings || []).forEach(function (w) { h += '<div class="ug-note ug-note-bad">' + esc(w) + '</div>'; });
    (d.tokens || []).forEach(function (t) { h += field(t.label, 'c_' + t.key, '', 'Type: ' + t.want); });
    h += '<p class="ug-muted">This preview is valid for 2 minutes and can be used once.</p><button type="button" class="ug-dr-go">Start</button> <button type="button" class="ug-dr-cancel">Cancel</button><div class="ug-dr-msg"></div></div>';
    panel.innerHTML = h;
    panel.querySelector('.ug-dr-cancel').onclick = function () { panel.innerHTML = ''; };
    panel.querySelector('.ug-dr-go').onclick = function () {
      var f = new URLSearchParams();
      setToken(f); f.set('action', 'dr-start'); f.set('nonce', p.nonce);
      (d.tokens || []).forEach(function (t) { f.set('c_' + t.key, panel.querySelector('[name="c_' + t.key + '"]').value); });
      postForm(f).then(function () { panel.innerHTML = ''; dr(el); })
        .catch(function (e) { msg(panel.querySelector('.ug-dr-msg'), false, e.message); });
    };
  }

  /* ---------- Start: draw the page named in data-view, then refresh it every minute ---------- */
  var views = { overview: overview, hardware: hardware, replication: replication, settings: settings, dr: dr };
  var refresh = { overview: true, hardware: true, replication: true, dr: true }; // settings never auto-refresh (it holds a form)
  // No refresh while the browser tab is hidden or the mouse is over a table (it would move under the reader).
  function boot() {
    Array.prototype.forEach.call(document.querySelectorAll('.ug[data-view]'), function (el) {
      var name = el.getAttribute('data-view'), v = views[name];
      if (!v) return;
      v(el);
      if (refresh[name]) setInterval(function () { if (!document.hidden && !el.querySelector('.ug-table:hover')) v(el); }, 60000);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
