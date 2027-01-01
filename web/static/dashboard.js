/* AgentPassport console — dependency-free SPA. All data comes from the real API. */
(() => {
  "use strict";

  const state = { token: localStorage.getItem("ap_token") || null, me: null, summary: null };
  const $ = (sel, root = document) => root.querySelector(sel);
  const app = () => $("#app");

  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function short(v, n = 12) { const s = String(v ?? ""); return s.length > n ? s.slice(0, n) + "…" : s; }
  function timeStr(ts) { if (!ts) return "—"; const d = new Date(ts); return isNaN(d) ? ts : d.toLocaleString(); }
  function pct(v) { return Math.round((Number(v) || 0) * 100) + "%"; }

  function toast(msg, type = "ok") {
    let box = $(".toast"); if (!box) { box = document.createElement("div"); box.className = "toast"; document.body.appendChild(box); }
    const el = document.createElement("div"); el.className = "toast-item " + (type === "ok" ? "" : type); el.textContent = msg;
    box.appendChild(el); setTimeout(() => el.remove(), 4500);
  }

  async function api(method, path, body) {
    const opts = { method, headers: {} };
    if (state.token) opts.headers["Authorization"] = "Bearer " + state.token;
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    const res = await fetch(path, opts);
    let data = null; try { data = await res.json(); } catch (e) { /* no body */ }
    if (res.status === 401 && state.token) { clearSession(); renderAuth("Session expired — sign in again."); }
    if (!res.ok) {
      const err = new Error((data && data.error && data.error.message) || ("Request failed (" + res.status + ")"));
      err.code = data && data.error && data.error.code; err.status = res.status; err.data = data; throw err;
    }
    return data;
  }

  function clearSession() { state.token = null; state.me = null; localStorage.removeItem("ap_token"); }

  // ------------------------------------------------------------------ auth screen
  function renderAuth(notice) {
    document.title = "Sign in — AgentPassport";
    app().innerHTML = `
      <div class="auth-wrap">
        <div class="auth-hero">
          <div class="brand" style="padding-left:0"><div class="brand-mark">A</div><div><div class="brand-name">AgentPassport</div><div class="brand-sub">Agent Trust Infrastructure</div></div></div>
          <h1>Identity, authority and evidence for autonomous agents.</h1>
          <p>Every agent action is authenticated with Ed25519, checked against signed capabilities and versioned policy, enforced at a fail-closed gateway, and recorded in a hash-chained evidence ledger.</p>
          <ul>
            <li>Cryptographic agent identity with rotation, revocation and trust epochs</li>
            <li>Delegable, attenuable capability tokens with explicit deny semantics</li>
            <li>Multidimensional, capability-conditioned trust — never a single opaque score</li>
            <li>Signed execution receipts anyone can verify</li>
          </ul>
        </div>
        <div class="auth-panel"><div class="auth-card">
          <div class="tabs"><button class="tab active" id="tab-login">Sign in</button><button class="tab" id="tab-register">Create organisation</button></div>
          ${notice ? `<div class="toast-item error" style="margin-bottom:12px">${esc(notice)}</div>` : ""}
          <form id="login-form" class="stack">
            <div class="field"><label>Work email</label><input name="email" type="email" required autocomplete="username"></div>
            <div class="field"><label>Password</label><input name="password" type="password" required autocomplete="current-password"></div>
            <button class="btn primary" type="submit">Sign in</button>
          </form>
          <form id="register-form" class="stack hidden">
            <div class="field"><label>Organisation name</label><input name="org_name" required placeholder="Acme Robotics"></div>
            <div class="field"><label>Your name</label><input name="name" required></div>
            <div class="field"><label>Work email</label><input name="email" type="email" required></div>
            <div class="field"><label>Password (min 10 chars)</label><input name="password" type="password" minlength="10" required></div>
            <button class="btn primary" type="submit">Create organisation</button>
          </form>
          <p class="small muted" style="margin-top:14px">Dashboard demo uses live tenant data only — no synthetic records are mixed into your organisation.</p>
        </div></div>
      </div>`;
    $("#tab-login").onclick = () => { $("#tab-login").classList.add("active"); $("#tab-register").classList.remove("active"); $("#login-form").classList.remove("hidden"); $("#register-form").classList.add("hidden"); };
    $("#tab-register").onclick = () => { $("#tab-register").classList.add("active"); $("#tab-login").classList.remove("active"); $("#register-form").classList.remove("hidden"); $("#login-form").classList.add("hidden"); };
    $("#login-form").onsubmit = async (e) => {
      e.preventDefault(); const f = new FormData(e.target);
      try { const r = await api("POST", "/api/v1/auth/login", { email: f.get("email"), password: f.get("password") }); state.token = r.session_token; localStorage.setItem("ap_token", r.session_token); await boot(); }
      catch (err) { toast(err.message, "error"); }
    };
    $("#register-form").onsubmit = async (e) => {
      e.preventDefault(); const f = new FormData(e.target);
      try { const r = await api("POST", "/api/v1/auth/register", { org_name: f.get("org_name"), name: f.get("name"), email: f.get("email"), password: f.get("password") }); state.token = r.session_token; localStorage.setItem("ap_token", r.session_token); toast("Organisation created"); await boot(); }
      catch (err) { toast(err.message, "error"); }
    };
  }

  // ------------------------------------------------------------------ shell
  const NAV = [
    { group: "Monitor" },
    { id: "overview", label: "Overview", title: "Overview" },
    { id: "agents", label: "Agents", title: "Agent inventory" },
    { id: "approvals", label: "Approvals", title: "Approval queue", badge: "pending", countKey: "pending_approvals" },
    { id: "incidents", label: "Incidents", title: "Security incidents" },
    { group: "Authorize" },
    { id: "policies", label: "Policies", title: "Policy management" },
    { id: "simulator", label: "Policy simulator", title: "Policy simulator" },
    { id: "tools", label: "Tools", title: "Protected tools" },
    { group: "Evidence" },
    { id: "evidence", label: "Evidence ledger", title: "Evidence ledger" },
    { id: "decisions", label: "Decisions", title: "Decision history" },
    { id: "federation", label: "Federation", title: "Federated trust" },
    { group: "Administration" },
    { id: "access", label: "Users & API keys", title: "Users and API keys" },
    { id: "billing", label: "Usage & billing", title: "Usage and billing" },
    { id: "audit", label: "Audit log", title: "Audit log" },
    { id: "settings", label: "Settings", title: "Organisation settings" },
  ];

  function shell(active, title, contentHtml) {
    const org = state.me.org || {}; const counts = (state.summary && state.summary.counts) || {};
    app().innerHTML = `
      <div class="shell">
        <aside class="sidebar" id="sidebar">
          <div class="brand"><div class="brand-mark">A</div><div><div class="brand-name">AgentPassport</div><div class="brand-sub">Console</div></div></div>
          ${NAV.map(n => n.group ? `<div class="nav-group">${esc(n.group)}</div>` :
            `<a class="nav-item ${n.id === active ? "active" : ""}" href="#/${n.id}"><span class="dot"></span>${esc(n.label)}${n.countKey && counts[n.countKey] ? `<span class="nav-count">${counts[n.countKey]}</span>` : ""}</a>`).join("")}
          <div class="sidebar-foot">
            <div class="small muted">${esc(org.name || "")}</div>
            <div class="small muted">${esc(state.me.actor.email || state.me.actor.id)} · <span class="badge neutral">${esc(state.me.role)}</span></div>
            <button class="btn ghost sm" id="logout-btn" style="margin-top:8px">Sign out</button>
          </div>
        </aside>
        <div class="main">
          <header class="topbar">
            <button class="btn ghost sm menu-btn" id="menu-btn">☰</button>
            <div class="topbar-title">${esc(title)}</div>
            <div class="topbar-right">
              <span class="badge ${state.summary && state.summary.ledger && state.summary.ledger.valid ? "ok" : "warn"} dot">Ledger ${state.summary && state.summary.ledger && state.summary.ledger.valid ? "verified" : "unverified"}</span>
              <a class="btn ghost sm" href="/" target="_blank" rel="noopener">Website ↗</a>
            </div>
          </header>
          <main class="content" id="content">${contentHtml}</main>
        </div>
      </div>`;
    $("#logout-btn").onclick = async () => { try { await api("POST", "/api/v1/auth/logout"); } catch (e) { /* ignore */ } clearSession(); renderAuth(); };
    const mb = $("#menu-btn"); if (mb) mb.onclick = () => $("#sidebar").classList.toggle("open");
  }

  function badge(text, cls) { return `<span class="badge ${esc(cls || String(text))}">${esc(text)}</span>`; }

  function modal(title, bodyHtml, onMount) {
    const back = document.createElement("div"); back.className = "modal-back";
    back.innerHTML = `<div class="modal"><div class="card-title"><h2>${esc(title)}</h2><button class="btn ghost sm" data-close>✕</button></div><div id="modal-body">${bodyHtml}</div></div>`;
    document.body.appendChild(back);
    back.querySelector("[data-close]").onclick = () => back.remove();
    back.onclick = (e) => { if (e.target === back) back.remove(); };
    if (onMount) onMount(back);
    return back;
  }

  async function downloadJson(path, filename) {
    const res = await fetch(path, { headers: { Authorization: "Bearer " + state.token } });
    if (!res.ok) { toast("Export failed", "error"); return; }
    const blob = new Blob([await res.text()], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = filename; a.click(); URL.revokeObjectURL(a.href);
  }

  async function withBusy(btn, fn) {
    const old = btn ? btn.textContent : null; if (btn) { btn.disabled = true; btn.textContent = "Working…"; }
    try { await fn(); } catch (err) { toast(err.message + (err.code ? " (" + err.code + ")" : ""), "error"); }
    finally { if (btn) { btn.disabled = false; btn.textContent = old; } }
  }

  // ------------------------------------------------------------------ views

  async function renderOverview() {
    const s = await api("GET", "/api/v1/dashboard/summary"); state.summary = s;
    const c = s.counts; const breakdown = s.decisions_24h || {};
    const maxB = Math.max(1, ...Object.values(breakdown));
    const agents = (s.agents || []);
    const html = `
      <div class="grid cols-4 section">
        <div class="card stat accent"><div class="stat-label">Active agents</div><div class="stat-value">${c.agents_active}</div><div class="stat-sub">${c.agents_total} registered · ${c.agents_revoked} revoked</div></div>
        <div class="card stat"><div class="stat-label">Decisions (24h)</div><div class="stat-value">${c.decisions_24h}</div><div class="stat-sub">${Object.entries(breakdown).map(([k, v]) => k + " " + v).join(" · ") || "no decisions yet"}</div></div>
        <div class="card stat"><div class="stat-label">Protected executions (24h)</div><div class="stat-value">${c.executions_24h}</div><div class="stat-sub">${c.executions_failed_24h} failed</div></div>
        <div class="card stat ${c.pending_approvals ? "warn" : ""}"><div class="stat-label">Pending approvals</div><div class="stat-value">${c.pending_approvals}</div><div class="stat-sub">${c.open_incidents} open incidents</div></div>
      </div>
      <div class="grid cols-2-1 section">
        <div class="card">
          <div class="card-title"><h2>Recent decisions</h2><a class="small" href="#/decisions">View all →</a></div>
          ${s.recent_decisions.length ? `<table><thead><tr><th>Time</th><th>Agent</th><th>Action</th><th>Decision</th><th>Enforcement</th></tr></thead><tbody>
            ${s.recent_decisions.map(d => `<tr><td class="small muted">${esc(timeStr(d.created_at))}</td><td class="mono">${esc(short(d.agent_id, 14))}</td><td>${esc(d.action)}<div class="small muted">${esc(d.resource)}</div></td><td>${badge(d.decision)}</td><td class="small">${esc(d.enforcement_status)}</td></tr>`).join("")}
          </tbody></table>` : `<div class="empty">No decisions yet. Register an agent, issue a capability and call the gateway to see decisions here.</div>`}
        </div>
        <div class="card">
          <div class="card-title"><h2>Evidence ledger</h2><a class="small" href="#/evidence">Open ledger →</a></div>
          <div class="row" style="margin-bottom:10px">${s.ledger.valid ? badge("Chain valid", "ok") : badge("Chain invalid", "deny")}<span class="small muted">${s.ledger.records} records</span></div>
          <div class="stack">
            ${s.recent_evidence.slice(0, 8).map(e => `<div class="row spread"><div><div class="small">${esc(e.type)}</div><div class="hash">#${e.seq} · ${esc(short(e.record_hash, 18))}</div></div>${badge(e.evidence_class, "neutral")}</div>`).join("") || `<div class="empty">No evidence yet</div>`}
          </div>
        </div>
      </div>
      <div class="grid cols-2-1 section">
        <div class="card">
          <div class="card-title"><h2>Agents</h2><a class="small" href="#/agents">Inventory →</a></div>
          ${agents.length ? `<table><thead><tr><th>Agent</th><th>Status</th><th>Trust</th><th>Epoch</th><th>Capabilities</th></tr></thead><tbody>
            ${agents.slice(0, 8).map(a => `<tr><td><a href="#/agent/${esc(a.id)}">${esc(a.name)}</a><div class="small muted">${esc(a.framework || a.model || a.id)}</div></td><td>${badge(a.status)}</td><td style="min-width:110px"><div class="bar"><span style="width:${Math.round((a.trust_overall.value || 0) * 100)}%"></span></div><span class="small muted">${pct(a.trust_overall.value)} · conf ${pct(a.trust_overall.confidence)}</span></td><td>${badge((a.epoch && a.epoch.status) || "—", a.epoch && a.epoch.status === "active" ? "ok" : "warn")}</td><td>${a.active_capabilities}</td></tr>`).join("")}
          </tbody></table>` : `<div class="empty">No agents registered yet. Go to <a href="#/agents">Agents</a> to register your first agent.</div>`}
        </div>
        <div class="card">
          <div class="card-title"><h2>Trust calibration</h2></div>
          ${s.calibration.n ? `<div class="kv"><dt>Resolved predictions</dt><dd>${s.calibration.n}</dd><dt>Brier score</dt><dd>${s.calibration.brier_score}</dd><dt>ECE</dt><dd>${s.calibration.ece}</dd><dt>Mean confidence</dt><dd>${s.calibration.mean_confidence}</dd></div>` : `<div class="empty">No resolved predictions yet — calibration metrics appear after gateway executions.</div>`}
          <p class="small muted" style="margin-top:10px">Trust is evidence-weighted and capability-conditioned. It never overrides an explicit policy DENY.</p>
        </div>
      </div>`;
    shell("overview", "Overview", html);
  }

  // ------------------------------------------------------------------ agents
  async function renderAgents() {
    const { agents } = await api("GET", "/api/v1/agents");
    const html = `
      <div class="row spread section">
        <div><h1>Agent inventory</h1><p class="muted">Cryptographic identities managed by this organisation.</p></div>
        <button class="btn primary" id="new-agent-btn">Register agent</button>
      </div>
      ${agents.length ? `<div class="card"><table><thead><tr><th>Name</th><th>Status</th><th>Model / framework</th><th>Epoch</th><th>Capabilities</th><th>Created</th></tr></thead><tbody>
        ${agents.map(a => `<tr><td><a href="#/agent/${esc(a.id)}"><strong>${esc(a.name)}</strong></a><div class="mono muted small">${esc(a.id)}</div></td><td>${badge(a.status)}</td><td>${esc(a.model || "—")}<div class="small muted">${esc(a.framework || "")}</div></td><td>${a.epoch ? badge(a.epoch.status, a.epoch.status === "active" ? "ok" : "warn") + ` <span class="small muted">#${a.epoch.epoch}</span>` : "—"}</td><td>${a.active_capabilities}</td><td class="small muted">${esc(timeStr(a.created_at))}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No agents yet. Register an agent to get an Ed25519 identity, keys and an identity document signed by your organisation's issuer.</div>`}`;
    shell("agents", "Agent inventory", html);
    $("#new-agent-btn").onclick = openRegisterAgent;
  }

  function openRegisterAgent() {
    modal("Register agent", `
      <form id="agent-form" class="stack">
        <div class="form-row">
          <div class="field"><label>Name</label><input name="name" required placeholder="Procurement Agent"></div>
          <div class="field"><label>Framework</label><input name="framework" placeholder="langgraph / crewai / mcp"></div>
        </div>
        <div class="form-row">
          <div class="field"><label>Model</label><input name="model" placeholder="gpt-6"></div>
          <div class="field"><label>Model version</label><input name="model_version" placeholder="2027-01"></div>
        </div>
        <div class="field"><label>Description</label><input name="description" placeholder="What this agent does"></div>
        <div class="field"><label>Public key (optional — base64url Ed25519; generated server-side if blank)</label><input name="public_key" placeholder="leave blank to generate a keypair"></div>
        <button class="btn primary" type="submit">Register agent</button>
      </form>`, (back) => {
      back.querySelector("#agent-form").onsubmit = async (e) => {
        e.preventDefault(); const f = new FormData(e.target); const body = {};
        for (const [k, v] of f.entries()) if (String(v).trim() !== "") body[k] = String(v).trim();
        try {
          const r = await api("POST", "/api/v1/agents", body);
          back.remove();
          const c = r.credentials;
          modal("Agent registered — store these credentials now", `
            <p>The private key is shown <strong>once</strong> and is never stored by the platform.</p>
            <pre class="code" id="cred-json">${esc(JSON.stringify(c, null, 2))}</pre>
            <div class="row" style="margin-top:12px"><button class="btn" id="copy-cred">Copy credentials</button><a class="btn primary" href="#/agent/${esc(r.agent.id)}" onclick="document.querySelector('.modal-back').remove()">Open agent</a></div>`,
            (m) => { m.querySelector("#copy-cred").onclick = () => { navigator.clipboard.writeText(JSON.stringify(c, null, 2)); toast("Credentials copied"); }; });
          render();
        } catch (err) { toast(err.message + (err.code ? " — " + err.code : ""), "error"); }
      };
    });
  }

  async function renderAgentDetail(agentId) {
    const [a, trust, epochs, events] = await Promise.all([
      api("GET", `/api/v1/agents/${agentId}`),
      api("GET", `/api/v1/agents/${agentId}/trust`),
      api("GET", `/api/v1/agents/${agentId}/epochs`),
      api("GET", `/api/v1/agents/${agentId}/events`),
    ]);
    const dims = trust.dimensions || {};
    const dimHtml = Object.entries(dims).map(([name, d]) => `
      <div class="dim" title="${esc(d.meaning)}
Methodology: ${esc(d.methodology)}">
        <span>${esc(name.replace(/_/g, " "))}</span>
        <div class="bar ${d.value < 0.4 ? "danger" : d.value < 0.7 ? "warn" : ""}"><span style="width:${Math.round(d.value * 100)}%"></span></div>
        <span class="mono">${d.value.toFixed(2)}</span>
      </div>`).join("");
    const html = `
      <div class="row spread section">
        <div><div class="small muted"><a href="#/agents">← Agents</a></div><h1>${esc(a.name)} ${badge(a.status)}</h1><div class="mono muted small">${esc(a.id)}</div></div>
        <div class="row">
          <button class="btn sm" id="rotate-key">Rotate key</button>
          <button class="btn sm" id="reverify-btn">Reverify epoch</button>
          ${a.status === "ACTIVE" ? `<button class="btn sm danger" id="suspend-btn">Suspend</button>` : ""}
          ${a.status === "SUSPENDED" ? `<button class="btn sm" id="activate-btn">Activate</button>` : ""}
          ${["ACTIVE", "SUSPENDED", "PENDING"].includes(a.status) ? `<button class="btn sm danger" id="revoke-btn">Revoke</button>` : ""}
        </div>
      </div>
      <div class="grid cols-2-1 section">
        <div class="card">
          <div class="card-title"><h2>Identity</h2>${a.epoch ? badge(a.epoch.status, a.epoch.status === "active" ? "ok" : "warn") + `<span class="small muted">epoch #${a.epoch.epoch}</span>` : ""}</div>
          <div class="kv">
            <dt>Issuer</dt><dd>${esc(a.issuer ? a.issuer.name : "—")} <span class="mono muted">${esc(a.issuer_id)}</span></dd>
            <dt>Model</dt><dd>${esc(a.model || "—")} ${esc(a.model_version || "")}</dd>
            <dt>Framework</dt><dd>${esc(a.framework || "—")}</dd>
            <dt>Runtime</dt><dd>${esc(a.runtime_env || "—")}</dd>
            <dt>Owner user</dt><dd>${esc(a.owner_user_id || "—")}</dd>
            <dt>Created</dt><dd>${esc(timeStr(a.created_at))}</dd>
            <dt>Activated</dt><dd>${esc(timeStr(a.activated_at))}</dd>
            ${a.revoked_at ? `<dt>Revoked</dt><dd>${esc(timeStr(a.revoked_at))} — ${esc(a.revoked_reason || "")}</dd>` : ""}
          </div>
          <h3 style="margin-top:16px">Keys</h3>
          <table><thead><tr><th>Key</th><th>Fingerprint</th><th>Status</th><th>Created</th></tr></thead><tbody>
            ${a.keys.map(k => `<tr><td class="mono">${esc(k.key_id)}</td><td class="mono small">${esc(k.fingerprint)}</td><td>${badge(k.status, k.status === "active" ? "ok" : "neutral")}</td><td class="small muted">${esc(timeStr(k.created_at))}</td></tr>`).join("")}
          </tbody></table>
          <h3 style="margin-top:16px">Signed identity document</h3>
          <pre class="code">${esc(JSON.stringify(a.identity_document, null, 2))}</pre>
        </div>
        <div class="card">
          <div class="card-title"><h2>Trust</h2><span class="small muted">overall ${pct(trust.overall.value)} · conf ${pct(trust.overall.confidence)}</span></div>
          ${dimHtml}
          <p class="small muted" style="margin-top:10px">${esc(trust.note)}</p>
        </div>
      </div>
      <div class="grid cols-2 section">
        <div class="card">
          <div class="card-title"><h2>Trust epochs</h2></div>
          <table><thead><tr><th>#</th><th>Trigger</th><th>Status</th><th>Continuity</th><th>Opened</th></tr></thead><tbody>
            ${epochs.epochs.map(e => `<tr><td>${e.epoch}</td><td>${esc(e.trigger_type)}</td><td>${badge(e.status, e.status === "active" ? "ok" : e.status === "superseded" ? "neutral" : "warn")}</td><td>${esc(e.continuity)}</td><td class="small muted">${esc(timeStr(e.created_at))}</td></tr>`).join("")}
          </tbody></table>
          <h3 style="margin-top:14px">Identity events</h3>
          <div class="stack small">
            ${events.events.slice(0, 10).map(ev => `<div class="row spread"><span>${esc(ev.type)}</span><span class="muted">${esc(timeStr(ev.created_at))}</span></div>`).join("") || `<span class="muted">No events</span>`}
          </div>
        </div>
        <div class="card">
          <div class="card-title"><h2>Capabilities & delegations</h2></div>
          <div id="cap-list" class="stack"><span class="muted small">Loading…</span></div>
          <div style="margin-top:14px"><button class="btn sm primary" id="issue-cap-btn">Issue capability</button></div>
        </div>
      </div>`;
    shell("agents", a.name, html);

    api("GET", `/api/v1/capabilities?subject_agent_id=${encodeURIComponent(agentId)}`).then(({ capabilities }) => {
      const el = $("#cap-list"); if (!el) return;
      el.innerHTML = capabilities.length ? capabilities.map(c => `
        <div class="card" style="padding:10px;background:var(--bg-elev)">
          <div class="row spread"><span class="mono small">${esc(c.id)}</span>${badge(c.status, c.status === "active" ? "ok" : c.status === "revoked" ? "deny" : "neutral")}</div>
          <div class="small" style="margin-top:4px">${esc(c.actions.join(", "))}</div>
          <div class="small muted">${esc(c.resources.join(", "))}</div>
          <div class="small muted">depth ${c.delegation_depth}/${c.max_depth} · expires ${esc(timeStr(c.expires_at))}${c.constraints && c.constraints.max_amount ? " · max " + esc(c.constraints.max_amount) + " " + esc(c.constraints.currency || "") : ""}</div>
          ${c.status === "active" ? `<button class="btn sm danger revoke-cap" data-id="${esc(c.id)}" style="margin-top:6px">Revoke</button>` : ""}
        </div>`).join("") : `<span class="muted small">No capabilities. Issue one to let this agent call the gateway.</span>`;
      el.querySelectorAll(".revoke-cap").forEach(b => b.onclick = () => withBusy(b, async () => { await api("POST", `/api/v1/capabilities/${b.dataset.id}/revoke`, { reason: "revoked from console" }); toast("Capability revoked"); render(); }));
    }).catch(() => {});

    $("#rotate-key").onclick = (e) => withBusy(e.target, async () => {
      const r = await api("POST", `/api/v1/agents/${agentId}/rotate-key`);
      modal("Key rotated — store the new credentials", `<p>Rotation opened a new trust epoch. The agent must be reverified before it can execute again.</p><pre class="code">${esc(JSON.stringify(r.credentials, null, 2))}</pre>`);
      render();
    });
    $("#reverify-btn").onclick = (e) => withBusy(e.target, async () => { await api("POST", `/api/v1/agents/${agentId}/reverify`, { continuity: "full", note: "reverified from console" }); toast("Epoch reverified"); render(); });
    const on = (id, fn) => { const el = $(id); if (el) el.onclick = fn; };
    on("#suspend-btn", (e) => withBusy(e.target, async () => { await api("POST", `/api/v1/agents/${agentId}/suspend`, { reason: "suspended from console" }); toast("Agent suspended"); render(); }));
    on("#activate-btn", (e) => withBusy(e.target, async () => { await api("POST", `/api/v1/agents/${agentId}/activate`); toast("Agent activated"); render(); }));
    on("#revoke-btn", (e) => {
      if (!confirm("Revoke this agent? All its capabilities are revoked immediately and cannot be restored.")) return;
      withBusy(e.target, async () => { await api("POST", `/api/v1/agents/${agentId}/revoke`, { reason: "revoked from console" }); toast("Agent revoked"); render(); });
    });
    $("#issue-cap-btn").onclick = () => openIssueCapability(agentId);
  }

  function openIssueCapability(agentId) {
    modal("Issue root capability", `
      <p class="small muted">Signed by your organisation's identity authority. Grants scope to one agent; constrain it tightly.</p>
      <form id="cap-form" class="stack">
        <div class="form-row">
          <div class="field"><label>Actions (comma separated)</label><input name="actions" required value="payments.charge"></div>
          <div class="field"><label>Resources (comma separated)</label><input name="resources" required value="tool:payments.charge"></div>
        </div>
        <div class="form-row">
          <div class="field"><label>Max amount</label><input name="max_amount" placeholder="500.00"></div>
          <div class="field"><label>Currency</label><input name="currency" placeholder="USD"></div>
          <div class="field"><label>Environments</label><input name="environments" placeholder="production"></div>
        </div>
        <div class="form-row">
          <div class="field"><label>Expires in (seconds)</label><input name="expires_in_seconds" type="number" value="3600"></div>
          <div class="field"><label>Max delegation depth</label><input name="max_depth" type="number" value="0" min="0" max="5"></div>
        </div>
        <label style="display:flex;gap:8px;align-items:center"><input type="checkbox" name="requires_approval" style="width:auto"> Require human approval for every action</label>
        <button class="btn primary" type="submit">Issue capability</button>
      </form>`, (back) => {
      back.querySelector("#cap-form").onsubmit = async (e) => {
        e.preventDefault(); const f = new FormData(e.target);
        const constraints = { requires_approval: !!f.get("requires_approval") };
        if (String(f.get("max_amount")).trim()) constraints.max_amount = String(f.get("max_amount")).trim();
        if (String(f.get("currency")).trim()) constraints.currency = String(f.get("currency")).trim();
        if (String(f.get("environments")).trim()) constraints.environments = String(f.get("environments")).split(",").map(s => s.trim()).filter(Boolean);
        try {
          await api("POST", "/api/v1/capabilities", {
            subject_agent_id: agentId, actions: String(f.get("actions")).split(",").map(s => s.trim()).filter(Boolean),
            resources: String(f.get("resources")).split(",").map(s => s.trim()).filter(Boolean), constraints,
            expires_in_seconds: Number(f.get("expires_in_seconds")) || 3600, max_depth: Number(f.get("max_depth")) || 0,
          });
          back.remove(); toast("Capability issued"); render();
        } catch (err) { toast(err.message, "error"); }
      };
    });
  }

  // ------------------------------------------------------------------ policies
  const EFFECTS = ["ALLOW", "DENY", "HUMAN_APPROVAL", "REVERIFY"];
  async function renderPolicies() {
    const { policies } = await api("GET", "/api/v1/policies");
    const html = `
      <div class="row spread section"><div><h1>Policies</h1><p class="muted">Versioned organisation policies. Explicit DENY always wins; unmatched requests fail closed (UNKNOWN).</p></div>
      <button class="btn primary" id="new-policy-btn">New policy</button></div>
      ${policies.length ? `<div class="card"><table><thead><tr><th>Name</th><th>Effect</th><th>Priority</th><th>Active version</th><th>Versions</th><th>Scope</th><th></th></tr></thead><tbody>
        ${policies.map(p => `<tr><td><strong>${esc(p.name)}</strong><div class="mono small muted">${esc(p.id)}</div></td><td>${p.is_active ? badge(p.effect) : badge("disabled", "neutral")}</td><td>${p.priority ?? "—"}</td><td>${p.active_version ? "v" + p.active_version : "—"}</td><td>${p.version_count}</td><td class="small muted">${esc(((p.definition.actions || ["*"]).join(", ")))} → ${esc(((p.definition.resources || ["*"]).join(", ")))}</td>
        <td><button class="btn sm ghost view-policy" data-id="${esc(p.id)}">Details</button> ${p.is_active ? `<button class="btn sm danger disable-policy" data-id="${esc(p.id)}">Disable</button>` : ""}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No policies yet. Create a policy to authorize agent actions; without one every gateway request returns UNKNOWN and is denied.</div>`}`;
    shell("policies", "Policy management", html);
    $("#new-policy-btn").onclick = openPolicyEditor;
    document.querySelectorAll(".view-policy").forEach(b => b.onclick = async () => {
      const d = await api("GET", `/api/v1/policies/${b.dataset.id}`);
      modal(`Policy: ${d.name}`, `<div class="stack">
        ${d.versions.map(v => `<div class="card" style="padding:12px"><div class="row spread"><strong>v${v.version}</strong><span>${badge(v.effect)} ${v.active ? badge("active", "ok") : ""}</span></div><pre class="code" style="margin-top:8px">${esc(JSON.stringify(v.definition, null, 2))}</pre>${v.active ? "" : `<button class="btn sm activate-ver" data-id="${d.id}" data-ver="${v.version}" style="margin-top:8px">Activate v${v.version}</button>`}</div>`).join("")}
      </div>`, (m) => {
        m.querySelectorAll(".activate-ver").forEach(btn => btn.onclick = () => withBusy(btn, async () => { await api("POST", `/api/v1/policies/${btn.dataset.id}/activate/${btn.dataset.ver}`); toast("Version activated"); m.remove(); render(); }));
      });
    });
    document.querySelectorAll(".disable-policy").forEach(b => b.onclick = () => withBusy(b, async () => { await api("POST", `/api/v1/policies/${b.dataset.id}/disable`); toast("Policy disabled"); render(); }));
  }

  function openPolicyEditor() {
    const sample = {
      effect: "ALLOW", priority: 100, actions: ["payments.*"], resources: ["tool:payments.*"],
      conditions: { environments: ["production"], amount_lt: "1000" }, reason_code: "POLICY_ALLOW_PAYMENTS",
    };
    modal("New policy", `
      <form id="pol-form" class="stack">
        <div class="field"><label>Policy name</label><input name="name" required placeholder="allow-small-payments"></div>
        <div class="field"><label>Definition (JSON)</label><textarea name="definition" rows="14">${esc(JSON.stringify(sample, null, 2))}</textarea></div>
        <p class="small muted">Conditions: environments[], amount_gte, amount_lt, purposes[], trust{dimension:min}, delegation_depth_gte, agent_labels[], requires_delegation.</p>
        <button class="btn primary" type="submit">Create policy</button>
      </form>`, (back) => {
      back.querySelector("#pol-form").onsubmit = async (e) => {
        e.preventDefault(); const f = new FormData(e.target);
        let def; try { def = JSON.parse(f.get("definition")); } catch (err) { toast("Definition is not valid JSON", "error"); return; }
        try { await api("POST", "/api/v1/policies", { name: f.get("name"), definition: def }); back.remove(); toast("Policy created"); render(); }
        catch (err) { toast(err.message, "error"); }
      };
    });
  }

  // ------------------------------------------------------------------ simulator
  async function renderSimulator() {
    const { agents } = await api("GET", "/api/v1/agents");
    const html = `
      <div class="section"><h1>Policy simulator</h1><p class="muted">Evaluate a hypothetical agent action against live capabilities, policies, trust and risk — without executing anything.</p></div>
      <div class="grid cols-2-1">
        <div class="card">
          <form id="sim-form" class="stack">
            <div class="form-row">
              <div class="field"><label>Agent</label><select name="agent_id" required>${agents.map(a => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.status)})</option>`).join("")}</select></div>
              <div class="field"><label>Action</label><input name="action" value="payments.charge" required></div>
            </div>
            <div class="form-row">
              <div class="field"><label>Resource</label><input name="resource" value="tool:payments.charge" required></div>
              <div class="field"><label>Environment</label><input name="environment" value="production"></div>
            </div>
            <div class="form-row">
              <div class="field"><label>Amount</label><input name="amount" value="42.00"></div>
              <div class="field"><label>Currency</label><input name="currency" value="USD"></div>
              <div class="field"><label>Purpose</label><input name="purpose" value="invoice"></div>
            </div>
            <button class="btn primary" type="submit" ${agents.length ? "" : "disabled"}>Simulate decision</button>
          </form>
        </div>
        <div class="card"><div class="card-title"><h2>Simulation result</h2></div><div id="sim-result"><div class="empty">Run a simulation to see the decision, authority chain, trust snapshot, risk signals and explanation.</div></div></div>
      </div>`;
    shell("simulator", "Policy simulator", html);
    if (!agents.length) return;
    $("#sim-form").onsubmit = (e) => {
      e.preventDefault(); const f = new FormData(e.target);
      const body = { agent_id: f.get("agent_id"), action: f.get("action"), resource: f.get("resource") };
      ["environment", "amount", "currency", "purpose"].forEach(k => { const v = String(f.get(k)).trim(); if (v) body[k] = v; });
      withBusy(e.submitter, async () => {
        const r = await api("POST", "/api/v1/policies/simulate", body);
        const d = r.decision;
        $("#sim-result").innerHTML = `
          <div class="row" style="margin-bottom:10px">${badge(d.decision)} <span class="badge simulated">simulated — nothing executed</span></div>
          <div class="small muted" style="margin-bottom:8px">${esc(d.reason_codes.join(", "))}</div>
          <pre class="code" style="margin-bottom:10px">${esc(d.explanation)}</pre>
          <div class="kv">
            <dt>Policy version</dt><dd>${esc(d.policy_version || "—")}</dd>
            <dt>Trust overall</dt><dd>${pct(d.trust.overall.value)} (confidence ${pct(d.trust.overall.confidence)})</dd>
            <dt>Risk</dt><dd>${d.risk.score} — ${d.risk.signals.map(s => esc(s.code)).join(", ") || "no signals"}</dd>
            <dt>Authority chain</dt><dd>${(d.authority_chain || []).map(c => `<div class="small">${esc(c.capability_id)} · depth ${c.delegation_depth}</div>`).join("") || "—"}</dd>
          </div>
          <h3 style="margin:12px 0 6px">Applicable policies</h3>
          ${(d.applicable_policies || []).map(p => `<div class="small">• ${esc(p.name)}@v${p.version} → ${badge(p.effect)} <span class="muted">${esc(p.reason_code)}</span></div>`).join("") || `<span class="small muted">none matched</span>`}`;
      });
    };
  }

  // ------------------------------------------------------------------ approvals
  async function renderApprovals() {
    const { approvals } = await api("GET", "/api/v1/approvals");
    const html = `
      <div class="section"><h1>Approval queue</h1><p class="muted">Actions that matched HUMAN_APPROVAL must be approved before the agent can execute them. An approval is bound to the exact request and is single-use.</p></div>
      ${approvals.length ? `<div class="card"><table><thead><tr><th>Requested</th><th>Agent</th><th>Action</th><th>Status</th><th>Expires</th><th></th></tr></thead><tbody>
        ${approvals.map(a => `<tr><td class="small muted">${esc(timeStr(a.requested_at))}</td><td class="mono small">${esc(short(a.agent_id, 16))}</td><td>${esc(a.action)}<div class="small muted">${esc(a.resource)}</div></td><td>${badge(a.status, a.status === "approved" ? "ok" : a.status === "pending" ? "warn" : a.status === "denied" ? "deny" : "neutral")}</td><td class="small muted">${esc(timeStr(a.expires_at))}</td>
        <td>${a.status === "pending" ? `<button class="btn sm primary approve" data-id="${esc(a.id)}">Approve</button> <button class="btn sm danger deny" data-id="${esc(a.id)}">Deny</button>` : `<span class="small muted">${esc(a.decided_by || "")}</span>`}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No approval requests.</div>`}`;
    shell("approvals", "Approval queue", html);
    document.querySelectorAll(".approve").forEach(b => b.onclick = () => withBusy(b, async () => { await api("POST", `/api/v1/approvals/${b.dataset.id}/decide`, { decision: "approved", reason: "approved from console" }); toast("Approved"); render(); }));
    document.querySelectorAll(".deny").forEach(b => b.onclick = () => withBusy(b, async () => { await api("POST", `/api/v1/approvals/${b.dataset.id}/decide`, { decision: "denied", reason: "denied from console" }); toast("Denied", "warn"); render(); }));
  }

  // ------------------------------------------------------------------ evidence
  async function renderEvidence() {
    const { records } = await api("GET", "/api/v1/evidence?limit=200");
    const html = `
      <div class="row spread section">
        <div><h1>Evidence ledger</h1><p class="muted">Append-only, hash-chained and signed. Each record links to its predecessor.</p></div>
        <div class="row"><button class="btn" id="verify-btn">Verify chain</button><button class="btn" id="export-btn">Export JSON</button></div>
      </div>
      <div id="verify-result" class="section"></div>
      <div class="card"><table><thead><tr><th>#</th><th>Type</th><th>Class</th><th>Subject</th><th>Time</th><th>Record hash</th></tr></thead><tbody>
        ${records.map(r => `<tr class="ev-row" data-id="${esc(r.record_id)}" style="cursor:pointer"><td class="mono">${r.seq}</td><td>${esc(r.type)}</td><td>${badge(r.evidence_class, r.evidence_class === "tool_confirmed" ? "ok" : r.evidence_class === "independently_verified" ? "violet" : r.evidence_class === "agent_reported" ? "warn" : "neutral")}</td><td class="mono small">${esc(short(r.subject, 16))}</td><td class="small muted">${esc(timeStr(r.occurred_at))}</td><td class="mono small">${esc(short(r.record_hash, 22))}</td></tr>`).join("")}
      </tbody></table></div>`;
    shell("evidence", "Evidence ledger", html);
    $("#verify-btn").onclick = (e) => withBusy(e.target, async () => {
      const v = await api("GET", "/api/v1/evidence/verify");
      $("#verify-result").innerHTML = `<div class="card" style="border-color:${v.valid ? "rgba(79,201,138,.4)" : "rgba(240,106,95,.5)"}">
        <div class="row">${v.valid ? badge("Chain valid", "ok") : badge("Chain INVALID", "deny")}<span class="small muted">${v.records} records · head ${esc(short(v.head, 24))}${v.valid ? "" : " · broken at #" + v.broken_at + " (" + esc(v.reason) + ")"}</span></div></div>`;
    });
    $("#export-btn").onclick = () => downloadJson("/api/v1/evidence/export", "agentpassport-evidence-export.json");
    document.querySelectorAll(".ev-row").forEach(row => row.onclick = async () => {
      const rec = await api("GET", `/api/v1/evidence/${row.dataset.id}`);
      modal(`Evidence #${rec.seq} — ${rec.type}`, `<div class="kv" style="margin-bottom:10px"><dt>Class</dt><dd>${badge(rec.evidence_class, "neutral")}</dd><dt>Occurred</dt><dd>${esc(timeStr(rec.occurred_at))}</dd><dt>Record hash</dt><dd class="mono small">${esc(rec.record_hash)}</dd><dt>Prev hash</dt><dd class="mono small">${esc(rec.prev_hash)}</dd></div><pre class="code">${esc(JSON.stringify(rec.payload, null, 2))}</pre>`);
    });
  }

  // ------------------------------------------------------------------ decisions
  async function renderDecisions() {
    const { decisions } = await api("GET", "/api/v1/decisions?limit=200");
    const html = `
      <div class="section"><h1>Decisions</h1><p class="muted">Every gateway evaluation with its reason codes, policy version, trust snapshot, risk and enforcement status.</p></div>
      ${decisions.length ? `<div class="card"><table><thead><tr><th>Time</th><th>Agent</th><th>Action / resource</th><th>Decision</th><th>Reasons</th><th>Enforcement</th></tr></thead><tbody>
        ${decisions.map(d => `<tr class="dec-row" data-id="${esc(d.id)}" style="cursor:pointer"><td class="small muted">${esc(timeStr(d.created_at))}</td><td class="mono small">${esc(short(d.agent_id, 14))}</td><td>${esc(d.action)}<div class="small muted">${esc(d.resource)}</div></td><td>${badge(d.decision)}</td><td class="small">${esc((d.reason_codes || []).join(", "))}</td><td class="small">${esc(d.enforcement_status)}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No decisions recorded yet.</div>`}`;
    shell("decisions", "Decision history", html);
    document.querySelectorAll(".dec-row").forEach(row => row.onclick = async () => {
      const d = await api("GET", `/api/v1/decisions/${row.dataset.id}`);
      modal(`Decision ${d.id}`, `<div class="row" style="margin-bottom:8px">${badge(d.decision)}<span class="small muted">${esc(timeStr(d.created_at))} · ${d.latency_ms} ms</span></div>
        <pre class="code" style="margin-bottom:10px">${esc(d.explanation)}</pre>
        <div class="kv"><dt>Policy version</dt><dd>${esc(d.policy_version || "—")}</dd><dt>Enforcement</dt><dd>${esc(d.enforcement_status)}</dd><dt>Risk</dt><dd>${d.risk.score} (${esc(d.risk.level)})</dd></div>
        <h3 style="margin:10px 0 6px">Raw</h3><pre class="code">${esc(JSON.stringify(d, null, 2))}</pre>`);
    });
  }

  // ------------------------------------------------------------------ incidents
  async function renderIncidents() {
    const { incidents } = await api("GET", "/api/v1/incidents");
    const html = `
      <div class="row spread section"><div><h1>Security incidents</h1><p class="muted">Track investigations and containment for compromised or misbehaving agents.</p></div><button class="btn primary" id="new-incident">Open incident</button></div>
      ${incidents.length ? `<div class="stack">${incidents.map(i => `<div class="card"><div class="row spread"><div><strong>${esc(i.title)}</strong> ${badge(i.severity, i.severity === "critical" || i.severity === "high" ? "deny" : i.severity === "medium" ? "warn" : "neutral")} ${badge(i.status, i.status === "resolved" ? "ok" : i.status === "contained" ? "info" : "warn")}<div class="small muted">${esc(i.id)} · opened ${esc(timeStr(i.created_at))}${i.agent_id ? " · agent " + esc(i.agent_id) : ""}</div></div>
        <div class="row">${["investigating", "contained", "resolved"].filter(s => s !== i.status).map(s => `<button class="btn sm set-status" data-id="${esc(i.id)}" data-status="${s}">${s}</button>`).join("")}</div></div>
        ${i.summary ? `<p class="small" style="margin-top:8px">${esc(i.summary)}</p>` : ""}
        <div class="small muted" style="margin-top:6px">${(i.timeline || []).map(t => `<div>${esc(timeStr(t.at))} — ${esc(t.entry)}</div>`).join("")}</div></div>`).join("")}</div>` : `<div class="empty">No incidents. Open one when an agent is suspected of compromise or misuse.</div>`}`;
    shell("incidents", "Security incidents", html);
    $("#new-incident").onclick = () => modal("Open incident", `<form id="inc-form" class="stack">
      <div class="field"><label>Title</label><input name="title" required></div>
      <div class="form-row"><div class="field"><label>Severity</label><select name="severity"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select></div>
      <div class="field"><label>Agent id (optional)</label><input name="agent_id"></div></div>
      <div class="field"><label>Summary</label><textarea name="summary" rows="4"></textarea></div>
      <button class="btn primary" type="submit">Open incident</button></form>`, (back) => {
      back.querySelector("#inc-form").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target); const body = { title: f.get("title"), severity: f.get("severity"), summary: f.get("summary") }; if (f.get("agent_id")) body.agent_id = f.get("agent_id");
        try { await api("POST", "/api/v1/incidents", body); back.remove(); toast("Incident opened"); render(); } catch (err) { toast(err.message, "error"); } };
    });
    document.querySelectorAll(".set-status").forEach(b => b.onclick = () => withBusy(b, async () => { await api("PATCH", `/api/v1/incidents/${b.dataset.id}`, { status: b.dataset.status, timeline_entry: "status set to " + b.dataset.status + " from console" }); render(); }));
  }

  // ------------------------------------------------------------------ federation
  async function renderFederation() {
    const data = await api("GET", "/api/v1/federation");
    const html = `
      <div class="section"><h1>Federated trust</h1><p class="muted">External issuers only influence decisions after you explicitly trust them, for named purposes. Unknown issuers are rejected, never scored.</p></div>
      <div class="grid cols-2-1">
        <div class="card"><div class="card-title"><h2>Trust relationships</h2></div>
          ${data.trust.length ? `<table><thead><tr><th>Issuer</th><th>Purpose</th><th>Status</th><th>Added</th><th></th></tr></thead><tbody>${data.trust.map(t => `<tr><td><strong>${esc(t.name)}</strong><div class="mono small muted">${esc(t.issuer_id)}</div></td><td>${esc(t.purpose)}</td><td>${badge(t.status, t.status === "trusted" ? "ok" : "neutral")}</td><td class="small muted">${esc(timeStr(t.created_at))}</td><td>${t.status === "trusted" ? `<button class="btn sm danger revoke-trust" data-id="${esc(t.id)}">Revoke</button>` : ""}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No external issuers trusted yet.</div>`}
        </div>
        <div class="card"><div class="card-title"><h2>Trust an external issuer</h2></div>
          <form id="trust-form" class="stack">
            <div class="field"><label>Issuer id</label><input name="issuer_id" required placeholder="isr_..."></div>
            <div class="field"><label>Display name</label><input name="name" required></div>
            <div class="field"><label>Issuer public key (Ed25519, base64url)</label><input name="issuer_public_key" required></div>
            <div class="field"><label>Purpose</label><select name="purpose"><option>agent_identity</option><option>evidence</option><option>delegation</option></select></div>
            <button class="btn primary" type="submit">Trust issuer</button>
          </form>
        </div>
      </div>
      <div class="card section"><div class="card-title"><h2>Verify a signed credential</h2></div>
        <div class="split"><div><textarea id="cred-token" placeholder="apcap.…"></textarea><button class="btn primary" id="verify-cred" style="margin-top:8px">Verify credential</button></div><div><pre class="code" id="cred-result">Result appears here.</pre></div></div>
      </div>`;
    shell("federation", "Federated trust", html);
    $("#trust-form").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target);
      try { await api("POST", "/api/v1/federation/trust", { issuer_id: f.get("issuer_id"), name: f.get("name"), issuer_public_key: f.get("issuer_public_key"), purpose: f.get("purpose") }); toast("Issuer trusted"); render(); } catch (err) { toast(err.message, "error"); } };
    document.querySelectorAll(".revoke-trust").forEach(b => b.onclick = () => withBusy(b, async () => { await api("POST", `/api/v1/federation/trust/${b.dataset.id}/revoke`); toast("Trust revoked"); render(); }));
    $("#verify-cred").onclick = (e) => withBusy(e.target, async () => { const r = await api("POST", "/api/v1/federation/verify-credential", { token: $("#cred-token").value.trim() }); $("#cred-result").textContent = JSON.stringify(r, null, 2); });
  }

  // ------------------------------------------------------------------ tools
  async function renderTools() {
    const { tools } = await api("GET", "/api/v1/tools");
    const html = `
      <div class="row spread section"><div><h1>Protected tools</h1><p class="muted">Tools the gateway can mediate. Builtin handlers are deterministic local simulations (labelled <code>simulated: true</code>); HTTP handlers call allowlisted HTTPS endpoints with SSRF protection.</p></div><button class="btn primary" id="new-tool">Register tool</button></div>
      ${tools.length ? `<div class="card"><table><thead><tr><th>Name</th><th>Handler</th><th>Risk</th><th>Status</th><th>Description</th></tr></thead><tbody>
        ${tools.map(t => `<tr><td class="mono">${esc(t.name)}</td><td>${badge(t.handler_type, t.handler_type === "http" ? "info" : "neutral")}</td><td>${badge(t.risk_level, t.risk_level === "high" ? "deny" : t.risk_level === "medium" ? "warn" : "ok")}</td><td>${badge(t.status, "ok")}</td><td class="small muted">${esc(t.description)}</td></tr>`).join("")}
      </tbody></table></div>` : `<div class="empty">No tools registered. Register <code>payments.charge</code> etc. so agents can request protected executions.</div>`}`;
    shell("tools", "Protected tools", html);
    $("#new-tool").onclick = () => modal("Register tool", `<form id="tool-form" class="stack">
      <div class="form-row"><div class="field"><label>Tool name</label><input name="name" required placeholder="payments.charge"></div>
      <div class="field"><label>Handler type</label><select name="handler_type"><option value="builtin">builtin (local simulation)</option><option value="http">http (allowlisted HTTPS)</option></select></div>
      <div class="field"><label>Risk level</label><select name="risk_level"><option>low</option><option selected>medium</option><option>high</option></select></div></div>
      <div class="field"><label>Description</label><input name="description"></div>
      <div class="field"><label>HTTP config (JSON, only for http handler)</label><textarea name="config" rows="5">{"url": "https://api.example.com/action", "allowed_hosts": ["api.example.com"]}</textarea></div>
      <button class="btn primary" type="submit">Register tool</button></form>`, (back) => {
      back.querySelector("#tool-form").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target);
        const body = { name: f.get("name"), handler_type: f.get("handler_type"), risk_level: f.get("risk_level"), description: f.get("description") };
        if (body.handler_type === "http") { try { body.config = JSON.parse(f.get("config")); } catch (err) { toast("Config is not valid JSON", "error"); return; } }
        try { await api("POST", "/api/v1/tools", body); back.remove(); toast("Tool registered"); render(); } catch (err) { toast(err.message, "error"); } };
    });
  }

  // ------------------------------------------------------------------ access
  async function renderAccess() {
    const [users, keys] = await Promise.all([api("GET", "/api/v1/users"), api("GET", "/api/v1/api-keys")]);
    const html = `
      <div class="section"><h1>Users & API keys</h1><p class="muted">Role-based access is enforced server-side. The last OWNER cannot be removed or demoted.</p></div>
      <div class="grid cols-2 section">
        <div class="card"><div class="card-title"><h2>Members</h2><button class="btn sm primary" id="add-user">Add member</button></div>
          <table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th></th></tr></thead><tbody>
          ${users.users.map(u => `<tr><td>${esc(u.name)}</td><td class="small muted">${esc(u.email)}</td><td>${badge(u.role, u.role === "OWNER" ? "violet" : "neutral")}</td><td><button class="btn sm ghost rm-user" data-id="${esc(u.id)}">Remove</button></td></tr>`).join("")}
          </tbody></table>
        </div>
        <div class="card"><div class="card-title"><h2>API keys</h2><button class="btn sm primary" id="add-key">Create key</button></div>
          <table><thead><tr><th>Name</th><th>Prefix</th><th>Role</th><th>Last used</th><th></th></tr></thead><tbody>
          ${keys.api_keys.map(k => `<tr><td>${esc(k.name)} ${k.revoked_at ? badge("revoked", "deny") : ""}</td><td class="mono small">${esc(k.prefix)}…</td><td>${badge(k.role, "neutral")}</td><td class="small muted">${esc(timeStr(k.last_used_at))}</td><td>${k.revoked_at ? "" : `<button class="btn sm danger rm-key" data-id="${esc(k.id)}">Revoke</button>`}</td></tr>`).join("")}
          </tbody></table>
        </div>
      </div>`;
    shell("access", "Users and API keys", html);
    $("#add-user").onclick = () => modal("Add member", `<form id="user-form" class="stack">
      <div class="field"><label>Name</label><input name="name" required></div>
      <div class="field"><label>Email</label><input name="email" type="email" required></div>
      <div class="field"><label>Temporary password (min 10 chars)</label><input name="password" type="password" minlength="10" required></div>
      <div class="field"><label>Role</label><select name="role"><option>VIEWER</option><option>AUDITOR</option><option selected>ANALYST</option><option>SECURITY_ENGINEER</option><option>ADMIN</option></select></div>
      <button class="btn primary" type="submit">Add member</button></form>`, (back) => {
      back.querySelector("#user-form").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target);
        try { await api("POST", "/api/v1/users", { name: f.get("name"), email: f.get("email"), password: f.get("password"), role: f.get("role") }); back.remove(); toast("Member added"); render(); } catch (err) { toast(err.message, "error"); } };
    });
    $("#add-key").onclick = () => modal("Create API key", `<form id="key-form" class="stack">
      <div class="field"><label>Name</label><input name="name" required></div>
      <div class="field"><label>Role</label><select name="role"><option selected>VIEWER</option><option>ANALYST</option><option>SECURITY_ENGINEER</option><option>ADMIN</option></select></div>
      <button class="btn primary" type="submit">Create key</button></form>`, (back) => {
      back.querySelector("#key-form").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target);
        try { const r = await api("POST", "/api/v1/api-keys", { name: f.get("name"), role: f.get("role") }); back.remove();
          modal("API key created — copy it now", `<p>This key is shown once.</p><pre class="code">${esc(r.key)}</pre>`); render(); } catch (err) { toast(err.message, "error"); } };
    });
    document.querySelectorAll(".rm-user").forEach(b => b.onclick = () => withBusy(b, async () => { await api("DELETE", `/api/v1/users/${b.dataset.id}`); toast("Member removed"); render(); }));
    document.querySelectorAll(".rm-key").forEach(b => b.onclick = () => withBusy(b, async () => { await api("DELETE", `/api/v1/api-keys/${b.dataset.id}`); toast("Key revoked"); render(); }));
  }

  // ------------------------------------------------------------------ billing
  async function renderBilling() {
    const b = await api("GET", "/api/v1/billing");
    const lim = b.limits; const cur = b.usage.current; const mon = b.usage.monthly;
    const bar = (used, limit) => limit < 0 ? `<span class="small muted">unlimited</span>` : `<div class="bar ${used / limit > 0.8 ? "warn" : ""}"><span style="width:${Math.min(100, Math.round((used / limit) * 100))}%"></span></div><span class="small muted">${used} / ${limit}</span>`;
    const html = `
      <div class="section"><h1>Usage & billing</h1><p class="muted">Current plan: <strong>${esc(b.plan.name)}</strong> · <span class="badge neutral">${esc(b.subscription.status)}</span> · payment collection ${b.billing_provider.configured ? "enabled" : "<strong>disabled</strong> (no merchant credentials configured)"}</p></div>
      <div class="grid cols-4 section">
        <div class="card"><div class="stat-label">Agents</div><div style="margin:8px 0">${bar(cur.agents, lim.agents)}</div></div>
        <div class="card"><div class="stat-label">Members</div><div style="margin:8px 0">${bar(cur.members, lim.members)}</div></div>
        <div class="card"><div class="stat-label">Policies</div><div style="margin:8px 0">${bar(cur.policies, lim.policies)}</div></div>
        <div class="card"><div class="stat-label">Protected executions (month)</div><div style="margin:8px 0">${bar(mon.protected_executions, lim.protected_executions_per_month)}</div></div>
      </div>
      <div class="grid cols-3 section">
        ${Object.entries(b.plans).map(([id, p]) => `<div class="card" style="${id === b.plan.id ? "border-color:rgba(67,217,176,.5)" : ""}">
          <div class="row spread"><h2>${esc(p.name)}</h2>${id === b.plan.id ? badge("current", "ok") : ""}</div>
          <div style="font-size:24px;font-weight:650;margin:6px 0">${p.price_cents_month === null ? "Custom" : p.price_cents_month === 0 ? "Free" : "$" + (p.price_cents_month / 100) + "<span class='small muted'>/mo</span>"}</div>
          <ul class="small" style="padding-left:16px;color:var(--text-2);min-height:80px">${p.features.map(f => `<li>${esc(f)}</li>`).join("")}</ul>
          ${p.self_serve && id !== b.plan.id ? `<button class="btn sm plan-btn" data-plan="${esc(id)}">Switch to ${esc(p.name)}</button>` : (!p.self_serve ? `<span class="small muted">Contract-based — contact sales</span>` : "")}
        </div>`).join("")}
      </div>
      <div class="card"><div class="card-title"><h2>Invoices</h2></div>
        ${b.invoices.length ? `<table><thead><tr><th>Number</th><th>Amount</th><th>Status</th><th>Period</th><th>Created</th></tr></thead><tbody>${b.invoices.map(i => `<tr><td class="mono small">${esc(i.number)}</td><td>$${(i.amount_cents / 100).toFixed(2)} ${esc(i.currency)}</td><td>${badge(i.status, "warn")}</td><td class="small muted">${esc(timeStr(i.period_start))} → ${esc(timeStr(i.period_end))}</td><td class="small muted">${esc(timeStr(i.created_at))}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No invoices yet.</div>`}
        <p class="small muted" style="margin-top:10px">Invoices stay in <code>draft</code> until a billing provider is configured; nothing is charged.</p></div>`;
    shell("billing", "Usage and billing", html);
    document.querySelectorAll(".plan-btn").forEach(btn => btn.onclick = () => withBusy(btn, async () => { await api("POST", "/api/v1/billing/plan", { plan_id: btn.dataset.plan }); toast("Plan updated (no payment collected)"); render(); }));
  }

  // ------------------------------------------------------------------ audit
  async function renderAudit() {
    const { entries } = await api("GET", "/api/v1/audit?limit=300");
    const html = `
      <div class="section"><h1>Audit log</h1><p class="muted">Control-plane actions recorded per organisation.</p></div>
      <div class="card"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>
        ${entries.map(e => `<tr><td class="small muted">${esc(timeStr(e.created_at))}</td><td class="mono small">${esc(e.actor_type)}:${esc(short(e.actor_id, 14))}</td><td>${esc(e.action)}</td><td class="mono small">${esc(e.target_type)} ${esc(short(e.target_id, 18))}</td><td class="small muted trunc">${esc(JSON.stringify(e.detail))}</td></tr>`).join("")}
      </tbody></table>${entries.length ? "" : `<div class="empty">No audit entries yet.</div>`}</div>`;
    shell("audit", "Audit log", html);
  }

  // ------------------------------------------------------------------ settings
  async function renderSettings() {
    const org = await api("GET", "/api/v1/org");
    const s = org.settings || {};
    const html = `
      <div class="section"><h1>Organisation settings</h1><p class="muted">${esc(org.name)} · <span class="mono">${esc(org.id)}</span> · slug ${esc(org.slug)}</p></div>
      <div class="card" style="max-width:720px">
        <form id="settings-form" class="stack">
          <div class="form-row">
            <div class="field"><label>Default effect when no policy matches</label><select name="default_effect">${["UNKNOWN", "DENY", "HUMAN_APPROVAL", "REVERIFY"].map(v => `<option ${s.default_effect === v ? "selected" : ""}>${v}</option>`).join("")}</select></div>
            <div class="field"><label>Epoch enforcement</label><select name="epoch_enforcement">${["reverify", "human_approval", "deny", "warn"].map(v => `<option ${s.epoch_enforcement === v ? "selected" : ""}>${v}</option>`).join("")}</select></div>
          </div>
          <div class="form-row">
            <div class="field"><label>Risk escalation threshold (0-1)</label><input name="risk_escalation_threshold" type="number" step="0.05" min="0" max="1" value="${esc(s.risk_escalation_threshold ?? 0.7)}"></div>
            <div class="field"><label>Approval TTL (seconds)</label><input name="approval_ttl_seconds" type="number" min="60" value="${esc(s.approval_ttl_seconds ?? 3600)}"></div>
          </div>
          <button class="btn primary" type="submit">Save settings</button>
        </form>
      </div>`;
    shell("settings", "Organisation settings", html);
    $("#settings-form").onsubmit = (e) => { e.preventDefault(); const f = new FormData(e.target);
      withBusy(e.submitter, async () => { await api("PATCH", "/api/v1/org", { settings: {
        default_effect: f.get("default_effect"), epoch_enforcement: f.get("epoch_enforcement"),
        risk_escalation_threshold: Number(f.get("risk_escalation_threshold")), approval_ttl_seconds: Number(f.get("approval_ttl_seconds")),
      } }); toast("Settings saved"); render(); }); };
  }

  // ------------------------------------------------------------------ router
  const VIEWS = {
    overview: { fn: renderOverview }, agents: { fn: renderAgents }, policies: { fn: renderPolicies },
    simulator: { fn: renderSimulator }, approvals: { fn: renderApprovals }, evidence: { fn: renderEvidence },
    decisions: { fn: renderDecisions }, incidents: { fn: renderIncidents }, federation: { fn: renderFederation },
    tools: { fn: renderTools }, access: { fn: renderAccess }, billing: { fn: renderBilling },
    audit: { fn: renderAudit }, settings: { fn: renderSettings },
  };

  async function render() {
    if (!state.token) { renderAuth(); return; }
    const hash = location.hash.replace(/^#\/?/, "");
    const [view, param] = hash.split("/");
    try {
      if (view === "agent" && param) { await renderAgentDetail(decodeURIComponent(param)); return; }
      const v = VIEWS[view] || VIEWS.overview;
      await v.fn();
    } catch (err) {
      if (err && err.status === 401) return;
      shell(view || "overview", "Error", `<div class="card"><h2>Could not load this view</h2><p>${esc(err.message)}</p><button class="btn" onclick="location.reload()">Retry</button></div>`);
    }
  }

  window.addEventListener("hashchange", render);

  async function boot() {
    try {
      state.me = await api("GET", "/api/v1/auth/me");
      try { state.summary = await api("GET", "/api/v1/dashboard/summary"); } catch (e) { state.summary = null; }
      if (!location.hash) location.hash = "#/overview";
      await render();
    } catch (err) {
      if (!state.token) renderAuth();
    }
  }

  boot();
})();
