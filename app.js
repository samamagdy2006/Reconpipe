/* Reconpipe dashboard — renders everything from the API. */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const STATUS = ["new", "changed", "removed", "unresolved", "unchanged"];
  const GLYPH = { new: "+", changed: "~", removed: "×", unresolved: "?", unchanged: "·" };

  const view = {
    data: null,
    run: null,        // run shown in the table (null = latest)
    q: "",
    status: "all",
    page: 1,
    pageSize: 12,
    pages: 1,
    total: 0,
    polling: null,
  };

  /* ---------------- helpers ---------------- */

  const fmt = (n) => Number(n || 0).toLocaleString("en-US");

  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

  function utcParts(iso) {
    const d = new Date(iso);
    return {
      d: new Date(d.getTime() + d.getTimezoneOffset() * 0),
      day: d.getUTCDate(),
      month: MONTHS[d.getUTCMonth()],
      hh: String(d.getUTCHours()).padStart(2, "0"),
      mm: String(d.getUTCMinutes()).padStart(2, "0"),
      ss: String(d.getUTCSeconds()).padStart(2, "0"),
    };
  }

  const fmtDay = (iso) => {
    const p = utcParts(iso);
    return `${p.day} ${p.month}`;
  };
  const fmtDayTime = (iso) => {
    const p = utcParts(iso);
    return `${p.day} ${p.month} ${p.hh}:${p.mm}`;
  };
  const fmtClock = (iso) => {
    const p = utcParts(iso);
    return `${p.hh}:${p.mm}:${p.ss}`;
  };

  function rel(iso) {
    const then = new Date(iso).getTime();
    const mins = Math.round((Date.now() - then) / 60000);
    if (mins < 1) return "just now";
    if (mins < 60) return `${mins}m ago`;
    const hours = Math.round(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.round(hours / 24);
    return `${days}d ago`;
  }

  function duration(ms) {
    const total = Math.round(ms / 1000);
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${m}m ${String(s).padStart(2, "0")}s`;
  }

  function countdown(iso) {
    if (!iso) return "—";
    const diff = new Date(iso).getTime() - Date.now();
    if (diff <= 0) return "due";
    const mins = Math.round(diff / 60000);
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return h > 0 ? `${h}h ${String(m).padStart(2, "0")}m` : `${m}m`;
  }

  const esc = (s) =>
    String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function highlight(text, q) {
    const safe = esc(text);
    if (!q) return safe;
    const needle = esc(q).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return safe.replace(new RegExp(`(${needle})`, "ig"), "<mark>$1</mark>");
  }

  let toastTimer = null;
  function toast(message, kind = "") {
    const el = $("#toast");
    $("#toastText").textContent = message;
    el.className = "toast " + kind;
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.hidden = true; }, 4200);
  }

  async function api(path, options) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(body.error || `request failed (${res.status})`);
      err.status = res.status;
      err.kind = body.kind || "";
      err.detail = body.detail || "";
      throw err;
    }
    return body;
  }

  /* ---------------- render: shell ---------------- */

  function render(data) {
    view.data = data;
    const latest = data.latest;

    $("#modeBadge").textContent = data.mode === "live" ? "LIVE MODE" : "CONCEPT MOCKUP";
    $("#modeBadge").classList.toggle("live", data.mode === "live");
    $("#cronTime").textContent = (data.schedule.cron || "0 2 * * *").split(" ")[1].padStart(2, "0") + ":00";

    renderScope(data);
    renderFlags(data);
    renderLatest(data);
    renderSurface(data);
    renderHistory(data);
    renderDiff(data);
    renderSchedule(data);
    renderFooter(data);
    renderDiffSelect(data);

    $("#reviewed").textContent = (data.scope.permission && data.scope.permission.reviewed) || "21 Dec";
    $("#nextIn").textContent = countdown(data.schedule.next_run);

    if (view.run && view.run !== latest.id) {
      // keep the table on the run the user picked
    } else {
      view.run = latest.id;
      $("#tableRun").textContent = `run #${latest.id} · ${fmtDayTime(latest.finished_at || latest.started_at)}`;
    }
  }

  function renderScope(data) {
    const wrap = $("#scopeChips");
    wrap.innerHTML = "";
    data.scope.domains.forEach((domain) => {
      const chip = document.createElement("span");
      chip.className = "chip";
      chip.innerHTML = `<span>${esc(domain)}</span>`;
      const x = document.createElement("button");
      x.className = "x";
      x.type = "button";
      x.textContent = "✕";
      x.setAttribute("aria-label", `Remove ${domain} from scope`);
      x.addEventListener("click", () => removeDomain(domain));
      chip.appendChild(x);
      wrap.appendChild(chip);
    });
    const add = document.createElement("button");
    add.className = "chip chip-add";
    add.type = "button";
    add.textContent = "+ add domain or wildcard";
    add.addEventListener("click", () => openScope());
    wrap.appendChild(add);

    $("#scopeCount").textContent = `${data.scope.domains.length} domain${data.scope.domains.length === 1 ? "" : "s"}`;
    $("#cmdSubfinder").textContent = data.commands.subfinder.args;
    $("#cmdDnsx").textContent = data.commands.dnsx.args;
    $("#cmdSubfinderNote").textContent = data.commands.subfinder.note;
    $("#cmdDnsxNote").textContent = data.commands.dnsx.note;
  }

  const FLAGS = [
    ["brute_force", "brute-force · 5,000", "display only in this build — no brute force is run"],
    ["reverse_dns", "reverse DNS", "pass -ptr to dnsx"],
    ["wildcard", "wildcard catch-alls", "keep wildcard matches out of the diff"],
    ["email", "email on change", "send a note when the diff is not empty"],
  ];

  function renderFlags(data) {
    const wrap = $("#flags");
    wrap.innerHTML = "";
    FLAGS.forEach(([key, label, hint]) => {
      const on = !!data.flags[key];
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "toggle" + (on ? " on" : "");
      btn.title = hint;
      btn.setAttribute("aria-pressed", String(on));
      btn.innerHTML = `<span class="switch" aria-hidden="true"></span><span>${label}</span>`;
      btn.addEventListener("click", async () => {
        const next = !btn.classList.contains("on");
        btn.classList.toggle("on", next);
        btn.setAttribute("aria-pressed", String(next));
        data.flags[key] = next;
        try {
          await api("/api/settings", { method: "POST", body: JSON.stringify({ flags: { [key]: next } }) });
        } catch (err) {
          toast(err.message, "error");
        }
      });
      wrap.appendChild(btn);
    });
  }

  function renderLatest(data) {
    const run = data.latest;
    const body = $("#latestBody");
    body.innerHTML = `
      <p class="latest-sub">Started ${fmtDayTime(run.started_at)}:${fmtClock(run.started_at).slice(-2)} · took ${duration(run.duration_ms)} · ${fmt(run.hosts)} rows written</p>
      <div class="stats">
        <div class="stat"><span class="num">${fmt(run.hosts)}</span><span class="lbl">SUBDOMAINS</span></div>
        <div class="stat"><span class="num">${fmt(run.resolved)}</span><span class="lbl">RESOLVED</span></div>
        <div class="stat new"><span class="num">+${fmt(run.new)}</span><span class="lbl">NEW</span></div>
        <div class="stat changed"><span class="num">~${fmt(run.changed)}</span><span class="lbl">CHANGED</span></div>
        <div class="stat removed"><span class="num">−${fmt(run.removed)}</span><span class="lbl">REMOVED</span></div>
      </div>
      <div class="spark">
        <svg id="sparkline" viewBox="0 0 420 44" preserveAspectRatio="none" aria-hidden="true"></svg>
        <div class="spark-cap"><span>SUBDOMAINS PER RUN · LAST ${data.series.length} RUNS</span><span id="sparkRange"></span></div>
      </div>`;

    const status = $("#latestStatus");
    status.textContent = (run.status || "complete").toUpperCase();
    status.className = "pill " + (run.status || "complete");
    $("#latestId").textContent = `#${run.id}`;

    if (run.status === "failed" && run.note) {
      body.insertAdjacentHTML("afterbegin", `<p class="run-error">${esc(run.note)}</p>`);
    } else if (run.note) {
      body.insertAdjacentHTML("beforeend", `<p class="latest-note">${esc(run.note)}</p>`);
    }

    drawSpark(data.series);
  }

  function drawSpark(series) {
    const svg = $("#sparkline");
    if (!svg) return;
    const values = series.map((s) => s.hosts);
    const min = Math.min(...values);
    const max = Math.max(...values);
    const span = max - min || 1;
    const W = 420;
    const H = 44;
    const pad = 5;
    const step = values.length > 1 ? W / (values.length - 1) : W;

    const pts = values.map((v, i) => {
      const x = i * step;
      const y = H - pad - ((v - min) / span) * (H - pad * 2);
      return [x, y];
    });
    if (pts.length === 1) pts.push([W, pts[0][1]]);

    const line = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
    const area = `${line} L${W} ${H} L0 ${H} Z`;
    const [lx, ly] = pts[pts.length - 1];

    svg.innerHTML = `
      <defs>
        <linearGradient id="sparkFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" class="spark-stop-top"/>
          <stop offset="100%" class="spark-stop-bottom"/>
        </linearGradient>
      </defs>
      <path class="spark-area" d="${area}"/>
      <path class="spark-line" d="${line}"/>
      <circle class="spark-dot" cx="${lx}" cy="${ly}" r="2.2"/>`;

    $("#sparkRange").textContent = `MIN ${fmt(min)}  MAX ${fmt(max)}`;
  }

  /* ---------------- attack surface ---------------- */

  function renderSurface(data) {
    const counts = data.counts;
    const total = counts.total;

    $("#surfaceCount").textContent = `${fmt(total)} hosts · grouped by state`;
    const run = data.latest;
    $("#surfaceStamp").textContent = `run #${run.id} · ${fmtDayTime(run.finished_at || run.started_at)}`;

    const moved = counts.new + counts.changed + counts.removed;
    $("#surfaceMoved").textContent = `${fmt(moved)} hosts changed in this run`;

    const legend = $("#surfaceLegend");
    legend.innerHTML = "";
    STATUS.forEach((state) => {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "leg";
      row.dataset.state = state;
      row.innerHTML = `<span class="swatch"></span><span class="n">${fmt(counts[state])}</span><span class="t">${state.toUpperCase()}</span>`;
      row.addEventListener("click", () => {
        setStatus(state);
        $("#tableBody").scrollIntoView({ block: "nearest", behavior: "smooth" });
      });
      legend.appendChild(row);
    });

    const grid = $("#surfaceGrid");
    const frag = document.createDocumentFragment();
    STATUS.forEach((state) => {
      for (let i = 0; i < counts[state]; i += 1) {
        const cell = document.createElement("i");
        cell.className = "cell " + state;
        frag.appendChild(cell);
      }
    });
    grid.replaceChildren(frag);
    layoutSurface();
  }

  function layoutSurface() {
    const grid = $("#surfaceGrid");
    if (!grid) return;
    const wrap = grid.parentElement;
    const width = wrap.clientWidth;
    if (!width) return;
    const size = width < 620 ? 5 : 6;
    const gap = 1.5;
    const pitch = size + gap;
    const cols = Math.max(20, Math.floor((width + gap) / pitch));
    grid.style.gridTemplateColumns = `repeat(${cols}, ${size}px)`;
    grid.style.gap = `${gap}px`;
    grid.style.setProperty("--cell", `${size}px`);
  }

  /* ---------------- table ---------------- */

  async function loadTable() {
    const params = new URLSearchParams({
      page: String(view.page),
      page_size: String(view.pageSize),
      status: view.status,
      q: view.q,
    });
    if (view.run) params.set("run", String(view.run));

    let payload;
    try {
      payload = await api("/api/subdomains?" + params.toString());
    } catch (err) {
      toast(err.message, "error");
      return;
    }

    view.total = payload.total;
    view.pages = payload.pages;

    const body = $("#tableBody");
    body.innerHTML = "";
    const q = view.q;

    payload.rows.forEach((row) => {
      const tr = document.createElement("tr");

      const ipCell = row.ip
        ? `<span class="ip">${highlight(row.ip, q)}</span>${row.prev_ip ? `<span class="was">was ${esc(row.prev_ip)}</span>` : ""}`
        : row.status === "removed"
          ? `<span class="ip none">— no A record</span>`
          : `<span class="ip none">no A · NXDOMAIN</span>`;

      const recs = row.records && row.records.length
        ? `<span class="recs">${row.records.map((r) => `<span>${esc(r)}</span>`).join("")}</span>`
        : `<span class="recs"><span>none</span></span>`;

      tr.innerHTML = `
        <td class="mk ${row.status}">${GLYPH[row.status] || ""}</td>
        <td><span class="host">${highlight(row.host, q)}</span></td>
        <td>${ipCell}</td>
        <td>${recs}</td>
        <td><span class="found">${esc(row.found_by)}</span></td>
        <td><span class="pill ${row.status}">${row.status.toUpperCase()}</span></td>
        <td class="seen">${rel(row.last_seen)}</td>`;
      body.appendChild(tr);
    });

    $("#tableEmpty").hidden = payload.rows.length > 0;

    const run = payload.run;
    const base = payload.base;
    $("#tableCount").textContent = `${fmt(payload.counts.total)} total`;
    $("#tableRun").textContent = `run #${run} · ${fmtDayTime(
      (view.data.history.find((r) => r.id === run) || view.data.latest).finished_at || view.data.latest.finished_at
    )}`;
    $("#tableFootLeft").textContent = `Showing ${fmt(payload.rows.length)} of ${fmt(payload.total)}`;
    $("#tableFootNote").textContent = base
      ? `diff computed against run #${base} (${fmtDayTime((view.data.history.find((r) => r.id === base) || {}).started_at || view.data.latest.started_at)})`
      : "first stored run";
    $("#pageLabel").textContent = `${view.page} / ${view.pages}`;
    $("#prevPage").disabled = view.page <= 1;
    $("#nextPage").disabled = view.page >= view.pages;

    renderFilterChips(payload.counts);
  }

  function renderFilterChips(counts) {
    const wrap = $("#filterChips");
    wrap.innerHTML = "";
    const items = [
      ["all", "All", counts.total],
      ["new", "New", counts.new],
      ["changed", "Changed", counts.changed],
      ["removed", "Removed", counts.removed],
      ["unresolved", "Unresolved", counts.unresolved],
    ];
    items.forEach(([key, label, n]) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "fchip" + (view.status === key ? " active" : "");
      btn.innerHTML = `${label} <span class="n">${fmt(n)}</span>`;
      btn.addEventListener("click", () => setStatus(key));
      wrap.appendChild(btn);
    });
  }

  function setStatus(status) {
    view.status = status;
    view.page = 1;
    loadTable();
  }

  function setRun(runId) {
    view.run = runId;
    view.page = 1;
    loadTable();
    $$(".hrow").forEach((row) => row.classList.toggle("is-current", Number(row.dataset.run) === runId));
  }

  /* ---------------- history ---------------- */

  function renderHistory(data) {
    const list = $("#historyList");
    list.innerHTML = "";
    $("#historyCount").textContent = `${data.history.length} stored`;

    data.history.slice(0, 10).forEach((run, index) => {
      const li = document.createElement("li");
      li.className = "hrow" + (run.id === view.run ? " is-current" : "");
      li.dataset.run = run.id;
      li.title = run.note || `run #${run.id} · ${run.status}`;
      const delta = run.new
        ? `<span class="d up">+${fmt(run.new)}</span>`
        : `<span class="d flat">—</span>`;
      li.innerHTML = `
        <span class="id">#${run.id}</span>
        <span class="when">${fmtDayTime(run.started_at)}${run.status === "partial" ? ' <span class="partial">partial</span>' : ""}</span>
        ${delta}
        <span class="hosts">${fmt(run.hosts)}</span>
        <span class="took">${duration(run.duration_ms)}</span>`;
      li.addEventListener("click", () => setRun(run.id));
      list.appendChild(li);
    });
  }

  /* ---------------- diff ---------------- */

  function renderDiff(data) {
    const diff = data.diff;
    const head = data.history.find((r) => r.id === diff.head) || data.latest;
    const base = data.history.find((r) => r.id === diff.base);

    $("#diffTitle").textContent = `Diff vs run #${diff.base}`;
    if (base) {
      const days = Math.max(
        0,
        Math.round((new Date(head.started_at) - new Date(base.started_at)) / 86400000)
      );
      $("#diffAge").textContent = days === 0 ? "same day" : `${days} day${days === 1 ? "" : "s"}`;
    }

    const counts = data.counts;
    const moved = counts.new + counts.changed + counts.removed || 1;
    // the bar reads as "of the hosts that moved": moved hosts fill 70% of it,
    // the quiet remainder of the inventory takes the rest.
    const bar = $("#diffBar");
    const seg = (key, share) =>
      `<span class="seg-${key}" style="flex:${Math.max(share, 0)} 0 0" title="${fmt(counts[key])} ${key}"></span>`;
    bar.innerHTML =
      seg("new", (counts.new / moved) * 70) +
      seg("changed", (counts.changed / moved) * 70) +
      seg("removed", (counts.removed / moved) * 70) +
      seg("unchanged", 30);

    $("#diffLegend").innerHTML = `
      <span><i style="background:var(--new)"></i>+${fmt(diff.new)} new</span>
      <span><i style="background:var(--changed)"></i>~${fmt(diff.changed)} changed</span>
      <span><i style="background:var(--removed)"></i>−${fmt(diff.removed)} removed</span>`;

    const note = diff.outside_range
      ? `${diff.outside_range} of the ${diff.new} new hosts resolve outside the lab range and are flagged for review.`
      : `All ${diff.new} new hosts resolve inside the lab range.`;
    $("#diffNote").textContent = note;
  }

  /* ---------------- schedule + footer ---------------- */

  function renderSchedule(data) {
    const s = data.schedule;
    $("#cronLine").textContent = `${s.cron || "0 2 * * *"} · ${s.command || "/opt/recon/run.sh >> logs/recon.log"}`;
    $("#nextRun").textContent = s.next_run ? `${fmtDayTime(s.next_run)} UTC` : "—";
    $("#nextRunIn").textContent = countdown(s.next_run);
    $("#retention").textContent = s.retention || "grep-filtered, gzip after 7 days";
    $("#logSize").textContent = s.log_size || "—";
  }

  function renderFooter(data) {
    const f = data.footer;
    const prefix = data.mode === "live" ? "live mode" : "demo data";
    $("#footerLeft").textContent =
      `${prefix} · db ${f.db} · ${fmt(f.rows)} rows · resolvers ${f.resolvers} · threads ${f.threads} · last write ${fmtClock(f.last_write)}`;
  }

  function renderDiffSelect(data) {
    const select = $("#diffSelect");
    const options = data.history.filter((r) => r.id !== data.latest.id).slice(0, 12);
    select.innerHTML = options
      .map((r) => `<option value="${r.id}"${r.id === data.diff.base ? " selected" : ""}>Diff vs run #${r.id}</option>`)
      .join("");
  }

  /* ---------------- run recon ---------------- */

  async function runRecon() {
    const btn = $("#runBtn");
    if (btn.disabled) return;
    btn.disabled = true;

    let runId;
    try {
      const res = await api("/api/run", { method: "POST", body: "{}" });
      runId = res.run_id;
    } catch (err) {
      btn.disabled = false;
      toast(err.message, "error");
      return;
    }

    const body = $("#latestBody");
    body.innerHTML = `
      <div class="progress">
        <div class="progress-phase" id="phase">queued</div>
        <div class="progress-bar"><span id="bar"></span></div>
        <div class="progress-log" id="log"></div>
      </div>`;
    $("#latestStatus").textContent = "RUNNING";
    $("#latestStatus").className = "pill running";
    $("#latestId").textContent = `#${runId}`;

    const poll = async () => {
      let p;
      try {
        p = await api(`/api/run/progress?id=${runId}`);
      } catch (err) {
        clearInterval(view.polling);
        view.polling = null;
        btn.disabled = false;
        toast(err.message, "error");
        loadState();
        return;
      }
      const phase = $("#phase");
      if (phase) {
        phase.textContent = p.phase;
        $("#bar").style.width = `${p.pct}%`;
        $("#log").innerHTML = (p.lines || []).slice(-3).map((l) => `<span>${esc(l)}</span>`).join("");
      }
      if (p.done) {
        clearInterval(view.polling);
        view.polling = null;
        btn.disabled = false;
        if (p.error) {
          toast(`Run #${runId} failed: ${p.error}`, "error");
        } else {
          toast(`Run #${runId} complete · history and diff updated`);
        }
        view.run = null;
        await loadState();
      }
    };

    view.polling = setInterval(poll, 450);
    poll();
  }

  /* ---------------- state ---------------- */

  async function loadState() {
    let data;
    try {
      data = await api("/api/state");
    } catch (err) {
      toast(err.message, "error");
      return;
    }
    render(data);
    await loadTable();
  }

  /* ---------------- scope modal ---------------- */

  function openModal(id) {
    $("#" + id).hidden = false;
  }
  function closeModal(el) {
    el.hidden = true;
  }

  function renderScopeList(domains) {
    const list = $("#scopeList");
    list.innerHTML = "";
    domains.forEach((domain) => {
      const li = document.createElement("li");
      li.innerHTML = `<span>${esc(domain)}</span>`;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = "remove";
      btn.addEventListener("click", () => removeDomain(domain, true));
      li.appendChild(btn);
      list.appendChild(li);
    });
  }

  function openScope() {
    $("#scopeError").hidden = true;
    renderScopeList(view.data.scope.domains);
    openModal("scopeModal");
    setTimeout(() => $("#scopeInput").focus(), 30);
  }

  async function removeDomain(domain, fromModal = false) {
    try {
      const res = await api("/api/scope?domain=" + encodeURIComponent(domain), { method: "DELETE" });
      view.data.scope.domains = res.domains;
      renderScope(view.data);
      if (fromModal) renderScopeList(res.domains);
      toast(`${domain} removed from scope`);
    } catch (err) {
      toast(err.message, "error");
      if (fromModal) {
        $("#scopeError").textContent = err.message;
        $("#scopeError").hidden = false;
      }
    }
  }

  async function addDomain(event) {
    event.preventDefault();
    const input = $("#scopeInput");
    const value = input.value.trim();
    if (!value) return;
    try {
      const res = await api("/api/scope", { method: "POST", body: JSON.stringify({ domain: value }) });
      view.data.scope.domains = res.domains;
      renderScope(view.data);
      renderScopeList(res.domains);
      input.value = "";
      $("#scopeError").hidden = true;
      toast(`${value} added to scope`);
    } catch (err) {
      $("#scopeError").textContent = err.message;
      $("#scopeError").hidden = false;
    }
  }

  /* ---------------- schedule modal ---------------- */

  function openSchedule() {
    $("#cronInput").value = view.data.schedule.cron || "0 2 * * *";
    $("#commandInput").value = view.data.schedule.command || "/opt/recon/run.sh >> logs/recon.log";
    openModal("scheduleModal");
  }

  async function saveSchedule(event) {
    event.preventDefault();
    try {
      await api("/api/settings", {
        method: "POST",
        body: JSON.stringify({
          schedule: { cron: $("#cronInput").value.trim(), command: $("#commandInput").value.trim() },
        }),
      });
      closeModal($("#scheduleModal"));
      await loadState();
      toast("Schedule updated");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  /* ---------------- history modal ---------------- */

  function openHistory() {
    const body = $("#historyModalBody");
    body.innerHTML = view.data.history
      .map(
        (r) => `<tr>
          <td class="host">#${r.id}</td>
          <td>${fmtDayTime(r.started_at)}</td>
          <td><span class="pill ${r.status}">${r.status.toUpperCase()}</span></td>
          <td class="right ip">${fmt(r.hosts)}</td>
          <td class="right ip">${r.new ? "+" + fmt(r.new) : "—"}</td>
          <td class="right ip">${r.changed ? "~" + fmt(r.changed) : "—"}</td>
          <td class="right ip">${r.removed ? "−" + fmt(r.removed) : "—"}</td>
          <td class="right seen">${duration(r.duration_ms)}</td>
        </tr>`
      )
      .join("");
    openModal("historyModal");
  }

  /* ---------------- export ---------------- */

  function exportView(format) {
    const params = new URLSearchParams({ format, status: view.status, q: view.q });
    if (view.run) params.set("run", String(view.run));
    window.location.href = "/api/export?" + params.toString();
    $("#exportMenu").hidden = true;
    toast(`Exporting ${format.toUpperCase()} for the current view`);
  }

  /* ---------------- public lookup ---------------- */

  const lookup = { domain: "", rows: [], q: "", meta: null, busy: false };
  const LOOKUP_RENDER_CAP = 400;

  function lookupState(html, kind) {
    const el = $("#lookupState");
    el.className = "lookup-state " + (kind || "");
    el.innerHTML = html || "";
    el.hidden = !html;
  }

  function openLookup() {
    openModal("lookupModal");
    setTimeout(() => $("#lookupInput").focus(), 30);
  }

  async function runLookup(event) {
    if (event) event.preventDefault();
    const domain = $("#lookupInput").value.trim();
    if (!domain || lookup.busy) return;

    lookup.busy = true;
    $("#lookupBtn").disabled = true;
    $("#lookupResults").hidden = true;
    lookupState(`<span class="spinner" aria-hidden="true"></span><span>Reading public certificate transparency logs for <b>${esc(domain)}</b>…</span>`, "loading");

    let payload;
    try {
      payload = await api("/api/lookup?domain=" + encodeURIComponent(domain));
    } catch (err) {
      lookup.busy = false;
      $("#lookupBtn").disabled = false;
      // the page can be newer than the server behind it (an old server.py has no /api/lookup)
      const message =
        err.status === 404 || err.status === 405
          ? "This page is newer than the server behind it. Stop the server (Ctrl+C), start it again with python server.py, then reload this page."
          : err.message;
      lookupState(
        `<div class="lookup-state-body">
           <div class="lookup-state-main"><b>Lookup failed.</b> ${esc(message)}</div>
           <div class="lookup-state-detail">you searched <code>${esc(domain)}</code>${
             err.detail ? " · " + esc(err.detail) : ""
           }</div>
         </div>`,
        "error"
      );
      return;
    }

    lookup.busy = false;
    $("#lookupBtn").disabled = false;
    lookup.domain = payload.domain;
    lookup.rows = payload.rows || [];
    lookup.meta = payload;
    lookup.q = "";
    $("#lookupSearch").value = "";
    if (payload.message) {
      lookupState(
        `<div class="lookup-state-body">
           <div class="lookup-state-main">${esc(payload.message)}</div>
           <div class="lookup-state-detail">you searched <code>${esc(domain)}</code>${
             payload.detail ? " · " + esc(payload.detail) : ""
           }</div>
         </div>`,
        "empty"
      );
    } else {
      lookupState("", "");
    }
    renderLookup();
    $("#lookupResults").hidden = !!payload.message;
  }

  function renderLookup() {
    const meta = lookup.meta;
    if (!meta) return;
    const q = lookup.q.toLowerCase();
    const rows = q
      ? lookup.rows.filter((r) => r.host.includes(q) || (r.ip || "").includes(q))
      : lookup.rows;
    const shown = rows.slice(0, LOOKUP_RENDER_CAP);

    $("#lookupBody").innerHTML = shown
      .map(
        (r) => `<tr>
          <td><span class="host">${esc(r.host)}</span></td>
          <td>${r.ip ? `<span class="ip">${esc(r.ip)}</span>` : `<span class="ip none">no A record</span>`}</td>
          <td><span class="pill ${r.status}">${r.status.toUpperCase()}</span></td>
        </tr>`
      )
      .join("");

    $("#lookupStats").innerHTML = `<b>${esc(meta.domain)}</b> · ${fmt(meta.count)} names · ${fmt(meta.resolved_count)} resolved · ${fmt(meta.unresolved_count)} unresolved`;
    $("#lookupSource").textContent = `${meta.source} · ${fmtDayTime(meta.fetched_at)}`;

    const parts = [`showing ${fmt(shown.length)} of ${fmt(rows.length)}${q ? " matching" : ""}`];
    if (meta.truncated) parts.push("capped at 3,000 names");
    if (meta.cached) parts.push("served from the lookup you just ran");
    if (meta.note) parts.push(meta.note);
    $("#lookupFoot").textContent = parts.join(" · ");
  }

  function exportLookup() {
    if (!lookup.meta) return;
    const lines = ["host,ip,status"];
    lookup.rows.forEach((r) => lines.push([r.host, r.ip || "", r.status].join(",")));
    const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `lookup-${lookup.domain}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(`Exported ${fmt(lookup.rows.length)} rows for ${lookup.domain}`);
  }

  /* ---------------- events ---------------- */

  function wire() {
    $("#runBtn").addEventListener("click", runRecon);
    $("#scheduleBtn").addEventListener("click", openSchedule);
    $("#scopeBtn").addEventListener("click", openScope);
    $("#historyAll").addEventListener("click", openHistory);
    $("#scopeForm").addEventListener("submit", addDomain);
    $("#scheduleForm").addEventListener("submit", saveSchedule);

    $("#exportBtn").addEventListener("click", (event) => {
      event.stopPropagation();
      $("#exportMenu").hidden = !$("#exportMenu").hidden;
    });
    $$("#exportMenu button").forEach((btn) =>
      btn.addEventListener("click", () => exportView(btn.dataset.format))
    );
    document.addEventListener("click", (event) => {
      if (!event.target.closest(".export-wrap")) $("#exportMenu").hidden = true;
    });

    $("#lookupForm").addEventListener("submit", runLookup);
    $("#lookupExport").addEventListener("click", exportLookup);
    $("#lookupScopeLink").addEventListener("click", () => {
      $("#lookupModal").hidden = true;
      openScope();
    });
    let lookupTimer = null;
    $("#lookupSearch").addEventListener("input", (event) => {
      clearTimeout(lookupTimer);
      const value = event.target.value.trim();
      lookupTimer = setTimeout(() => {
        lookup.q = value;
        renderLookup();
      }, 120);
    });

    $("#prevPage").addEventListener("click", () => {
      if (view.page > 1) {
        view.page -= 1;
        loadTable();
      }
    });
    $("#nextPage").addEventListener("click", () => {
      if (view.page < view.pages) {
        view.page += 1;
        loadTable();
      }
    });

    $("#diffSelect").addEventListener("change", (event) => {
      const base = Number(event.target.value);
      view.data.diff.base = base;
      renderDiff(view.data);
      $("#tableFootNote").textContent = `diff computed against run #${base}`;
    });

    let searchTimer = null;
    $("#search").addEventListener("input", (event) => {
      clearTimeout(searchTimer);
      const value = event.target.value.trim();
      searchTimer = setTimeout(() => {
        view.q = value;
        view.page = 1;
        loadTable();
      }, 180);
    });

    document.addEventListener("keydown", (event) => {
      if (event.key === "/" && document.activeElement !== $("#search")) {
        event.preventDefault();
        $("#search").focus();
        $("#search").select();
      }
      if (event.key === "Escape") {
        $$(".modal").forEach((m) => (m.hidden = true));
        $("#exportMenu").hidden = true;
      }
    });

    $$("[data-close]").forEach((btn) =>
      btn.addEventListener("click", () => closeModal(btn.closest(".modal")))
    );    $$(".modal").forEach((modal) =>
      modal.addEventListener("click", (event) => {
        if (event.target === modal) modal.hidden = true;
      })
    );

    const actions = {
      overview: () => window.scrollTo({ top: 0 }),
      targets: openScope,
      runs: openHistory,
      diff: () => $("#diffSelect").focus(),
      reports: () => { $("#exportMenu").hidden = false; },
      lookup: openLookup,
      settings: openSchedule,
    };

    $$("[data-goto]").forEach((btn) =>
      btn.addEventListener("click", () => {
        const action = actions[btn.dataset.goto];
        if (action) action();
        if (btn.classList.contains("nav-link")) {
          $$(".nav-link").forEach((n) => n.classList.remove("is-active"));
          btn.classList.add("is-active");
          setTimeout(() => {
            $$(".nav-link").forEach((n) => n.classList.remove("is-active"));
            $(".nav-link[data-goto='overview']").classList.add("is-active");
          }, 1400);
        }
      })
    );

    let resizeTimer = null;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(layoutSurface, 120);
    });

    setInterval(() => {
      if (!view.data) return;
      $("#nextIn").textContent = countdown(view.data.schedule.next_run);
      $("#nextRunIn").textContent = countdown(view.data.schedule.next_run);
    }, 30000);
  }

  /* ---------------- theme ---------------- */

  const THEME_KEY = "reconpipe-theme";

  function applyTheme(name) {
    const theme = name === "rose" ? "rose" : "blush";
    document.documentElement.dataset.theme = theme;
    $$("[data-theme-set]").forEach((btn) =>
      btn.setAttribute("aria-pressed", String(btn.dataset.themeSet === theme))
    );
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", theme === "rose" ? "#140E13" : "#FDF8FA");
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (e) {}
  }

  function wireTheme() {
    let saved = "blush";
    try {
      saved = localStorage.getItem(THEME_KEY) || "blush";
    } catch (e) {}
    applyTheme(saved);
    $$("[data-theme-set]").forEach((btn) =>
      btn.addEventListener("click", () => applyTheme(btn.dataset.themeSet))
    );
  }

  /* ---------------- boot ---------------- */

  wireTheme();
  wire();
  loadState();
})();
