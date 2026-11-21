// Sentinel web dashboard
// Vanilla JS, no dependencies, talks to the control API with the Bearer token entered once
"use strict";

const TOKEN_KEY = "sentinel_token";
const REFRESH_MS = 5000;

let token = sessionStorage.getItem(TOKEN_KEY) || "";
let refreshTimer = null;

function el(id) {
    return document.getElementById(id);
}

function fmtTime(value) {
    if (!value) {
        return "—";
    }
    const d = new Date(value);
    if (isNaN(d.getTime())) {
        return String(value);
    }
    return d.toLocaleTimeString();
}

function ageOf(value) {
    if (!value) {
        return "";
    }
    const age = Math.round((Date.now() - new Date(value).getTime()) / 1000);
    if (age < 60) {
        return age + " с назад";
    }
    return Math.round(age / 60) + " мин назад";
}

async function api(path, opts) {
    const headers = Object.assign({"Authorization": "Bearer " + token}, (opts && opts.headers) || {});
    const resp = await fetch(path, Object.assign({headers: headers}, opts));
    if (resp.status === 401 || resp.status === 503) {
        showTokenBox(resp.status === 503 ? "API отключён: на сервере не задан controlapi.auth_token" : "Неверный токен");
        throw new Error("unauthorized");
    }
    const body = await resp.json();
    if (!resp.ok) {
        throw new Error(body.error || ("HTTP " + resp.status));
    }
    return body;
}

function showTokenBox(message) {
    stopRefresh();
    el("app").classList.add("hidden");
    el("token-box").classList.remove("hidden");
    el("token-error").textContent = message || "";
}

async function call(path, opts) {
    try {
        return await api(path, opts);
    } catch (e) {
        if (e.message !== "unauthorized") {
            alert("Ошибка: " + e.message);
        }
        return null;
    }
}

function confirmAction(text, extra) {
    let message = text;
    if (extra) {
        const typed = prompt("Введите ДА для подтверждения:\n" + text);
        if (typed !== "ДА") {
            return false;
        }
        return true;
    }
    return window.confirm(message);
}

function post(path, body, confirmText, needTyping) {
    if (confirmText && !confirmAction(confirmText, needTyping)) {
        return;
    }
    call(path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body || {})
    }).then(() => setTimeout(refresh, 300));
}

function renderViews(container, views, freshnessHintSeconds) {
    container.textContent = "";
    const ids = Object.keys(views).sort();
    if (ids.length === 0) {
        container.innerHTML = '<span class="muted">нет данных от чекеров</span>';
        return;
    }
    for (const id of ids) {
        const v = views[id];
        const ageSec = (Date.now() - new Date(v.checked_at).getTime()) / 1000;
        const cls = ageSec > freshnessHintSeconds ? "stale" : (v.ok ? "ok" : "fail");
        const row = document.createElement("div");
        row.className = "view";
        const left = document.createElement("span");
        const dot = document.createElement("span");
        dot.className = "dot " + cls;
        dot.textContent = (cls === "stale" ? "· устарело" : (v.ok ? "● healthy" : "● down")) + "  " + id;
        const right = document.createElement("span");
        right.className = "muted";
        right.textContent = "fails:" + v.consecutive_failures + " ok:" + v.consecutive_successes
            + " " + Math.round(v.latency_ms) + "мс, " + ageOf(v.checked_at);
        left.appendChild(dot);
        row.appendChild(left);
        row.appendChild(right);
        container.appendChild(row);
    }
}

function renderStatus(s) {
    const badge = el("state-badge");
    badge.textContent = s.state;
    badge.className = "badge st-" + String(s.state).toLowerCase().replace(/_/g, "");

    el("quorum").textContent = "кворум: " + (s.quorum ? "✔ есть" : "✘ ПОТЕРЯН");
    el("quorum").style.color = s.quorum ? "" : "var(--crit)";
    el("leader").textContent = "лидер: " + (s.leader || "нет");
    el("autofb").textContent = "auto-failback: " + (s.auto_failback ? "вкл" : "выкл");

    const t = s.targets || {};
    const p = t.primary || {};
    const sb = t.standby || {};
    el("primary-id").textContent = p.id || "";
    el("standby-id").textContent = sb.id || "";
    el("primary-host").textContent = (p.hostname || "") + " → " + (p.ip || "");
    el("standby-host").textContent = (sb.hostname || "") + " → " + (sb.ip || "");
    renderViews(el("primary-views"), p.views || {}, 20);
    renderViews(el("standby-views"), sb.views || {}, 20);

    const dnsEl = el("dns-content");
    if (s.dns && s.dns.records && s.dns.records.length) {
        const lines = s.dns.records.map(r => r.type + " " + r.content + (r.proxied ? " (proxied)" : ""));
        lines.push("");
        lines.push("таргет: " + s.dns.target + ", верифицировано " + fmtTime(s.dns.verified_at) + " (" + ageOf(s.dns.verified_at) + "), " + s.dns.by);
        dnsEl.textContent = lines.join("\n");
    } else {
        dnsEl.textContent = "активный таргет: " + (s.active_target || "неизвестен");
    }

    const drift = el("drift-alert");
    if (s.drift_pending) {
        drift.textContent = "⚠ Внешнее изменение DNS не разобрано — автоматика придержана. Разберитесь и выполните Reconcile или примите изменение.";
        drift.classList.remove("hidden");
    } else {
        drift.classList.add("hidden");
    }

    const maint = s.maintenance;
    el("maintenance-info").textContent = maint && maint.enabled
        ? "Maintenance активен с " + fmtTime(maint.since) + " (" + (maint.reason || "без причины")
            + "), инициатор: " + (maint.initiator || "—")
            + (maint.expires_at ? ", авто-выход " + fmtTime(maint.expires_at) : "")
        : "Maintenance не активен";
}

function renderCluster(c) {
    const box = el("cluster-content");
    box.textContent = "";
    const info = c.cluster || {};
    const members = info.members || [];
    for (const m of members) {
        const row = document.createElement("div");
        row.className = "member";
        const name = document.createElement("span");
        name.textContent = m.name + (m.is_leader ? " (raft-leader)" : "");
        const status = document.createElement("span");
        status.textContent = m.err ? ("ошибка: " + m.err) : (m.healthy ? "здоров" : "недоступен");
        status.style.color = m.err || !m.healthy ? "var(--crit)" : "var(--ok)";
        row.appendChild(name);
        row.appendChild(status);
        box.appendChild(row);
    }
    if (members.length === 0) {
        box.innerHTML = '<span class="muted">нет данных</span>';
    }
}

function renderEvents(list) {
    const box = el("events");
    box.textContent = "";
    for (const e of (list || []).slice().reverse()) {
        const row = document.createElement("div");
        row.className = "event";
        const ts = document.createElement("span");
        ts.className = "ts";
        ts.textContent = fmtTime(e.at);
        const sev = document.createElement("span");
        sev.className = "sev " + (e.severity || "info");
        sev.textContent = e.severity === "critical" ? "✖" : (e.severity === "warning" ? "▲" : "●");
        const msg = document.createElement("span");
        msg.className = "msg";
        msg.textContent = e.message;
        row.appendChild(ts);
        row.appendChild(sev);
        row.appendChild(msg);
        box.appendChild(row);
    }
    if (!list || list.length === 0) {
        box.innerHTML = '<span class="muted">событий пока нет</span>';
    }
}

async function refresh() {
    const status = await call("/api/status");
    if (status) {
        renderStatus(status);
    }
    const cluster = await call("/api/cluster");
    if (cluster) {
        renderCluster(cluster);
    }
    const events = await call("/api/events?limit=60");
    if (events) {
        renderEvents(events.events);
    }
    el("refresh-info").textContent = "обновлено " + new Date().toLocaleTimeString() + " (каждые 5 с)";
}

function startRefresh() {
    stopRefresh();
    refresh();
    refreshTimer = setInterval(refresh, REFRESH_MS);
}

function stopRefresh() {
    if (refreshTimer) {
        clearInterval(refreshTimer);
        refreshTimer = null;
    }
}

function connect() {
    el("token-box").classList.add("hidden");
    el("app").classList.remove("hidden");
    startRefresh();
}

el("token-save").addEventListener("click", () => {
    token = el("token-input").value.trim();
    if (!token) {
        return;
    }
    sessionStorage.setItem(TOKEN_KEY, token);
    connect();
});
el("token-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        el("token-save").click();
    }
});
el("btn-logout").addEventListener("click", () => {
    sessionStorage.removeItem(TOKEN_KEY);
    token = "";
    showTokenBox("");
});

el("btn-failover").addEventListener("click", () => post("/api/failover", {},
    "Выполнить ручной FAILOVER на standby? Целевой сервер должен быть готов.", false));
el("btn-failback").addEventListener("click", () => post("/api/failback", {},
    "Выполнить ручной FAILBACK на primary?", false));
el("btn-reconcile").addEventListener("click", () => post("/api/reconcile", {}, null, false));

el("btn-maint-on").addEventListener("click", () => {
    const reason = prompt("Причина maintenance (видна в уведомлениях):", "planned works");
    if (reason === null) {
        return;
    }
    const ttl = prompt("TTL в секундах (авто-выход, пусто = без TTL):", "1800");
    const body = {reason: reason || ""};
    if (ttl && !isNaN(parseInt(ttl, 10))) {
        body.ttl_seconds = parseInt(ttl, 10);
    }
    post("/api/maintenance/enable", body, null, false);
});
el("btn-maint-off").addEventListener("click", () => post("/api/maintenance/disable", {}, null, false));

el("btn-autofb-toggle").addEventListener("click", async () => {
    const status = await call("/api/status");
    const enabled = status && status.auto_failback;
    const action = enabled
        ? {path: "/api/auto-failback/disable", text: "Выключить автоматический failback?"}
        : {path: "/api/auto-failback/enable", text: "Включить автоматический failback? Primary будет возвращён автоматически после окна стабильности."};
    post(action.path, {}, action.text, enabled ? false : true);
});

el("btn-override-set").addEventListener("click", () => {
    const target = el("override-target").value;
    const force = el("override-force").checked;
    const text = force
        ? "Задать MANUAL OVERRIDE на " + target + " БЕЗ проверки готовности? Система перестанет выполнять автоматические действия."
        : "Задать MANUAL OVERRIDE на " + target + "? Автоматические действия будут выключены.";
    post("/api/override", {target: target, force: force}, text, force);
});
el("btn-override-clear").addEventListener("click", () => post("/api/override/clear", {}, null, false));

if (token) {
    connect();
} else {
    showTokenBox("");
}
