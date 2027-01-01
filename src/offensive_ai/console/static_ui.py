"""
``render_console_html`` (SPEC-008 / SDR-011): the single self-contained, offline
HTML/CSS/JS document served at ``GET /``.

Hard rules enforced here:
- Zero external CDNs, fonts, or scripts — everything is inlined.
- The inline ``<style>``/``<script>`` tags carry the per-response CSP nonce.
- The JS renders every attacker-influenceable value (finding titles, URLs, header
  values, response snippets, ...) with ``textContent`` / ``createElement`` only.
  There is no ``innerHTML``, ``insertAdjacentHTML``, ``document.write``, or template
  string interpolated into markup anywhere in this module.
"""

from __future__ import annotations

_CSS = """
:root {
  color-scheme: light dark;
  --bg: #0b0f14; --panel: #121821; --panel2: #1a2330; --border: #27333f;
  --text: #e6edf3; --muted: #93a1ad; --accent: #4fa3ff; --ok: #3fb950;
  --warn: #d29922; --bad: #f85149; --crit: #ff5370;
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fa; --panel: #ffffff; --panel2: #eef1f4; --border: #d0d7de;
    --text: #1b1f24; --muted: #57606a; --accent: #0969da;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; }
header { display: flex; align-items: center; gap: 12px; padding: 10px 16px;
  border-bottom: 1px solid var(--border); background: var(--panel); position: sticky; top: 0; z-index: 5; }
header h1 { font-size: 15px; margin: 0; font-weight: 600; }
header .spacer { flex: 1; }
header .pill { font-size: 11px; color: var(--muted); border: 1px solid var(--border);
  border-radius: 999px; padding: 2px 8px; }
nav { display: flex; gap: 6px; padding: 8px 16px; flex-wrap: wrap; }
nav button, .btn { background: var(--panel2); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 6px 10px; font-size: 12px; cursor: pointer; }
nav button.active { border-color: var(--accent); color: var(--accent); }
main { padding: 12px 16px 40px; max-width: 1200px; margin: 0 auto; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 500; }
tr.clickable { cursor: pointer; }
tr.clickable:hover { background: var(--panel2); }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
  padding: 14px; margin-bottom: 14px; overflow-x: auto; }
.badge { display: inline-block; font-size: 11px; padding: 1px 7px; border-radius: 999px;
  border: 1px solid var(--border); }
.sev-critical, .sev-high { color: var(--bad); border-color: var(--bad); }
.sev-medium { color: var(--warn); border-color: var(--warn); }
.sev-low, .sev-info { color: var(--muted); }
.ok { color: var(--ok); } .bad { color: var(--bad); }
.muted { color: var(--muted); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
.tabs { display: flex; gap: 4px; margin-bottom: 10px; flex-wrap: wrap; }
.tabs button { background: transparent; }
.tabs button.active { background: var(--panel2); border-color: var(--accent); color: var(--accent); }
.drawer { position: fixed; top: 0; right: 0; bottom: 0; width: min(560px, 100vw);
  background: var(--panel); border-left: 1px solid var(--border); box-shadow: -8px 0 24px rgba(0,0,0,.3);
  overflow-y: auto; padding: 16px; z-index: 20; }
.drawer-backdrop { position: fixed; inset: 0; background: rgba(0,0,0,.35); z-index: 19; }
.hidden { display: none !important; }
pre { white-space: pre-wrap; word-break: break-word; background: var(--panel2);
  border: 1px solid var(--border); border-radius: 6px; padding: 8px; max-height: 320px; overflow: auto; }
input[type=text], select { background: var(--panel2); color: var(--text); border: 1px solid var(--border);
  border-radius: 6px; padding: 5px 8px; font-size: 12px; }
label.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); }
.kv { display: grid; grid-template-columns: 140px 1fr; gap: 4px 10px; font-size: 12px; }
.kv .k { color: var(--muted); }
.empty { color: var(--muted); padding: 24px 0; text-align: center; }
"""

# NOTE: this is client-side JS served to the browser, not executed by this process.
# It only ever talks to same-origin `/api/*` (cookie auth), and renders all
# server-supplied strings via `node.textContent` -- never innerHTML.
_JS = r"""
(function () {
  "use strict";

  var state = { route: "#/engagements", autoRefresh: false, timer: null };

  function el(tag, attrs, children) {
    var n = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "class") n.className = attrs[k];
        else if (k === "onClick") n.addEventListener("click", attrs[k]);
        else n.setAttribute(k, attrs[k]);
      });
    }
    (children || []).forEach(function (c) {
      if (c === null || c === undefined) return;
      n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return n;
  }

  function text(tag, value, attrs) {
    return el(tag, attrs, [String(value === null || value === undefined ? "" : value)]);
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fetchJSON(path) {
    return fetch(path, { credentials: "same-origin", cache: "no-store" }).then(function (resp) {
      if (resp.status === 401) {
        throw new Error("Session expired or missing. Reload the one-time console link from your terminal.");
      }
      return resp.json().then(function (body) {
        if (!resp.ok) throw new Error((body && body.detail) || (body && body.error) || ("HTTP " + resp.status));
        return body;
      });
    });
  }

  function qs(params) {
    var parts = [];
    Object.keys(params || {}).forEach(function (k) {
      if (params[k] !== null && params[k] !== undefined && params[k] !== "") {
        parts.push(encodeURIComponent(k) + "=" + encodeURIComponent(params[k]));
      }
    });
    return parts.length ? "?" + parts.join("&") : "";
  }

  function sevClass(sev) {
    return "badge sev-" + String(sev || "info").toLowerCase();
  }

  function showError(main, err) {
    clear(main);
    main.appendChild(el("div", { class: "card" }, [
      text("div", "Error", { class: "bad" }),
      text("div", err && err.message ? err.message : String(err), { class: "mono" }),
    ]));
  }

  // ---- Views ---------------------------------------------------------

  function viewEngagements(main) {
    var card = el("div", { class: "card" }, [text("div", "Loading engagements...", { class: "muted" })]);
    main.appendChild(card);
    fetchJSON("/api/engagements").then(function (data) {
      clear(card);
      var rows = data.engagements || [];
      if (!rows.length) {
        card.appendChild(el("div", { class: "empty" }, ["No engagements found in this database."]));
        return;
      }
      var table = el("table", null, []);
      var thead = el("thead", null, [el("tr", null, [
        text("th", "Goal"), text("th", "Status"), text("th", "Engine"),
        text("th", "Intents"), text("th", "Findings"), text("th", "Chains"),
        text("th", "Evidence"), text("th", "Updated"),
      ])]);
      var tbody = el("tbody", null, []);
      rows.forEach(function (r) {
        var tr = el("tr", { class: "clickable", onClick: function () {
          location.hash = "#/engagements/" + encodeURIComponent(r.engagement_id);
        } }, [
          text("td", r.goal),
          text("td", r.status),
          text("td", r.engine_mode),
          text("td", r.intent_count),
          text("td", r.finding_count),
          text("td", r.chain_count),
          text("td", r.http_evidence_count),
          text("td", r.updated_at, { class: "mono" }),
        ]);
        tbody.appendChild(tr);
      });
      table.appendChild(thead);
      table.appendChild(tbody);
      card.appendChild(table);
    }).catch(function (err) { showError(main, err); });
  }

  function viewAssets(main) {
    var hostInput = el("input", { type: "text", placeholder: "filter by host" });
    var kindSelect = el("select", null, ["", "host", "service", "endpoint", "protocol"].map(function (k) {
      return el("option", { value: k }, [k || "(any kind)"]);
    }));
    var applyBtn = el("button", { class: "btn" }, ["Filter"]);
    var card = el("div", { class: "card" }, [text("div", "Loading assets...", { class: "muted" })]);
    var controls = el("div", { class: "card" }, [hostInput, " ", kindSelect, " ", applyBtn]);
    main.appendChild(controls);
    main.appendChild(card);

    function load() {
      clear(card);
      card.appendChild(text("div", "Loading assets...", { class: "muted" }));
      fetchJSON("/api/assets" + qs({ host: hostInput.value, kind: kindSelect.value })).then(function (data) {
        clear(card);
        var assets = data.assets || [];
        if (!assets.length) {
          card.appendChild(el("div", { class: "empty" }, ["No matching assets."]));
          return;
        }
        var table = el("table", null, []);
        table.appendChild(el("thead", null, [el("tr", null, [
          text("th", "Kind"), text("th", "Host"), text("th", "Label"), text("th", "Last Seen"),
        ])]));
        var tbody = el("tbody", null, []);
        assets.forEach(function (a) {
          tbody.appendChild(el("tr", null, [
            text("td", a.kind), text("td", a.host), text("td", a.label),
            text("td", a.last_seen_at, { class: "mono" }),
          ]));
        });
        table.appendChild(tbody);
        card.appendChild(table);
        card.appendChild(text("div", (data.edges || []).length + " connecting edge(s).", { class: "muted" }));
      }).catch(function (err) { showError(main, err); });
    }
    applyBtn.addEventListener("click", load);
    load();
  }

  function renderKV(pairs) {
    var grid = el("div", { class: "kv" }, []);
    pairs.forEach(function (p) {
      grid.appendChild(text("div", p[0], { class: "k" }));
      grid.appendChild(text("div", p[1]));
    });
    return grid;
  }

  function viewEngagementDetail(main, engagementId) {
    var card = el("div", { class: "card" }, [text("div", "Loading engagement...", { class: "muted" })]);
    main.appendChild(card);
    fetchJSON("/api/engagements/" + encodeURIComponent(engagementId)).then(function (d) {
      clear(card);
      card.appendChild(text("h2", d.goal));
      card.appendChild(renderKV([
        ["Status", d.status], ["Engine", d.engine_mode], ["Authorized", d.authorized ? "yes" : "no"],
        ["Planner", d.planner_mode], ["Updated", d.updated_at],
      ]));

      var tabsBar = el("div", { class: "tabs" }, []);
      var body = el("div", null, []);
      var tabs = [
        ["Findings", renderFindings],
        ["Intents", renderIntents],
        ["Exploration Graph", renderGraph],
        ["Pivots & Egress Probes", renderPivots],
        ["HTTP Evidence", renderEvidence],
      ];

      function select(idx) {
        Array.prototype.forEach.call(tabsBar.children, function (b, i) {
          b.className = i === idx ? "active" : "";
        });
        clear(body);
        tabs[idx][1](body, d, engagementId);
      }

      tabs.forEach(function (t, i) {
        tabsBar.appendChild(el("button", { onClick: function () { select(i); } }, [t[0]]));
      });

      main.appendChild(el("div", { class: "card" }, [tabsBar, body]));
      select(0);
    }).catch(function (err) { showError(main, err); });
  }

  function renderFindings(body, d) {
    if (!d.findings.length) { body.appendChild(el("div", { class: "empty" }, ["No findings."])); return; }
    var table = el("table", null, [el("thead", null, [el("tr", null, [
      text("th", "Severity"), text("th", "Title"), text("th", "Target"), text("th", "Tool"),
    ])])]);
    var tbody = el("tbody", null, []);
    d.findings.forEach(function (f) {
      var tr = el("tr", { class: "clickable", onClick: function () {
        openLineageDrawer(d.engagement_id, f.finding_id);
      } }, [
        el("td", null, [text("span", f.severity, { class: sevClass(f.severity) })]),
        text("td", f.title), text("td", f.target), text("td", f.source_tool),
      ]);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    body.appendChild(table);
  }

  function renderIntents(body, d) {
    if (!d.intents.length) { body.appendChild(el("div", { class: "empty" }, ["No intents."])); return; }
    var table = el("table", null, [el("thead", null, [el("tr", null, [
      text("th", "#"), text("th", "Phase"), text("th", "Tool"), text("th", "Status"), text("th", "Worker"),
    ])])]);
    var tbody = el("tbody", null, []);
    d.intents.forEach(function (i) {
      tbody.appendChild(el("tr", null, [
        text("td", i.seq), text("td", i.phase), text("td", i.tool_name),
        text("td", i.status), text("td", i.worker_id || ""),
      ]));
    });
    table.appendChild(tbody);
    body.appendChild(table);
  }

  function renderGraph(body, d, engagementId) {
    body.appendChild(text("div", "Loading exploration graph...", { class: "muted" }));
    fetchJSON("/api/engagements/" + encodeURIComponent(engagementId) + "/graph").then(function (g) {
      clear(body);
      body.appendChild(text("div", g.nodes.length + " node(s), " + g.edges.length + " edge(s).", { class: "muted" }));
      var table = el("table", null, [el("thead", null, [el("tr", null, [
        text("th", "Relation"), text("th", "From"), text("th", "To"),
      ])])]);
      var tbody = el("tbody", null, []);
      var byId = {};
      g.nodes.forEach(function (n) { byId[n.node_id] = n.label; });
      g.edges.forEach(function (e) {
        tbody.appendChild(el("tr", null, [
          text("td", e.relation),
          text("td", byId[e.src_node_id] || e.src_node_id),
          text("td", byId[e.dst_node_id] || e.dst_node_id),
        ]));
      });
      table.appendChild(tbody);
      body.appendChild(table);
    }).catch(function (err) { showError(body, err); });
  }

  function renderPivots(body, d) {
    body.appendChild(text("h3", "Pivot Graph"));
    if (!d.pivot_graph.length) { body.appendChild(el("div", { class: "empty" }, ["No pivots recorded."])); }
    else {
      d.pivot_graph.forEach(function (p) {
        body.appendChild(el("div", { class: "mono" }, [JSON.stringify(p)]));
      });
    }
    body.appendChild(text("h3", "Egress Probes"));
    if (!d.egress_probes.length) { body.appendChild(el("div", { class: "empty" }, ["No egress probes recorded."])); return; }
    var table = el("table", null, [el("thead", null, [el("tr", null, [
      text("th", "Target"), text("th", "Endpoint"), text("th", "Port"), text("th", "Reachable"), text("th", "RTT (ms)"),
    ])])]);
    var tbody = el("tbody", null, []);
    d.egress_probes.forEach(function (p) {
      tbody.appendChild(el("tr", null, [
        text("td", p.pivot_target), text("td", p.validation_endpoint), text("td", p.port),
        el("td", null, [text("span", p.reachable ? "yes" : "no", { class: p.reachable ? "ok" : "bad" })]),
        text("td", p.rtt_ms === null || p.rtt_ms === undefined ? "" : p.rtt_ms),
      ]));
    });
    table.appendChild(tbody);
    body.appendChild(table);
  }

  function renderEvidence(body, d, engagementId) {
    var blockedOnly = el("input", { type: "checkbox", id: "blocked-only" });
    var toggle = el("label", { class: "toggle" }, [blockedOnly, "Blocked only"]);
    var list = el("div", null, [text("div", "Loading...", { class: "muted" })]);
    body.appendChild(toggle);
    body.appendChild(list);

    function load() {
      clear(list);
      list.appendChild(text("div", "Loading...", { class: "muted" }));
      fetchJSON(
        "/api/engagements/" + encodeURIComponent(engagementId) + "/evidence" +
        qs({ blocked_only: blockedOnly.checked ? "1" : "" })
      ).then(function (data) {
        clear(list);
        var rows = data.http_evidence || [];
        if (!rows.length) { list.appendChild(el("div", { class: "empty" }, ["No HTTP evidence."])); return; }
        var table = el("table", null, [el("thead", null, [el("tr", null, [
          text("th", "Method"), text("th", "URL"), text("th", "Status"), text("th", "Blocked"),
        ])])]);
        var tbody = el("tbody", null, []);
        rows.forEach(function (r) {
          tbody.appendChild(el("tr", { class: "clickable", onClick: function () {
            openEvidenceDrawer(r.evidence_ref);
          } }, [
            text("td", r.method), text("td", r.url, { class: "mono" }),
            text("td", r.status_code === null ? "" : r.status_code),
            el("td", null, [text("span", r.redirect_blocked ? "yes" : "no", { class: r.redirect_blocked ? "bad" : "ok" })]),
          ]));
        });
        table.appendChild(tbody);
        list.appendChild(table);
      }).catch(function (err) { showError(list, err); });
    }
    blockedOnly.addEventListener("change", load);
    load();
  }

  // ---- Drawers ----------------------------------------------------------

  function openDrawer(builder) {
    closeDrawer();
    var backdrop = el("div", { class: "drawer-backdrop", id: "backdrop", onClick: closeDrawer }, []);
    var drawer = el("div", { class: "drawer", id: "drawer" }, []);
    var closeBtn = el("button", { class: "btn", onClick: closeDrawer }, ["Close"]);
    drawer.appendChild(closeBtn);
    builder(drawer);
    document.body.appendChild(backdrop);
    document.body.appendChild(drawer);
  }

  function closeDrawer() {
    ["backdrop", "drawer"].forEach(function (id) {
      var node = document.getElementById(id);
      if (node) node.remove();
    });
  }

  function renderEvidenceBlock(container, ev) {
    container.appendChild(text("h3", "HTTP Evidence"));
    container.appendChild(renderKV([
      ["Method", ev.method], ["URL", ev.url], ["Status", ev.status_code],
      ["Blocked", ev.redirect_blocked ? ("yes: " + (ev.blocked_reason || "")) : "no"],
    ]));
    container.appendChild(text("div", "Request headers", { class: "muted" }));
    container.appendChild(el("pre", null, [JSON.stringify(ev.request_headers, null, 2)]));
    if (ev.request_body) container.appendChild(el("pre", null, [ev.request_body]));
    container.appendChild(text("div", "Response headers", { class: "muted" }));
    container.appendChild(el("pre", null, [JSON.stringify(ev.response_headers, null, 2)]));
    if (ev.response_body) container.appendChild(el("pre", null, [ev.response_body]));
  }

  function openEvidenceDrawer(evidenceRef) {
    openDrawer(function (drawer) {
      drawer.appendChild(text("div", "Loading evidence...", { class: "muted" }));
      fetchJSON("/api/evidence/" + encodeURIComponent(evidenceRef)).then(function (ev) {
        clear(drawer);
        var closeBtn = el("button", { class: "btn", onClick: closeDrawer }, ["Close"]);
        drawer.appendChild(closeBtn);
        renderEvidenceBlock(drawer, ev);
      }).catch(function (err) { showError(drawer, err); });
    });
  }

  function openLineageDrawer(engagementId, findingId) {
    openDrawer(function (drawer) {
      drawer.appendChild(text("div", "Loading lineage...", { class: "muted" }));
      fetchJSON(
        "/api/engagements/" + encodeURIComponent(engagementId) +
        "/findings/" + encodeURIComponent(findingId) + "/lineage"
      ).then(function (data) {
        clear(drawer);
        var closeBtn = el("button", { class: "btn", onClick: closeDrawer }, ["Close"]);
        drawer.appendChild(closeBtn);
        drawer.appendChild(text("h2", data.finding.title));
        drawer.appendChild(el("span", { class: sevClass(data.finding.severity) }, [data.finding.severity]));
        drawer.appendChild(renderKV([["Target", data.finding.target], ["Tool", data.finding.source_tool]]));

        drawer.appendChild(text("h3", "Originating Intent"));
        drawer.appendChild(data.intent
          ? renderKV([["Tool", data.intent.tool_name], ["Status", data.intent.status]])
          : el("div", { class: "empty" }, ["No linked intent."]));

        drawer.appendChild(text("h3", "Target Asset"));
        drawer.appendChild(data.asset
          ? renderKV([["Kind", data.asset.kind], ["Host", data.asset.host], ["Label", data.asset.label]])
          : el("div", { class: "empty" }, ["No matching asset."]));

        drawer.appendChild(text("h3", "Linked Exploit Chains"));
        if (data.chains.length) {
          data.chains.forEach(function (c) {
            drawer.appendChild(text("div", c.combined_severity + ": " + c.narrative));
          });
        } else {
          drawer.appendChild(el("div", { class: "empty" }, ["No linked chains."]));
        }

        if (data.http_evidence) {
          renderEvidenceBlock(drawer, data.http_evidence);
        }
      }).catch(function (err) { showError(drawer, err); });
    });
  }

  // ---- Router / shell -----------------------------------------------------

  function render() {
    var main = document.getElementById("main");
    clear(main);
    closeDrawer();
    var hash = location.hash || "#/engagements";
    var engMatch = hash.match(/^#\/engagements\/([^/]+)$/);
    Array.prototype.forEach.call(document.querySelectorAll("nav button"), function (b) {
      b.className = (b.getAttribute("data-route") === "#/engagements" && (hash === "#/engagements" || engMatch))
        || b.getAttribute("data-route") === hash ? "active" : "";
    });
    if (hash === "#/assets") {
      viewAssets(main);
    } else if (engMatch) {
      viewEngagementDetail(main, decodeURIComponent(engMatch[1]));
    } else {
      viewEngagements(main);
    }
  }

  function scheduleAutoRefresh() {
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    if (state.autoRefresh) {
      state.timer = setInterval(render, 3000);
    }
  }

  window.addEventListener("hashchange", render);
  window.addEventListener("DOMContentLoaded", function () {
    var refreshToggle = document.getElementById("auto-refresh");
    var refreshBtn = document.getElementById("refresh-now");
    refreshToggle.addEventListener("change", function () {
      state.autoRefresh = refreshToggle.checked;
      scheduleAutoRefresh();
    });
    refreshBtn.addEventListener("click", render);
    Array.prototype.forEach.call(document.querySelectorAll("nav button[data-route]"), function (b) {
      b.addEventListener("click", function () {
        location.hash = b.getAttribute("data-route");
      });
    });
    render();
  });
})();
"""


def render_console_html(nonce: str) -> str:
    """Return the full, self-contained console HTML document (SDR-011).

    ``nonce`` must be a fresh per-response value generated by the security
    middleware and must match the ``'nonce-<nonce>'`` token in the
    ``Content-Security-Policy`` header set on the same response.
    """
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>offensive-ai console</title>\n"
        f'<style nonce="{nonce}">{_CSS}</style>\n'
        "</head>\n"
        "<body>\n"
        "<header>\n"
        "<h1>offensive-ai console</h1>\n"
        '<span class="pill">read-only</span>\n'
        '<div class="spacer"></div>\n'
        '<label class="toggle"><input type="checkbox" id="auto-refresh"> Auto-refresh (3s)</label>\n'
        '<button class="btn" id="refresh-now">Refresh</button>\n'
        "</header>\n"
        "<nav>\n"
        '<button data-route="#/engagements">Engagements</button>\n'
        '<button data-route="#/assets">Asset Graph</button>\n'
        "</nav>\n"
        '<main id="main"></main>\n'
        f'<script nonce="{nonce}">{_JS}</script>\n'
        "</body>\n"
        "</html>\n"
    )
