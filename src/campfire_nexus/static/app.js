"use strict";

(function () {
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function isSafeHttpsUrl(raw) {
    if (typeof raw !== "string" || !raw.startsWith("https://")) {
      return false;
    }
    try {
      const parsed = new URL(raw);
      return parsed.protocol === "https:" && Boolean(parsed.hostname);
    } catch (_err) {
      return false;
    }
  }

  function renderDirectory(data) {
    const grid = document.getElementById("server-grid");
    const countBadge = document.getElementById("directory-count");
    const statusEl = document.getElementById("directory-status");
    const edgesList = document.getElementById("edges-list");

    clear(grid);
    clear(edgesList);

    const cards = Array.isArray(data.cards) ? data.cards : [];
    const total = typeof data.total === "number" ? data.total : cards.length;
    countBadge.textContent = total + " listed";

    if (cards.length === 0) {
      statusEl.textContent = "No active verified servers match the current filter.";
    } else {
      statusEl.textContent = "";
    }

    for (const env of cards) {
      const card = env && env.card ? env.card : null;
      if (!card) {
        continue;
      }
      const article = el("article", "server-card");

      const head = el("div", "server-card-head");
      const titleBox = el("div");
      titleBox.appendChild(el("h3", "", card.community_name || card.domain));
      titleBox.appendChild(el("div", "domain", card.domain));
      head.appendChild(titleBox);

      const inviteBadge = el(
        "span",
        card.require_invite ? "badge badge-muted" : "badge badge-open",
        card.require_invite ? "Invite Only" : "Open"
      );
      head.appendChild(inviteBadge);
      article.appendChild(head);

      if (card.description) {
        article.appendChild(el("p", "desc", card.description));
      }

      if (Array.isArray(card.tags) && card.tags.length > 0) {
        const tagRow = el("div", "tag-row");
        for (const tag of card.tags) {
          tagRow.appendChild(el("span", "tag", "#" + tag));
        }
        article.appendChild(tagRow);
      }

      if (Array.isArray(card.listed_rooms) && card.listed_rooms.length > 0) {
        const roomList = el("ul", "room-list");
        for (const room of card.listed_rooms) {
          if (!room || typeof room !== "object") {
            continue;
          }
          const li = el("li", "room-item");
          const roomName = room.name || room.title || room.theme || room.scene_id || "Campfire";
          const occ =
            typeof room.occupant_count === "number" &&
            Number.isFinite(room.occupant_count) &&
            room.occupant_count >= 0
              ? room.occupant_count
              : 0;
          const maxOcc =
            typeof room.max_occupants === "number" &&
            Number.isFinite(room.max_occupants) &&
            room.max_occupants > 0
              ? room.max_occupants
              : 0;
          const seatText = maxOcc > 0 ? occ + "/" + maxOcc : String(occ);
          li.appendChild(el("span", "", roomName));
          li.appendChild(el("span", "", seatText));
          roomList.appendChild(li);
        }
        article.appendChild(roomList);
      }

      if (isSafeHttpsUrl(card.public_link)) {
        const link = el("a", "", "Visit community link");
        link.href = card.public_link;
        link.rel = "noopener noreferrer nofollow";
        link.target = "_blank";
        article.appendChild(link);
      }

      grid.appendChild(article);
    }

    const edges = Array.isArray(data.edges) ? data.edges : [];
    if (edges.length === 0) {
      edgesList.appendChild(el("li", "muted", "No mutual portal trails yet."));
    } else {
      for (const edge of edges) {
        edgesList.appendChild(
          el("li", "edge-pill", edge.source + " <-> " + edge.target)
        );
      }
    }
  }

  function renderHistogram(container, mapping, orderedKeys) {
    clear(container);
    const data = mapping && typeof mapping === "object" ? mapping : {};
    const keys = orderedKeys || Object.keys(data);
    if (keys.length === 0) {
      container.appendChild(el("p", "muted", "No data yet."));
      return;
    }
    let maxVal = 0;
    for (const key of keys) {
      const val = typeof data[key] === "number" ? data[key] : 0;
      if (val > maxVal) {
        maxVal = val;
      }
    }
    for (const key of keys) {
      const val = typeof data[key] === "number" ? data[key] : 0;
      const row = el("div", "bar-row");
      const meta = el("div", "bar-meta");
      meta.appendChild(el("span", "", key));
      meta.appendChild(el("span", "", String(val)));
      const progress = el("progress", "bar-progress");
      progress.max = maxVal > 0 ? maxVal : 1;
      progress.value = val;
      progress.setAttribute("aria-label", key + ": " + val);
      row.appendChild(meta);
      row.appendChild(progress);
      container.appendChild(row);
    }
  }

  function renderTelemetry(data) {
    const stats = document.getElementById("telemetry-stats");
    clear(stats);
    const items = [
      ["Reporting Installs", data.total_reporting_installs || 0],
      ["Active Listed Servers", data.active_listed_servers || 0],
      ["Active Campfire Rooms", data.total_active_campfire_rooms || 0],
    ];
    for (const pair of items) {
      const card = el("div", "stat-card");
      card.appendChild(el("div", "stat-label", pair[0]));
      card.appendChild(el("div", "stat-value", String(pair[1])));
      stats.appendChild(card);
    }

    renderHistogram(
      document.getElementById("hist-occupancy"),
      data.occupancy_buckets,
      ["0", "1-5", "6-15", "16-50", "51+"]
    );
    renderHistogram(document.getElementById("hist-versions"), data.server_versions);
    renderHistogram(document.getElementById("hist-os"), data.os_names);
    renderHistogram(document.getElementById("hist-arch"), data.architectures);
    renderHistogram(document.getElementById("hist-flags"), data.feature_flags);
  }

  async function loadDirectory(params) {
    const statusEl = document.getElementById("directory-status");
    const qs = new URLSearchParams();
    if (params.q) qs.set("q", params.q);
    if (params.tag) qs.set("tag", params.tag);
    if (params.theme) qs.set("theme", params.theme);
    if (params.min_open_seats && Number(params.min_open_seats) > 0) {
      qs.set("min_open_seats", String(Number(params.min_open_seats)));
    }
    const url = "/api/v1/nexus/directory" + (qs.toString() ? "?" + qs.toString() : "");
    try {
      const resp = await fetch(url, { headers: { Accept: "application/json" } });
      if (!resp.ok) {
        throw new Error("HTTP " + resp.status);
      }
      const data = await resp.json();
      renderDirectory(data);
    } catch (_err) {
      statusEl.textContent = "Failed to load directory.";
      statusEl.className = "muted status-error";
    }
  }

  function formatAge(unixSec, nowSec) {
    if (typeof unixSec !== "number" || !Number.isFinite(unixSec) || unixSec <= 0) {
      return "never";
    }
    const delta = Math.max(0, Math.floor(nowSec - unixSec));
    if (delta < 60) return delta + "s ago";
    if (delta < 3600) return Math.floor(delta / 60) + "m ago";
    if (delta < 86400) return Math.floor(delta / 3600) + "h ago";
    return Math.floor(delta / 86400) + "d ago";
  }

  function copyTextWithFallback(text, btn, defaultLabel) {
    const done = function () {
      btn.textContent = "Copied";
      window.setTimeout(function () { btn.textContent = defaultLabel; }, 2000);
    };
    const fail = function () {
      btn.textContent = "Copy failed";
      window.setTimeout(function () { btn.textContent = defaultLabel; }, 2000);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(done).catch(fail);
      return;
    }
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      if (ok) done();
      else fail();
    } catch (_err) {
      fail();
    }
  }

  function renderMeshStatus(data) {
    const selfBox = document.getElementById("constellation-self");
    const peersGrid = document.getElementById("constellation-peers");
    const countBadge = document.getElementById("constellation-count");
    const statusEl = document.getElementById("constellation-status");
    if (!selfBox || !peersGrid) return;

    clear(selfBox);
    clear(peersGrid);

    const self = data && data.self_node ? data.self_node : null;
    selfBox.hidden = !self;
    if (self) {
      const head = el("div", "server-card-head");
      const titleBox = el("div");
      titleBox.appendChild(el("h3", "", self.title || "This Supernode"));
      titleBox.appendChild(el("div", "domain", self.url || ""));
      head.appendChild(titleBox);
      head.appendChild(el("span", "badge badge-open", "Self"));
      selfBox.appendChild(head);

      const fpRow = el("div", "mesh-fp-row");
      const fpText = el("code", "domain", self.nexus_id ? String(self.nexus_id).slice(0, 32) + "..." : "");
      fpText.title = self.nexus_id || "";
      fpRow.appendChild(fpText);
      if (self.pqc_suite_version) {
        fpRow.appendChild(el("span", "tag", String(self.pqc_suite_version)));
      }
      if (self.nexus_id) {
        const copyBtn = el("button", "btn btn-secondary btn-xs", "Copy PQ Fingerprint");
        copyBtn.type = "button";
        copyBtn.addEventListener("click", function () {
          copyTextWithFallback(String(self.nexus_id), copyBtn, "Copy PQ Fingerprint");
        });
        fpRow.appendChild(copyBtn);
      }
      selfBox.appendChild(fpRow);
    }

    const peers = Array.isArray(data && data.peers) ? data.peers : [];
    const nowSec = typeof data.generated_at === "number" ? data.generated_at : Math.floor(Date.now() / 1000);
    if (countBadge) {
      countBadge.textContent = peers.length + (peers.length === 1 ? " peer" : " peers");
    }
    if (peers.length === 0) {
      if (statusEl) statusEl.textContent = "No peer supernodes configured yet (standalone mode).";
      return;
    }
    if (statusEl) statusEl.textContent = "";

    for (const peer of peers) {
      const card = el("article", "server-card");
      const head = el("div", "server-card-head");
      const titleBox = el("div");
      titleBox.appendChild(el("h3", "", peer.url || "Peer Supernode"));
      const fpShort = peer.nexus_id ? String(peer.nexus_id).slice(0, 20) + "..." : "";
      const fpDiv = el("div", "domain", fpShort);
      fpDiv.title = peer.nexus_id || "";
      titleBox.appendChild(fpDiv);
      head.appendChild(titleBox);

      const st = peer.status === "online" ? "online" : peer.status === "degraded" ? "degraded" : "unreachable";
      const stClass = st === "online" ? "badge badge-open" : st === "degraded" ? "badge badge-degraded" : "badge badge-unreachable";
      head.appendChild(el("span", stClass, st));
      card.appendChild(head);

      const meta = el("div", "tag-row");
      meta.appendChild(el("span", "tag", "Sync: " + formatAge(peer.last_sync_at, nowSec)));
      if (typeof peer.latency_ms === "number") {
        meta.appendChild(el("span", "tag", peer.latency_ms + " ms"));
      }
      meta.appendChild(el("span", "tag", peer.accept_failover ? "Failover Ready" : "Sync Only"));
      if (peer.nexus_id) {
        const peerCopy = el("button", "btn btn-secondary btn-xs", "Copy ID");
        peerCopy.type = "button";
        peerCopy.setAttribute("aria-label", "Copy PQ fingerprint for " + (peer.url || "peer"));
        peerCopy.addEventListener("click", function () {
          copyTextWithFallback(String(peer.nexus_id), peerCopy, "Copy ID");
        });
        meta.appendChild(peerCopy);
      }
      card.appendChild(meta);

      peersGrid.appendChild(card);
    }
  }

  async function loadMeshStatus() {
    const selfBox = document.getElementById("constellation-self");
    const statusEl = document.getElementById("constellation-status");
    try {
      const resp = await fetch("/api/v1/nexus/mesh/status", {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) {
        if (selfBox) selfBox.hidden = true;
        if (statusEl) {
          statusEl.textContent = "Mesh status unavailable (HTTP " + resp.status + ").";
          statusEl.className = "muted status-error";
        }
        return;
      }
      const data = await resp.json();
      if (statusEl) {
        statusEl.className = "muted";
      }
      renderMeshStatus(data);
    } catch (_err) {
      if (selfBox) selfBox.hidden = true;
      if (statusEl) {
        statusEl.textContent = "Unable to load Constellation mesh status.";
        statusEl.className = "muted status-error";
      }
    }
  }

  async function loadTelemetry() {
    try {
      const resp = await fetch("/api/v1/nexus/telemetry/summary", {
        headers: { Accept: "application/json" },
      });
      if (!resp.ok) {
        return;
      }
      const data = await resp.json();
      renderTelemetry(data);
    } catch (_err) {
      // Leave telemetry section empty if unavailable
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    const filterForm = document.getElementById("filter-form");
    filterForm.addEventListener("submit", function (ev) {
      ev.preventDefault();
      loadDirectory({
        q: document.getElementById("filter-q").value.trim(),
        tag: document.getElementById("filter-tag").value.trim(),
        theme: document.getElementById("filter-theme").value.trim(),
        min_open_seats: document.getElementById("filter-seats").value,
      });
    });

    const reportForm = document.getElementById("report-form");
    reportForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      const statusEl = document.getElementById("report-status");
      const submitBtn = reportForm.querySelector('button[type="submit"]');
      if (submitBtn) {
        submitBtn.disabled = true;
      }
      statusEl.className = "muted";
      statusEl.textContent = "Submitting report...";
      try {
        const resp = await fetch("/api/v1/nexus/reports", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            domain: document.getElementById("report-domain").value.trim(),
            reason: document.getElementById("report-reason").value,
            details: document.getElementById("report-details").value.trim(),
          }),
        });
        if (!resp.ok) {
          throw new Error("HTTP " + resp.status);
        }
        statusEl.textContent = "Report received. Thank you.";
        statusEl.className = "muted status-ok";
        reportForm.reset();
      } catch (_err) {
        statusEl.textContent = "Unable to submit report right now.";
        statusEl.className = "muted status-error";
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
        }
      }
    });

    loadDirectory({});
    const refreshMeshBtn = document.getElementById("constellation-refresh");
    if (refreshMeshBtn) {
      refreshMeshBtn.addEventListener("click", function () {
        loadMeshStatus();
      });
    }
    loadMeshStatus();
    loadTelemetry();
  });
})();
