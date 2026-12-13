(() => {
  const page = document.body.dataset.page;
  const number = new Intl.NumberFormat();
  const bytes = value => `${number.format(Number(value || 0))} B`;

  function setStatus(id, message, isError = false) {
    const node = document.getElementById(id);
    node.textContent = message;
    node.dataset.kind = isError ? "error" : "";
  }

  async function getJSON(path) {
    const response = await fetch(path, { headers: { Accept: "application/json" } });
    if (!response.ok) {
      if (response.status === 403) throw new Error("Detailed data is available to approved administrators.");
      if (response.status === 503) throw new Error("Data source unavailable.");
      throw new Error(`Request failed (${response.status}).`);
    }
    return response.json();
  }

  function showSummary(summary) {
    const count = value => value == null ? "Unavailable" : number.format(value);
    const values = {
      ready: summary.ready ? "Ready" : "Not ready",
      vpn_peers: count(summary.vpn_peers),
      vpn_connections: count(summary.vpn_connections),
      ssh_connected: summary.ssh_servers === 0 ? "Not configured" :
        summary.ssh_connected ? "Available" : "Unavailable",
      active_connections: count(summary.active_connections),
      uptime_s: formatUptime(summary.uptime_s)
    };
    for (const [key, value] of Object.entries(values)) {
      const node = document.querySelector(`[data-summary="${key}"]`);
      if (node) node.textContent = value;
    }
  }

  function formatUptime(value) {
    let seconds = Math.max(0, Number(value || 0));
    const days = Math.floor(seconds / 86400);
    seconds %= 86400;
    const hours = Math.floor(seconds / 3600);
    seconds %= 3600;
    const minutes = Math.floor(seconds / 60);
    if (days) return `${days}d ${hours}h`;
    if (hours) return `${hours}h ${minutes}m`;
    return `${minutes}m`;
  }

  function cell(row, value, className = "") {
    const td = document.createElement("td");
    td.textContent = value === null || value === undefined || value === "" ? "—" : String(value);
    if (className) td.className = className;
    row.append(td);
  }

  function emptyRow(body, columns, message) {
    const row = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = columns;
    td.textContent = message;
    row.append(td);
    body.replaceChildren(row);
  }

  async function loadSummary() {
    try {
      showSummary(await getJSON("/api/stats/summary"));
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not load service summary.";
      const label = document.querySelector(".live-label");
      label.textContent = message;
      label.dataset.kind = "error";
    }
  }

  async function loadPeers() {
    const body = document.getElementById("peer-rows");
    try {
      const result = await getJSON("/api/admin/peers");
      const peers = result.items || [];
      if (!peers.length) {
        emptyRow(body, 4, "No connected VPN peers.");
      } else {
        const rows = peers.map(peer => {
          const row = document.createElement("tr");
          cell(row, peer.user);
          cell(row, peer.device);
          cell(row, peer.address);
          cell(row, peer.id);
          return row;
        });
        body.replaceChildren(...rows);
      }
      setStatus("peer-status", `${peers.length} peer(s).`);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Could not load peer details.";
      emptyRow(body, 4, message);
      setStatus("peer-status", message, true);
    }
  }

  let filters;
  let requestID = 0;
  let currentPage = 1;
  async function loadConnections(pageNumber) {
    const id = ++requestID;
    const body = document.getElementById("connection-rows");
    const prev = document.getElementById("prev");
    const next = document.getElementById("next");
    const label = document.getElementById("page-info");
    prev.disabled = next.disabled = true;
    label.textContent = "";
    try {
      const params = connectionPages.params({ ...filters, page: pageNumber });
      const result = await getJSON(`/api/admin/connections?${params}`);
      if (id !== requestID) return;
      const pages = connectionPages.count(result.total);
      if (pageNumber > pages) return loadConnections(pages);
      currentPage = pageNumber;
      prev.disabled = currentPage <= 1;
      next.disabled = currentPage >= pages;
      label.textContent = `Page ${currentPage} of ${pages}`;
      const items = result.items || [];
      if (!items.length) {
        emptyRow(body, 11, "No connections match these filters.");
      } else {
        const rows = items.map(item => {
          const row = document.createElement("tr");
          cell(row, item.ingress);
          cell(row, item.proto);
          cell(row, item.src);
          const dest = item.dst_ip || item.host || "—";
          const endpoint = dest.includes(":") ? `[${dest}]:${item.port}` : `${dest}:${item.port}`;
          cell(row, item.host && item.host !== dest ? `${endpoint} (${item.host})` : endpoint);
          cell(row, item.server_id ? `SSH ${item.group}/${item.server_id}` :
            item.group ? `Direct ${item.group}` : "—");
          cell(row, item.attempts, "numeric");
          cell(row, item.status);
          cell(row, `${number.format(Math.max(0, Math.floor(item.duration_ms / 1000)))} s`);
          cell(row, bytes(item.bytes_up), "numeric");
          cell(row, bytes(item.bytes_down), "numeric");
          cell(row, [item.reason, item.error].filter(Boolean).join(" · "));
          return row;
        });
        body.replaceChildren(...rows);
      }
      setStatus("connection-status", `${result.total || 0} connection(s).`);
    } catch (error) {
      if (id !== requestID) return;
      const message = error instanceof Error ? error.message : "Could not load connection details.";
      emptyRow(body, 11, message);
      setStatus("connection-status", message, true);
    }
  }

  loadSummary();
  if (page === "peers") loadPeers();
  if (page === "connections") {
    document.getElementById("connection-filters").addEventListener("submit", event => {
      event.preventDefault();
      applyFilters();
    });
    function applyFilters() {
      filters = Object.fromEntries(new FormData(document.getElementById("connection-filters")));
      filters.q = filters.q.trim();
      loadConnections(1);
    }
    document.getElementById("prev").onclick = () => loadConnections(currentPage - 1);
    document.getElementById("next").onclick = () => loadConnections(currentPage + 1);
    applyFilters();
  }
})();
