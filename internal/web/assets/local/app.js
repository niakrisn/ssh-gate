const POLL_MS = 2500;
const SEARCH_DEBOUNCE_MS = 300;

const STATUS_LABEL = {
  active: 'Активно',
  dialing: 'Подключение',
  closed: 'Закрыто',
  error: 'Ошибка',
};

const PROTO_LABEL = { socks5: 'SOCKS5', http: 'HTTP', transparent: 'TCP' };

const state = { tab: 'active', page: 1, q: '', proto: '' };

const $ = (id) => document.getElementById(id);

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

function fmtBytes(n) {
  if (n < 1024) return n + ' B';
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(1) + ' ' + units[i];
}

function fmtDuration(ms) {
  const s = Math.floor(ms / 1000);
  if (s < 60) return s + ' с';
  const m = Math.floor(s / 60);
  if (m < 60) return m + ' мин ' + (s % 60) + ' с';
  const h = Math.floor(m / 60);
  return h + ' ч ' + (m % 60) + ' мин';
}

function fmtUptime(s) {
  if (s < 60) return s + ' с';
  const m = Math.floor(s / 60);
  if (m < 60) return m + ' мин';
  const h = Math.floor(m / 60);
  if (h < 24) return h + ' ч ' + (m % 60) + ' мин';
  const d = Math.floor(h / 24);
  return d + ' д ' + (h % 24) + ' ч';
}

function fmtStarted(unix) {
  return new Date(unix * 1000).toLocaleTimeString('ru-RU');
}

function fmtAddr(ip, port) {
  return ip.includes(':') ? '[' + ip + ']:' + port : ip + ':' + port;
}

function destination(item) {
  const name = item.dst_ip || item.host;
  const td = el('td', 'dest', name ? fmtAddr(name, item.port) : '—');
  if (item.host && item.host !== name) {
    td.append(el('span', 'dest-name', ' (' + item.host + ')'));
  }
  if (item.group) {
    const route = item.server_id ? 'SSH ' + item.group + '/' + item.server_id : 'Direct ' + item.group;
    td.append(el('span', 'dest-name', ' · ' + route));
  }
  return td;
}

function render(data) {
  const rows = data.items.map(item => {
    const tr = el('tr');
    const status = el('td');
    status.append(el('span', 'status ' + item.status, STATUS_LABEL[item.status] || item.status));
    const reason = el('td', '', [item.reason, item.error].filter(Boolean).join(' · '));
    reason.title = reason.textContent;
    tr.append(
      el('td', '', item.ingress),
      el('td', '', PROTO_LABEL[item.proto] || item.proto),
      el('td', 'mono', item.src || '—'),
      destination(item),
      el('td', 'num', item.attempts),
      status,
      el('td', '', fmtStarted(item.started_at)),
      el('td', 'num', fmtDuration(item.duration_ms)),
      el('td', 'num', fmtBytes(item.bytes_up)),
      el('td', 'num', fmtBytes(item.bytes_down)),
      reason
    );
    return tr;
  });
  $('table').querySelector('tbody').replaceChildren(...rows);
  $('table').hidden = !rows.length;
  $('empty').hidden = !!rows.length;
  $('empty').textContent = state.q || state.proto ? 'По заданным фильтрам соединений нет' : 'Нет соединений';
  const pages = connectionPages.count(data.total);
  $('page-info').textContent = 'стр. ' + state.page + ' из ' + pages + ' · всего ' + data.total;
  $('prev').disabled = state.page <= 1;
  $('next').disabled = state.page >= pages;
}

let pageRequest = 0;
async function refresh() {
  const id = ++pageRequest;
  try {
    const res = await fetch('/api/connections?' + connectionPages.params(state));
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const data = await res.json();
    if (id !== pageRequest) return;
    const pages = connectionPages.count(data.total);
    if (state.page > pages) {
      state.page = pages;
      return refresh();
    }
    render(data);
  } catch {
    if (id !== pageRequest) return;
    $('table').hidden = true;
    $('empty').hidden = false;
    $('empty').textContent = 'Данные о соединениях недоступны';
    $('page-info').textContent = '';
    $('prev').disabled = $('next').disabled = true;
  }
}

function selectTab(tab) {
  document.querySelectorAll('.tab').forEach(button => {
    button.classList.toggle('active', button.dataset.tab === tab);
  });
  state.tab = tab;
  state.page = 1;
  refresh();
}

document.querySelectorAll('.tab').forEach(button => {
  button.addEventListener('click', () => selectTab(button.dataset.tab));
});

$('prev').addEventListener('click', () => {
  if (state.page > 1) { state.page--; refresh(); }
});
$('next').addEventListener('click', () => { state.page++; refresh(); });

function quotaRow(name, hint, used, limit) {
  const row = el('div', 'quota');
  const label = el('span', 'quota-name', name);
  label.title = hint;
  const pct = limit > 0 ? (used / limit) * 100 : 0;
  const bar = el('span', 'bar');
  const fill = el('i', pct >= 95 ? 'err' : pct >= 80 ? 'warn' : 'ok');
  fill.style.width = (pct > 0 ? Math.max(pct, 2) : 0) + '%';
  bar.append(fill);
  const fraction = limit > 0 ? used + '/' + limit + ' · ' +
    (used && pct < 1 ? '<1' : Math.round(pct)) + '%' : used + ' · без лимита';
  row.append(label, bar, el('span', 'quota-num', fraction));
  return row;
}

function renderServers(servers) {
  const box = $('server-detail');
  box.replaceChildren();
  box.hidden = !servers?.length;
  if (!servers?.length) {
    $('ssh-dot').className = 'dot' + (servers ? '' : ' warn');
    $('ssh-info').textContent = servers ? 'SSH-серверы не заданы' : 'Данные SSH недоступны';
    return;
  }
  const healthy = servers.filter(server => server.healthy).length;
  $('ssh-dot').className = 'dot ' + (healthy === servers.length ? 'ok' : healthy ? 'warn' : 'err');
  $('ssh-info').textContent = 'Доступно SSH-серверов ' + healthy + ' из ' + servers.length;
  for (const server of servers) {
    const section = el('section', 'server');
    const name = [server.group + '/' + server.id, server.address,
      server.healthy ? 'доступен' : 'недоступен'].filter(Boolean).join(' · ');
    const loads = (server.loads || []).map((n, i) => '#' + (i + 1) + ' — ' + n);
    section.append(
      el('h2', 'server-id' + (server.healthy ? '' : ' bad'), name),
      quotaRow('подключения', 'Клиентские туннели', server.active, server.max_client),
      quotaRow('открываются', 'Незавершённые открытия клиентских каналов',
        server.pending_client, server.max_pending_client),
      quotaRow('DNS и проверка', 'Незавершённые открытия служебных каналов',
        server.pending_service, server.max_pending_service),
      el('p', 'slots', 'Служебных открытий ' + server.service_opens +
        (loads.length ? ' · загрузка транспортов ' + loads.join(', ') : ''))
    );
    box.append(section);
  }
}

function renderDNS(dns) {
  $('dns-row').hidden = false;
  const color = !dns || dns.some(d => !d.available) ? 'warn' : dns.length ? 'ok' : '';
  $('dns-dot').className = 'dot ' + color;
  const entries = (dns || []).map(d => {
    const label = [d.group, d.server, d.resolver].filter(Boolean).join(' / ');
    return label + ' · ' + (d.available ? d.rtt_ms.toFixed(1) + ' мс' : 'недоступен');
  });
  $('dns-info').textContent = !dns ? 'Данные DNS недоступны' :
    entries.length ? 'DNS · ' + entries.join(' | ') : 'Запросов DNS нет';
}

function renderStatus(s) {
  $('ready-dot').className = 'dot ' + (s.ready ? 'ok' : 'err');
  const sessions = s.sessions == null ? 'данные о сеансах недоступны' : 'сеансов VPN и HTTPS ' + s.sessions;
  $('ready-info').textContent = (s.ready ? 'Служба готова' : 'Служба не готова') +
    ' · время работы ' + fmtUptime(s.uptime_s) + ' · ' + sessions;
  const groups = (s.groups || []).map(g => el('span', g.ready ? '' : 'bad',
    [g.name, g.phase, g.reason].filter(Boolean).join(' · ')));
  $('groups').replaceChildren(...groups);
  if (!s.groups) $('groups').textContent = 'Данные о входах недоступны';
  renderServers(s.ssh.servers);
  renderDNS(s.dns);
  const counts = Object.entries(s.active || {}).map(([p, n]) => (PROTO_LABEL[p] || p) + ' ' + n);
  $('active-summary').textContent = !s.active ? 'Счётчики недоступны' :
    counts.length ? 'Активные · ' + counts.join(' · ') : 'Активных нет';
  $('active-count').textContent = s.active_total == null ? '' : '(' + s.active_total + ')';
  $('history-count').textContent = s.history_total == null ? '' : '(' + s.history_total + ')';
}

async function refreshStatus() {
  try {
    const res = await fetch('/api/status');
    if (!res.ok) throw new Error('HTTP ' + res.status);
    renderStatus(await res.json());
  } catch {
    $('ready-dot').className = 'dot err';
    $('ready-info').textContent = 'Состояние службы недоступно';
    $('groups').replaceChildren();
    $('active-count').textContent = $('history-count').textContent = $('active-summary').textContent = '';
    renderDNS(null);
    renderServers(null);
  }
}

document.querySelector('.search').addEventListener('submit', event => event.preventDefault());
$('proto').addEventListener('change', event => {
  state.proto = event.target.value;
  state.page = 1;
  refresh();
});
let debounceTimer;
$('q').addEventListener('input', () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    state.q = $('q').value.trim();
    state.page = 1;
    refresh();
  }, SEARCH_DEBOUNCE_MS);
});

async function poll() {
  await Promise.all([refresh(), refreshStatus()]);
  setTimeout(poll, POLL_MS);
}
poll();
