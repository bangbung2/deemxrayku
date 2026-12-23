'use strict';
const $ = s => document.querySelector(s), root = $('#app'), dlg = $('#dlg');
let me = null, tab = 'users', users = [], query = '', filter = 'all', timer = 0;

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'class') n.className = v;
    else if (k === 'value') n.value = v;
    else if (k === 'checked') n.checked = v;
    else n.setAttribute(k, v === true ? '' : v);
  }
  n.append(...kids.flat().filter(x => x !== null && x !== undefined && x !== false));
  return n;
}
async function api(method, path, body) {
  let r;
  try {
    r = await fetch('/panel/api/' + path, {method, headers: {'X-Requested-With': 'deemxray', 'Content-Type': 'application/json'},
      body: body ? JSON.stringify(body) : undefined});
  } catch (e) { throw new Error('Server tidak bisa dihubungi'); }
  const d = await r.json().catch(() => ({error: 'Jawaban server tidak valid'}));
  if (r.status === 401 && path !== 'login') { showLogin(); throw new Error('Sesi berakhir, silakan login lagi'); }
  if (!r.ok) throw new Error(d.error || 'Gagal');
  if (d.warning) toast('Tersimpan, tetapi: ' + d.warning, 7000);
  return d;
}
let tt;
function toast(m, ms = 2600) { const t = $('#toast'); t.textContent = m; t.classList.add('show'); clearTimeout(tt); tt = setTimeout(() => t.classList.remove('show'), ms); }
const act = f => async e => { const b = e.currentTarget; b.disabled = true; try { await f(); } catch (x) { toast(x.message, 5000); } finally { b.disabled = false; } };
function size(n) { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i > 1 ? n.toFixed(n < 100 ? 1 : 0) : Math.round(n)).toString().replace('.', ',') + ' ' + u[i]; }
const date = t => new Date(t * 1000).toLocaleDateString('id-ID', {day: 'numeric', month: 'short', year: 'numeric'});
function left(t) { if (!t) return 'Tanpa batas waktu'; const d = (t - Date.now() / 1000) / 86400; return d <= 0 ? 'Habis ' + date(t) : d < 1 ? 'Sisa ' + Math.ceil(d * 24) + ' jam' : 'Sisa ' + Math.ceil(d) + ' hari'; }
const ST = {active: ['Aktif', ''], blocked: ['Diblokir', 'bad'], expired: ['Kedaluwarsa', 'bad'], quota: ['Kuota habis', 'bad'], suspended: ['Ditangguhkan', 'warn']};
const PR = {vless: 'VLESS', vmess: 'VMess', trojan: 'Trojan', dnstt: 'DNSTT', noobz: 'NoobzVPN'};
async function copy(t) {
  try { await navigator.clipboard.writeText(t); }
  catch (e) { const a = el('textarea', {value: t}); (dlg.open ? dlg : document.body).append(a); a.select(); document.execCommand('copy'); a.remove(); }
  toast('Tersalin');
}
function open(title, ...kids) { dlg.replaceChildren(el('div', {class: 'stack'}, el('div', {class: 'row'}, el('h2', {class: 'grow'}, title), el('button', {onclick: () => dlg.close()}, 'Tutup')), ...kids)); if (!dlg.open) dlg.showModal(); dlg.scrollTop = 0; }
function form(fields, label, submit) {
  const err = el('p', {class: 'err', role: 'alert'}), b = el('button', {class: 'main', type: 'submit'}, label);
  return el('form', {class: 'stack', onsubmit: async e => {
    e.preventDefault(); err.textContent = ''; b.disabled = true;
    try { await submit(new FormData(e.target)); } catch (x) { err.textContent = x.message; } finally { b.disabled = false; }
  }}, ...fields, err, b);
}
const input = (label, name, p = {}) => el('label', {class: p.full ? 'full' : ''}, label, el('input', {name, ...p, full: null}));
function ask(title, text, label, fn) {
  open(title, el('p', {}, text), el('div', {class: 'row'}, el('button', {class: 'main', onclick: act(async () => { await fn(); dlg.close(); await load(); })}, label), el('button', {onclick: () => dlg.close()}, 'Batal')));
}

function showLogin() {
  me = null; clearInterval(timer); if (dlg.open) dlg.close();
  root.replaceChildren(el('div', {class: 'login'}, el('div', {class: 'card stack'},
    el('div', {class: 'row'}, el('img', {src: '/panel/icon.svg', alt: '', width: 30, height: 30}), el('h1', {}, 'DeemXray Ku')),
    form([input('Username', 'username', {required: true, autocomplete: 'username', autocapitalize: 'none'}),
      input('Password', 'password', {required: true, type: 'password', autocomplete: 'current-password'})], 'Masuk',
      async f => { await api('POST', 'login', Object.fromEntries(f)); await start(); }))));
}
async function start() {
  me = await api('GET', 'me'); tab = 'users'; shell(); await load();
  clearInterval(timer); timer = setInterval(() => { if (!document.hidden && !dlg.open && me) load().catch(() => {}); }, 30000);
}
function shell() {
  const tabs = [['users', 'Akun VPN']]; if (me.role === 'admin') tabs.push(['admins', 'Pengelola'], ['server', 'Server'], ['audit', 'Riwayat']);
  root.replaceChildren(el('header', {}, el('div', {class: 'bar'}, el('img', {src: '/panel/icon.svg', alt: ''}),
    el('div', {class: 'grow'}, el('h1', {}, 'DeemXray Ku'), el('div', {class: 'dim small'}, me.domain)),
    el('button', {onclick: password}, me.username), el('button', {onclick: act(async () => { await api('POST', 'logout'); showLogin(); })}, 'Keluar')),
    tabs.length > 1 && el('nav', {'aria-label': 'Menu'}, tabs.map(([k, l]) => el('button', {'aria-current': k === tab ? 'page' : null, onclick: () => { tab = k; shell(); load().catch(e => toast(e.message)); }}, l)))),
    el('main', {id: 'main'}, el('p', {class: 'dim'}, 'Memuat…')));
}
async function load() {
  const want = tab, ov = tab === 'users' || tab === 'server' ? await api('GET', 'overview') : null;
  const data = {users: () => api('GET', 'users'), admins: () => api('GET', 'admins'), audit: () => api('GET', 'audit'), server: () => null}[want];
  const d = await data(); if (want !== tab || !me) return;
  ({users: () => { users = d; viewUsers(ov); }, admins: () => viewAdmins(d), audit: () => viewAudit(d), server: () => viewServer(ov.server)})[want]();
}
const stat = (l, v, s) => el('div', {class: 'card'}, el('span', {class: 'dim small'}, l), el('b', {class: 'num'}, String(v)), s && el('span', {class: 'dim small'}, s));

function viewUsers(o) {
  const list = el('div', {class: 'list'}), draw = () => {
    const q = query.toLowerCase(), v = users.filter(u => (filter === 'all' || (filter === 'online' ? u.online : filter === 'off' ? u.status !== 'active' : u.status === 'active')) && (u.username + ' ' + u.note + ' ' + u.owner).toLowerCase().includes(q));
    list.replaceChildren(...(v.length ? v.map(row) : [el('div', {class: 'card dim'}, users.length ? 'Tidak ada akun yang cocok.' : 'Belum ada akun. Tekan “Buat akun” untuk memulai.')]));
  };
  const keep = document.activeElement && document.activeElement.id === 'q', s = el('input', {id: 'q', type: 'search', placeholder: 'Cari akun', 'aria-label': 'Cari akun', value: query, oninput: e => { query = e.target.value; draw(); }});
  const f = el('select', {'aria-label': 'Saring status', onchange: e => { filter = e.target.value; draw(); }}, [['all', 'Semua'], ['active', 'Aktif'], ['online', 'Online'], ['off', 'Nonaktif']].map(([k, l]) => el('option', {value: k}, l))); f.value = filter;
  $('#main').replaceChildren(
    o.server && o.server.error ? el('div', {class: 'note'}, o.server.error) : '',
    el('div', {class: 'stats'}, stat('Akun', o.users, me.max_users && me.role !== 'admin' ? 'jatah ' + me.max_users : ''), stat('Aktif', o.active), stat('Online', o.online), stat('Trafik', size(o.up + o.down))),
    el('div', {class: 'row head'}, s, f, el('span', {class: 'grow'}), el('button', {class: 'main', onclick: () => userForm()}, 'Buat akun')), list);
  draw(); if (keep) { s.focus(); s.setSelectionRange(query.length, query.length); }
}
function row(u) {
  const t = u.up + u.down, [l, c] = ST[u.status];
  return el('div', {class: 'card user'},
    el('div', {}, el('div', {class: 'name'}, u.username), el('div', {class: 'dim small'}, u.protocols.map(p => PR[p]).join(' · ')), u.note && el('div', {class: 'dim small'}, u.note)),
    el('div', {}, el('span', {class: 'tag ' + c}, l), ' ', u.online ? el('span', {class: 'small'}, u.online + ' online') : '', el('div', {class: 'dim small'}, left(u.expires))),
    el('div', {class: 'small num'}, size(t) + (u.quota ? ' dari ' + size(u.quota) : ' terpakai'), u.quota ? el('progress', {max: u.quota, value: Math.min(t, u.quota), 'aria-label': 'Pemakaian kuota'}) : '', el('div', {class: 'dim'}, (u.max_ips ? 'Maks ' + u.max_ips + ' IP' : 'IP bebas') + (me.role === 'admin' && u.owner !== me.username ? ' · ' + u.owner : ''))),
    el('div', {class: 'row acts'}, el('button', {onclick: act(() => links(u.username))}, 'Link'), el('button', {onclick: () => manage(u)}, 'Kelola')));
}
function protoBoxes(on) { return el('div', {class: 'full'}, el('div', {class: 'dim small'}, 'Protokol'), el('div', {class: 'checks'}, Object.keys(PR).filter(p => p !== 'dnstt' || me.ns_domain).map(p => el('label', {}, el('input', {type: 'checkbox', name: 'protocols', value: p, checked: on.includes(p)}), PR[p])))); }
function userForm() {
  open('Buat akun', form([el('div', {class: 'grid'},
    input('Username', 'username', {required: true, pattern: '[A-Za-z0-9][A-Za-z0-9_\\-]{2,23}', title: '3-24 karakter: huruf, angka, - atau _', autocapitalize: 'none', full: true}),
    input('Masa aktif (hari, 0 = selamanya)', 'days', {type: 'number', min: 0, max: 3650, value: 30}),
    input('Kuota (GB, 0 = bebas)', 'quota_gb', {type: 'number', min: 0, step: 'any', value: 0}),
    input('Maks IP bersamaan (0 = bebas)', 'max_ips', {type: 'number', min: 0, max: 100, value: 0}),
    input('Catatan', 'note', {maxlength: 200}),
    protoBoxes(Object.keys(PR)),
    input('UUID (kosong = otomatis)', 'uuid', {full: true}))], 'Buat akun', async f => {
    const u = await api('POST', 'users', {...Object.fromEntries(f), protocols: f.getAll('protocols')});
    await load(); await links(u.username); }));
}
function manage(u) {
  const go = (a, b) => act(async () => { await api('POST', 'users/' + u.username + '/' + a, b); dlg.close(); await load(); toast('Tersimpan'); });
  const d = el('input', {type: 'number', min: 1, max: 3650, value: 30, 'aria-label': 'Jumlah hari'});
  const iso = u.expires ? new Date(u.expires * 1000 - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 10) : '';
  open(u.username,
    el('div', {class: 'row'}, el('div', {class: 'grow'}, d), el('button', {class: 'main', onclick: act(async () => { await api('POST', 'users/' + u.username + '/renew', {days: d.value}); dlg.close(); await load(); toast('Diperpanjang'); })}, 'Perpanjang')),
    el('div', {class: 'row'}, u.status === 'blocked' || u.status === 'suspended' ? el('button', {onclick: go('unblock')}, 'Buka blokir') : el('button', {onclick: go('block')}, 'Blokir'),
      el('button', {onclick: () => ask('Reset trafik?', 'Pemakaian ' + u.username + ' kembali ke nol.', 'Reset trafik', () => api('POST', 'users/' + u.username + '/reset'))}, 'Reset trafik'),
      el('button', {onclick: () => ask('Ganti UUID?', 'Semua link lama milik ' + u.username + ' langsung tidak berlaku.', 'Ganti UUID', () => api('POST', 'users/' + u.username + '/rotate'))}, 'Ganti UUID'),
      el('button', {class: 'bad', onclick: () => ask('Hapus akun?', u.username + ' akan dihapus permanen.', 'Hapus akun', () => api('DELETE', 'users/' + u.username))}, 'Hapus')),
    el('h3', {}, 'Ubah'), form([el('div', {class: 'grid'},
      input('Berlaku sampai (kosong = selamanya)', 'expires', {type: 'date', value: iso}), input('Kuota (GB, 0 = bebas)', 'quota_gb', {type: 'number', min: 0, step: 'any', value: +(u.quota / 1073741824).toFixed(3)}),
      input('Maks IP (0 = bebas)', 'max_ips', {type: 'number', min: 0, max: 100, value: u.max_ips}), input('Catatan', 'note', {maxlength: 200, value: u.note}), protoBoxes(u.protocols))], 'Simpan', async f => {
      const b = {quota_gb: f.get('quota_gb') || 0, max_ips: f.get('max_ips') || 0, note: f.get('note'), protocols: f.getAll('protocols')}, x = f.get('expires');
      if (x !== iso) b.expires = x ? Math.floor(new Date(x + 'T23:59:59').getTime() / 1000) : 0;
      await api('PATCH', 'users/' + u.username, b); dlg.close(); await load(); toast('Tersimpan'); }));
}
async function links(name) {
  const d = await api('GET', 'users/' + name + '/links'), out = []; let g = '';
  const item = (l, v) => { const box = el('div', {}); return el('div', {class: 'link'}, el('strong', {class: 'small'}, l), el('code', {}, v), el('div', {class: 'row'}, el('button', {onclick: () => copy(v)}, 'Salin'),
    v.includes('://') && el('button', {onclick: act(async () => { if (box.firstChild) return box.replaceChildren(); const q = await api('POST', 'qr', {text: v}); box.replaceChildren(el('img', {class: 'qr', alt: 'Kode QR ' + l, src: 'data:image/svg+xml;base64,' + q.svg})); })}, 'QR')), box); };
  for (const x of d.links) { if (x.group !== g) out.push(el('h3', {}, g = x.group)); out.push(item(x.label, x.value)); }
  open('Link ' + name, el('div', {}, item('Langganan (semua link Xray)', d.sub)), el('div', {}, out));
}

function viewAdmins(a) {
  $('#main').replaceChildren(el('div', {class: 'row head'}, el('div', {class: 'grow'}, el('h2', {}, 'Pengelola panel'), el('p', {class: 'dim small'}, 'Admin mengatur semuanya. Reseller hanya melihat akun buatannya sendiri.')), el('button', {class: 'main', onclick: adminForm}, 'Tambah pengelola')),
    el('div', {class: 'list'}, a.map(x => el('div', {class: 'card row'}, el('div', {class: 'grow'}, el('div', {class: 'name'}, x.username, ' ', x.disabled ? el('span', {class: 'tag bad'}, 'Nonaktif') : ''),
      el('div', {class: 'dim small'}, (x.role === 'admin' ? 'Admin' : 'Reseller') + ' · ' + x.users + ' akun' + (x.max_users ? ' dari ' + x.max_users : ''))),
      x.username !== me.username && el('button', {onclick: () => adminEdit(x)}, 'Kelola')))));
}
function adminForm() {
  open('Tambah pengelola', form([input('Username', 'username', {required: true, autocapitalize: 'none', autocomplete: 'off'}), input('Password (min 8)', 'password', {type: 'password', required: true, minlength: 8, autocomplete: 'new-password'}),
    el('label', {}, 'Peran', el('select', {name: 'role'}, el('option', {value: 'reseller'}, 'Reseller'), el('option', {value: 'admin'}, 'Admin'))),
    input('Jatah akun reseller (0 = bebas)', 'max_users', {type: 'number', min: 0, value: 0})], 'Tambah', async f => { await api('POST', 'admins', Object.fromEntries(f)); dlg.close(); await load(); }));
}
function adminEdit(x) {
  open(x.username, form([input('Password baru (kosong = tetap)', 'password', {type: 'password', minlength: 8, autocomplete: 'new-password'}), input('Jatah akun (0 = bebas)', 'max_users', {type: 'number', min: 0, value: x.max_users})], 'Simpan', async f => { await api('PATCH', 'admins/' + x.username, Object.fromEntries(f)); dlg.close(); await load(); toast('Tersimpan'); }),
    el('div', {class: 'row'}, el('button', {onclick: act(async () => { await api('PATCH', 'admins/' + x.username, {disabled: !x.disabled}); dlg.close(); await load(); })}, x.disabled ? 'Aktifkan' : 'Nonaktifkan'),
      el('button', {class: 'bad', onclick: () => ask('Hapus pengelola?', 'Akun VPN buatan ' + x.username + ' dipindahkan ke Anda.', 'Hapus pengelola', () => api('DELETE', 'admins/' + x.username))}, 'Hapus')));
}
function viewServer(s) {
  const up = Math.floor(s.uptime / 86400) + ' hari ' + Math.floor(s.uptime % 86400 / 3600) + ' jam';
  $('#main').replaceChildren(s.error ? el('div', {class: 'note'}, s.error) : '',
    el('div', {class: 'stats'}, stat('Beban CPU', String(s.load).replace('.', ','), s.cpus + ' core'), stat('RAM', size(s.mem_used), 'dari ' + size(s.mem_total)), stat('Disk', size(s.disk_used), 'dari ' + size(s.disk_total)), stat('Menyala', up)),
    el('div', {class: 'card'}, el('h3', {}, 'Service'), Object.entries(s.services).map(([n, ok]) => el('div', {class: 'line'}, el('span', {}, n, ' ', el('span', {class: 'tag ' + (ok ? '' : 'bad')}, ok ? 'Berjalan' : 'Mati')),
      n !== 'deemxray-panel' && el('button', {onclick: () => ask('Restart ' + n + '?', 'Koneksi pengguna yang sedang berjalan akan terputus sebentar.', 'Restart', async () => { try { await api('POST', 'restart/' + n); } catch (e) { if (n !== 'haproxy') throw e; await new Promise(r => setTimeout(r, 2500)); } })}, 'Restart')))),
    el('p', {class: 'dim small'}, 'Versi ' + me.version));
}
function viewAudit(a) {
  $('#main').replaceChildren(el('div', {class: 'card'}, el('h3', {}, 'Riwayat aktivitas'), a.length ? a.map(x => el('div', {class: 'line small'}, el('span', {}, el('strong', {}, x.actor), ' ' + x.action + ' ', x.target), el('span', {class: 'dim num'}, new Date(x.ts * 1000).toLocaleString('id-ID', {dateStyle: 'short', timeStyle: 'short'})))) : el('p', {class: 'dim'}, 'Belum ada aktivitas.')));
}
function password() {
  open('Ganti password panel', form([input('Password lama', 'old', {type: 'password', required: true, autocomplete: 'current-password'}), input('Password baru (min 8)', 'new', {type: 'password', required: true, minlength: 8, autocomplete: 'new-password'})], 'Ganti password', async f => { await api('POST', 'password', Object.fromEntries(f)); dlg.close(); toast('Password diganti'); }));
}
start().catch(e => { if (me) toast(e.message); else showLogin(); });
