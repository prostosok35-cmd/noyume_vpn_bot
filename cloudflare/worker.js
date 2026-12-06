/**
 * Noyume VPN — временный Cloudflare Worker (пока нет VPS).
 *
 * Отдаёт mini app, постоянный ключ подписки и QR на vpn.noyume.ru.
 * Серверы берутся из тех же публичных репозиториев, что и Python-сервис,
 * но без проверки реальным трафиком: sing-box на Workers не запустить.
 * Когда появится VPS — DNS/подписка просто переедет на Python-сервис.
 */

import { qrcode } from "./qrcode.js";

// Старый общий ключ. Оставлен только для совместимости: у тех, кто уже добавил
// его в Happ, подписка продолжит работать. Новые пользователи получают личные
// неизменяемые ссылки — они лежат в D1 (таблица subs) и не пересекаются.
const LEGACY_SUB_TOKEN = "0f2919d375bc7bbb5d27d9b6";
// Живые конфиги присылает GitHub Actions (scripts/check_alive.py) — приватный канал,
// ничего не публикуется в открытые файлы. Токен тот же в .github/workflows/check-alive.yml.
const ALIVE_TOKEN = "q7w2e9r4t1y6u3i8o5p0a2s4";
// Если Actions молчит дольше этого срока — собираем список из источников, как раньше.
const ALIVE_TTL_HOURS = 5;
const PROFILE_TITLE = "Noyume VPN";
// Кнопка поддержки в карточке подписки (Happ/Incy): ссылка на Telegram
// показывает иконку Telegram справа. Меняется здесь и в SUPPORT_URL (Python).
const SUPPORT_URL = "https://t.me/noyume_vpn_bot";
const UPDATE_INTERVAL_MIN = 30;
const CACHE_TTL_SEC = 900;
const MAX_SERVERS = 150;
// 80% — белые списки, 20% — обычные публичные серверы (как запас, они чаще блокируются).
const WHITE_SHARE = 0.8;
// Внутри группы большинство ставим на 443: мобильные операторы режут его реже.
const PORT443_SHARE = 0.75;

// Источники под белые списки РФ (обход белых/чёрных списков РКН).
// Порядок важен: сначала проверенные и SNI-совместимые, потом общие «белые» сборники.
const IGARECK = "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/";
const WHITELIST_SOURCES = [
  IGARECK + "WHITE-SNI-RU-all.txt",
  IGARECK + "WHITE-CIDR-RU-checked.txt",
  IGARECK + "Vless-Reality-White-Lists-Rus-Mobile.txt",
  "https://raw.githubusercontent.com/hussaroff/lte-universal-checked/main/whitelist.txt",
  IGARECK + "WHITE-CIDR-RU-all.txt",
  "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_all.txt",
  "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/white_sni_ru.txt",
  "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr1_ru.txt",
  "https://raw.githubusercontent.com/wlunlocker/vpn-configs/main/whitelist_cidr2_ru.txt",
  "https://raw.githubusercontent.com/Andrejewild/bypass-whitelist-vpn/main/sub.txt",
  "https://raw.githubusercontent.com/u23jd9/russia-whitelist-vpn/main/whitelist_raw.txt",
];

// Обычные публичные сборники — только для группы «обычные серверы».
const REGULAR_SOURCES = [
  "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
  "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
];

const SUPPORTED = new Set(["vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"]);

const CORS = { "Access-Control-Allow-Origin": "*" };

const SUB_TOKEN_RE = /^[A-Za-z0-9_-]{16,64}$/;

/** Случайный ключ подписки: 128 бит в hex, угадать нельзя. */
function newToken() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/**
 * Владелец ссылки. В Telegram это id пользователя из initData: он не меняется,
 * поэтому и ссылка остаётся той же при каждом открытии.
 */
function telegramOwner(request) {
  const raw = request.headers.get("X-Telegram-Init-Data") || "";
  if (!raw) return "";
  try {
    const user = JSON.parse(new URLSearchParams(raw).get("user") || "{}");
    return user && user.id ? "tg:" + String(user.id).slice(0, 40) : "";
  } catch (e) {
    return "";
  }
}

/** Браузер вне Telegram: ключ устройства, который страница хранит в localStorage. */
function deviceOwner(request) {
  const raw = (request.headers.get("X-Device-Id") || "").trim();
  return SUB_TOKEN_RE.test(raw) ? "dev:" + raw : "";
}

async function ensureSubs(env) {
  await env.DB.prepare(
    "CREATE TABLE IF NOT EXISTS subs (token TEXT PRIMARY KEY, owner TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen INTEGER)"
  ).run();
}

/** Личный ключ владельца: создаётся один раз и больше не меняется. */
async function tokenForOwner(env, owner) {
  if (!env || !env.DB || !owner) return "";
  try {
    await ensureSubs(env);
    const row = await env.DB.prepare("SELECT token FROM subs WHERE owner = ?").bind(owner).first();
    if (row && row.token) return row.token;

    for (let attempt = 0; attempt < 4; attempt++) {
      const token = newToken();
      await env.DB.prepare(
        "INSERT OR IGNORE INTO subs (token, owner, created_at, last_seen) VALUES (?, ?, ?, ?)"
      )
        .bind(token, owner, Date.now(), Date.now())
        .run();
      // Параллельный запрос мог создать ключ первым — читаем итог, а не свою вставку.
      const saved = await env.DB.prepare("SELECT token FROM subs WHERE owner = ?").bind(owner).first();
      if (saved && saved.token) return saved.token;
    }
    return "";
  } catch (e) {
    return "";
  }
}

/** Ключ для текущего открытия: Telegram-аккаунт или браузер. Пусто — не опознали. */
async function personalToken(request, env) {
  const owner = telegramOwner(request) || deviceOwner(request);
  return owner ? tokenForOwner(env, owner) : "";
}

/** Существует ли ключ: личный из D1 или старый общий. Обновляет «последний визит». */
async function tokenValid(env, token) {
  if (!token) return false;
  if (token === LEGACY_SUB_TOKEN) return true;
  if (!env || !env.DB || !SUB_TOKEN_RE.test(token)) return false;
  try {
    await ensureSubs(env);
    const row = await env.DB.prepare("SELECT 1 AS ok FROM subs WHERE token = ?").bind(token).first();
    if (!row) return false;
    await env.DB.prepare("UPDATE subs SET last_seen = ? WHERE token = ?").bind(Date.now(), token).run();
    return true;
  } catch (e) {
    return false;
  }
}

/** QR рисуем сами (MIT qrcode-generator), чтобы личная ссылка не уходила сторонним сервисам. */
function qrSvg(text) {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  return qr.createSvgTag({ cellSize: 6, margin: 2, scalable: true });
}

const HTML = `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#080c24">
<title>Noyume VPN</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
:root{--ink:#eef0ff;--muted:#9aa3d0;--line:rgba(167,139,250,.22);--accent:#8b7bff;--radius:22px}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,Inter,sans-serif;color:var(--ink);
background:radial-gradient(900px 520px at 12% -8%,rgba(99,102,241,.5),transparent 62%),
radial-gradient(760px 460px at 96% 4%,rgba(168,85,247,.38),transparent 60%),
radial-gradient(900px 620px at 50% 108%,rgba(56,189,248,.16),transparent 62%),
linear-gradient(165deg,#040614 0%,#0a0f2e 38%,#170f45 72%,#26105c 100%);
min-height:100vh;-webkit-font-smoothing:antialiased}
main{position:relative;width:100%;max-width:460px;margin:0 auto;padding:20px 16px 34px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:17px}
.logo{width:34px;height:34px;border-radius:12px;background:linear-gradient(140deg,#6d5efc,#b06bff 55%,#38bdf8);
box-shadow:0 8px 22px rgba(109,94,252,.45);display:grid;place-items:center;font-size:16px}
.pill{display:inline-flex;align-items:center;gap:7px;padding:7px 11px;border-radius:999px;
background:rgba(255,255,255,.06);border:1px solid var(--line);font-size:12px;color:var(--muted)}
.dot{width:7px;height:7px;border-radius:50%;background:#4ade80;box-shadow:0 0 0 4px rgba(74,222,128,.15)}
.dot.bad{background:#f87171;box-shadow:0 0 0 4px rgba(248,113,113,.15)}
.card{background:linear-gradient(180deg,rgba(255,255,255,.085),rgba(255,255,255,.028));
border:1px solid var(--line);border-radius:var(--radius);backdrop-filter:blur(16px);
box-shadow:0 18px 44px rgba(4,6,20,.55);padding:18px}
.label{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin-bottom:10px}
.key{display:flex;align-items:center;gap:10px}
.key-text{flex:1;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;
color:#d7dcff;background:rgba(4,6,20,.45);border:1px solid rgba(167,139,250,.18);border-radius:14px;
padding:12px 13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.icon-btn{flex:none;width:42px;height:42px;border-radius:14px;border:1px solid var(--line);
background:rgba(255,255,255,.06);color:var(--ink);font-size:17px;cursor:pointer;display:grid;place-items:center}
.icon-btn:active{background:rgba(255,255,255,.12)}
.actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px}
.btn{display:flex;align-items:center;justify-content:center;height:50px;border-radius:16px;font-size:14.5px;
font-weight:600;text-decoration:none;color:#fff;border:1px solid transparent}
.btn.primary{background:linear-gradient(135deg,#6d5efc,#a855f7);box-shadow:0 12px 28px rgba(109,94,252,.38)}
.btn.ghost{background:rgba(255,255,255,.055);border-color:var(--line)}
.hint{margin-top:10px;font-size:12px;color:var(--muted);line-height:1.5}
.qr{margin-top:12px;display:none;text-align:center}
.qr.open{display:block}
.qr img{width:100%;max-width:240px;border-radius:18px;background:#fff;padding:10px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:12px}
.stat{padding:14px 12px;border-radius:18px;background:rgba(255,255,255,.05);border:1px solid var(--line)}
.stat b{display:block;font-size:20px;font-weight:700}
.stat span{font-size:11px;color:var(--muted)}
.section-head{display:flex;align-items:baseline;justify-content:space-between;margin:22px 4px 10px}
.section-head h2{margin:0;font-size:14px;font-weight:650}
.section-head button{background:none;border:none;color:var(--accent);font-size:12.5px;padding:4px;cursor:pointer}
.servers{display:flex;flex-direction:column;gap:8px}
.srv{display:flex;align-items:center;gap:12px;padding:13px 14px;border-radius:16px;
background:linear-gradient(180deg,rgba(255,255,255,.055),rgba(255,255,255,.02));border:1px solid rgba(167,139,250,.14)}
.srv-main{flex:1;min-width:0}
.srv-name{font-size:13.5px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.srv-host{font-size:11.5px;color:var(--muted);margin-top:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.best{display:inline-block;font-size:10px;font-weight:700;padding:3px 7px;border-radius:999px;margin-right:7px;
color:#0a0f2e;background:linear-gradient(135deg,#fbbf24,#f59e0b)}
.empty{padding:26px 18px;text-align:center;color:var(--muted);font-size:13px;line-height:1.6;
border:1px dashed rgba(167,139,250,.28);border-radius:18px}
footer{margin-top:24px;text-align:center;font-size:11.5px;color:var(--muted);line-height:1.6}
.toast{position:fixed;left:50%;bottom:26px;transform:translate(-50%,20px);opacity:0;background:rgba(12,16,44,.94);
border:1px solid var(--line);color:var(--ink);padding:11px 18px;border-radius:999px;font-size:13px;
transition:.22s ease;pointer-events:none;z-index:9}
.toast.show{opacity:1;transform:translate(-50%,0)}
.skeleton{height:54px;border-radius:16px;background:linear-gradient(90deg,rgba(255,255,255,.04),rgba(255,255,255,.1),rgba(255,255,255,.04));background-size:220% 100%;animation:sh 1.4s infinite}
@keyframes sh{from{background-position:120% 0}to{background-position:-120% 0}}
</style>
</head>
<body>
<main>
<header>
<div class="brand"><div class="logo">🛡</div><div>Noyume VPN</div></div>
<div class="pill"><span class="dot" id="statusDot"></span><span id="statusText">загрузка…</span></div>
</header>
<section class="card">
<div class="label">Ваша личная ссылка</div>
<div class="key">
<div class="key-text" id="subUrl">…</div>
<button class="icon-btn" id="copyBtn" title="Скопировать">⧉</button>
<button class="icon-btn" id="qrBtn" title="QR-код">▦</button>
</div>
<div class="actions">
<a class="btn primary" id="happBtn" href="#">Добавить в Happ</a>
<a class="btn ghost" id="incyBtn" href="#">Добавить в Incy</a>
</div>
<div class="hint">Ссылка одна и навсегда: она привязана к вашему аккаунту и не меняется. Серверы внутри обновляются автоматически — приложение подхватит их само.</div>
<div class="qr" id="qrWrap"><img id="qrImage" alt="QR подписки"></div>
</section>
<section class="stats">
<div class="stat"><b id="statServers">—</b><span>серверов</span></div>
<div class="stat"><b id="statPing">—</b><span>средний пинг</span></div>
<div class="stat"><b id="statUpd">—</b><span>обновление</span></div>
</section>
<div class="section-head"><h2>Доступные серверы</h2><button id="refreshBtn">Обновить</button></div>
<div class="servers" id="servers"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>
<footer id="footer">Подписка обновляется автоматически</footer>
</main>
<div class="toast" id="toast"></div>
<script>
(function () {
  var tg = window.Telegram && window.Telegram.WebApp;
  if (tg) { try { tg.ready(); tg.expand(); tg.setHeaderColor && tg.setHeaderColor('#080c24'); tg.setBackgroundColor && tg.setBackgroundColor('#080c24'); } catch (e) {} }
  var initData = tg ? tg.initData || '' : '';
  // Вне Telegram (в браузере) ключ ссылки привязан к этому устройству.
  var deviceId = (function () {
    try {
      var key = 'noyume-device';
      var value = localStorage.getItem(key);
      if (!value) {
        var bytes = new Uint8Array(16);
        crypto.getRandomValues(bytes);
        value = Array.prototype.map.call(bytes, function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
        localStorage.setItem(key, value);
      }
      return value;
    } catch (e) { return ''; }
  })();
  var headers = {};
  if (initData) headers['X-Telegram-Init-Data'] = initData;
  if (deviceId) headers['X-Device-Id'] = deviceId;
  var data = null;

  function $(id) { return document.getElementById(id); }
  function toast(text) {
    var el = $('toast'); el.textContent = text; el.classList.add('show');
    clearTimeout(toast.t); toast.t = setTimeout(function () { el.classList.remove('show'); }, 1800);
  }
  function haptic(type) { try { tg && tg.HapticFeedback && tg.HapticFeedback.impactOccurred(type); } catch (e) {} }

  function render() {
    if (!data) return;
    $('subUrl').textContent = data.subscription_url;
    $('subUrl').title = data.personal ? 'Личная ссылка — не меняется' : 'Откройте приложение из Telegram, чтобы получить личную ссылку';
    $('happBtn').href = data.happ;
    $('incyBtn').href = data.incy;

    var servers = data.servers || [];
    $('statServers').textContent = servers.length;
    $('statUpd').textContent = data.interval_min + ' мин';
    var known = servers.filter(function (s) { return s.latency != null; });
    if (known.length) {
      var avg = Math.round(known.reduce(function (a, s) { return a + s.latency; }, 0) / known.length);
      $('statPing').textContent = avg + ' мс';
    } else {
      $('statPing').textContent = '—';
    }

    $('statusText').textContent = servers.length ? servers.length + ' серверов' : 'нет серверов';
    $('statusDot').classList.toggle('bad', !servers.length);

    var box = $('servers');
    if (!servers.length) {
      box.innerHTML = '<div class="empty">Серверы ещё собираются.<br>Загляните через пару минут — список появится сам.</div>';
    } else {
      box.innerHTML = '';
      servers.forEach(function (s) {
        var row = document.createElement('div'); row.className = 'srv';
        var main = document.createElement('div'); main.className = 'srv-main';
        var name = document.createElement('div'); name.className = 'srv-name';
        if (s.best) { var b = document.createElement('span'); b.className = 'best'; b.textContent = 'ЛУЧШИЙ'; name.appendChild(b); }
        name.appendChild(document.createTextNode(s.name));
        var host = document.createElement('div'); host.className = 'srv-host';
        host.textContent = s.scheme.toUpperCase() + ' · ' + s.host + ':' + s.port;
        main.appendChild(name); main.appendChild(host);
        var ping = document.createElement('div');
        ping.className = 'ping';
        ping.style.cssText = 'flex:none;font-size:12px;font-weight:600;padding:6px 10px;border-radius:999px;background:rgba(255,255,255,.06);color:#9aa3d0';
        ping.textContent = s.latency == null ? '—' : s.latency + ' мс';
        row.appendChild(main); row.appendChild(ping);
        box.appendChild(row);
      });
    }

    $('footer').textContent = 'Временный режим Cloudflare · без проверки пинга · обновление каждые ' + data.interval_min + ' мин';
  }

  function load() {
    return fetch('/api/subscription', { headers: headers, cache: 'no-store' })
      .then(function (res) { if (!res.ok) throw new Error('сервис вернул ' + res.status); return res.json(); })
      .then(function (json) { data = json; render(); })
      .catch(function (err) {
        $('statusText').textContent = 'ошибка';
        $('statusDot').classList.add('bad');
        $('servers').innerHTML = '<div class="empty">Не удалось загрузить данные.<br>' + String(err.message || err) + '</div>';
      });
  }

  $('copyBtn').addEventListener('click', function () {
    if (!data) return;
    var text = data.subscription_url;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast('Ключ скопирован'); });
    } else {
      var input = document.createElement('textarea');
      input.value = text; document.body.appendChild(input); input.select();
      document.execCommand('copy'); input.remove(); toast('Ключ скопирован');
    }
    haptic('light');
  });

  $('qrBtn').addEventListener('click', function () {
    var wrap = $('qrWrap');
    if (wrap.classList.contains('open')) { wrap.classList.remove('open'); return; }
    if (!data) return;
    fetch('/api/qr?token=' + encodeURIComponent(data.token || ''), { cache: 'no-store' })
      .then(function (res) { if (!res.ok) throw new Error('qr'); return res.blob(); })
      .then(function (blob) { $('qrImage').src = URL.createObjectURL(blob); wrap.classList.add('open'); haptic('light'); })
      .catch(function () { toast('QR недоступен'); });
  });

  $('refreshBtn').addEventListener('click', function () { haptic('light'); load(); toast('Обновлено'); });
  ['happBtn', 'incyBtn'].forEach(function (id) { $(id).addEventListener('click', function () { haptic('medium'); }); });

  load();
  setInterval(load, 60000);
})();
</script>
</body>
</html>`;

function b64decode(text) {
  let s = String(text).replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  while (s.length % 4) s += "=";
  return atob(s);
}

function cleanName(value) {
  return String(value || "").replace(/\s+/g, " ").trim().slice(0, 60);
}

/** Достаёт host/port/подпись из URI конфига. null — если разобрать нельзя. */
function endpointOf(uri) {
  const sep = uri.indexOf("://");
  if (sep <= 0) return null;
  const scheme = uri.slice(0, sep).toLowerCase();
  if (!SUPPORTED.has(scheme)) return null;

  let rest = uri.slice(sep + 3);
  let name = "";
  const hash = rest.indexOf("#");
  if (hash >= 0) {
    try {
      name = decodeURIComponent(rest.slice(hash + 1));
    } catch (e) {
      name = rest.slice(hash + 1);
    }
    rest = rest.slice(0, hash);
  }
  const q = rest.indexOf("?");
  if (q >= 0) rest = rest.slice(0, q);
  rest = rest.trim();
  if (!rest) return null;

  let host = "";
  let port = 0;

  if (scheme === "vmess") {
    try {
      const cfg = JSON.parse(b64decode(rest));
      host = String(cfg.add || "").trim();
      port = parseInt(cfg.port, 10);
      if (!name) name = String(cfg.ps || "");
    } catch (e) {
      return null;
    }
  } else {
    let hostport = rest;
    const at = hostport.lastIndexOf("@");
    if (at >= 0) hostport = hostport.slice(at + 1);
    if (!hostport.includes(":") && scheme === "ss") {
      try {
        const decoded = b64decode(hostport);
        const at2 = decoded.lastIndexOf("@");
        if (at2 >= 0) hostport = decoded.slice(at2 + 1);
      } catch (e) {
        /* не base64 — оставляем как есть */
      }
    }
    const v6 = hostport.match(/^\[([^\]]+)\]:(\d{1,5})$/);
    if (v6) {
      host = v6[1];
      port = parseInt(v6[2], 10);
    } else {
      const idx = hostport.lastIndexOf(":");
      if (idx <= 0) return null;
      host = hostport.slice(0, idx).replace(/^\[|\]$/g, "");
      port = parseInt(hostport.slice(idx + 1), 10);
    }
  }

  host = host.replace(/\s+/g, "");
  if (!host || host.length > 100 || !/^[a-z0-9._:\-]+$/i.test(host)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  name = cleanName(name) || host + ":" + port;
  return { scheme, host, port, name, uri };
}

function parseSource(text) {
  const out = [];
  for (const raw of String(text).split(/\r?\n/)) {
    const line = raw.trim();
    if (line.length < 12 || line.length > 4096 || line.indexOf("://") < 0) continue;
    out.push(line);
  }
  return out;
}

async function fetchSource(url) {
  try {
    const res = await fetch(url, {
      cf: { cacheTtl: CACHE_TTL_SEC, cacheEverything: true },
      signal: AbortSignal.timeout(9000),
    });
    if (!res.ok) return [];
    return parseSource(await res.text());
  } catch (e) {
    return [];
  }
}

/** Короткий отпечаток конфига: Happ видит новый сервер, когда меняются его параметры. */
function shortHash(text) {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(4, "0").slice(0, 4);
}

/** Делает подписи уникальными: при совпадении имени добавляет адрес. */
function relabel(items) {
  const repeated = new Map();
  for (const item of items) repeated.set(item.name, (repeated.get(item.name) || 0) + 1);
  const used = new Set();
  for (const item of items) {
    const endpoint = item.host + ":" + item.port;
    const hash = shortHash(item.uri);
    let base = repeated.get(item.name) > 1 ? item.name + " · " + endpoint : item.name;
    let name = base + " · " + hash;
    let suffix = 2;
    while (used.has(name)) name = base + " · " + hash + " (" + suffix++ + ")";
    used.add(name);
    item.name = name;
    item.uri = item.uri.split("#")[0] + "#" + encodeURIComponent(name);
  }
  return items;
}

/**
 * Фейковый «сервер»-разделитель: в Happ выглядит как заголовок группы.
 * Подключиться к нему нельзя (127.0.0.1:1) — он нужен только для навигации.
 */
function separator(label) {
  return (
    "vless://00000000-0000-0000-0000-000000000000@127.0.0.1:1" +
    "?encryption=none&security=none&type=tcp#" +
    encodeURIComponent(label)
  );
}

const UDP_SCHEMES = new Set(["hysteria2", "hy2", "tuic"]);

/**
 * Мобильные операторы РФ обычно не трогают 443 и гораздо охотнее режут
 * нестандартные порты и UDP. Поэтому в начало списка идут TCP-конфиги на 443.
 */
function mobileScore(item) {
  const udp = UDP_SCHEMES.has(item.scheme) ? 1 : 0;
  return (item.port === 443 ? 0 : 2) + udp;
}

/** Собирает и сортирует одну группу источников, отбрасывая повторы host:port. */
async function collectGroup(sources, seen) {
  const items = [];
  const lists = await Promise.all(sources.map(fetchSource));

  for (const list of lists) {
    for (const uri of list) {
      const item = endpointOf(uri);
      if (!item) continue;
      // Один хост — одна запись: иначе мёртвый IP с пятью портами съедает пять мест.
      const key = item.host.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      items.push(item);
    }
  }

  items.sort((a, b) => mobileScore(a) - mobileScore(b));
  return items;
}

/** Берёт count серверов, отдавая предпочтение порту 443, но оставляя запас. */
function pick(items, count) {
  const on443 = items.filter((item) => item.port === 443);
  const other = items.filter((item) => item.port !== 443);
  const head = on443.slice(0, Math.min(Math.ceil(count * PORT443_SHARE), count));
  return head.concat(other.slice(0, count - head.length));
}

/** Один общий список для всех: 80% белые + 20% обычные, без повторов host:port. */
async function collect() {
  const seen = new Set();
  const whiteCount = Math.round(MAX_SERVERS * WHITE_SHARE);
  const regularCount = MAX_SERVERS - whiteCount;

  const white = pick(await collectGroup(WHITELIST_SOURCES, seen), whiteCount);
  for (const item of white) item.group = "white";
  const regular = pick(await collectGroup(REGULAR_SOURCES, seen), regularCount);
  for (const item of regular) item.group = "regular";

  return relabel(white.concat(regular));
}

async function readAlive(env) {
  if (!env || !env.DB) return null;
  try {
    const row = await env.DB.prepare("SELECT data, updated_at, checked FROM alive WHERE id = 1").first();
    if (!row || !row.data) return null;
    if (Date.now() - Number(row.updated_at) > ALIVE_TTL_HOURS * 3600 * 1000) return null;
    const data = JSON.parse(row.data);
    const items = [];
    for (const uri of data.white || []) {
      const item = endpointOf(uri);
      if (item) {
        item.group = "white";
        items.push(item);
      }
    }
    for (const uri of data.regular || []) {
      const item = endpointOf(uri);
      if (item) {
        item.group = "regular";
        items.push(item);
      }
    }
    if (!items.length) return null;
    return {
      items: relabel(items),
      updated_at: Number(row.updated_at),
      checked: Number(row.checked) || 0,
    };
  } catch (e) {
    return null;
  }
}

async function readAlivePool(env) {
  if (!env || !env.DB) return null;
  try {
    const row = await env.DB.prepare("SELECT data, updated_at, checked FROM alive WHERE id = 1").first();
    if (!row || !row.data) return null;
    const data = JSON.parse(row.data);
    return {
      ok: true,
      white: Array.isArray(data.white) ? data.white : [],
      regular: Array.isArray(data.regular) ? data.regular : [],
      checked: Number(row.checked) || 0,
      updated_at: new Date(Number(row.updated_at)).toISOString(),
    };
  } catch (e) {
    return null;
  }
}

async function saveAlive(env, data, checked) {
  if (!env || !env.DB) return false;
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS alive (id INTEGER PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL, checked INTEGER NOT NULL DEFAULT 0)"
    ).run();
    await env.DB.prepare(
      "INSERT INTO alive (id, data, updated_at, checked) VALUES (1, ?, ?, ?) " +
        "ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, checked = excluded.checked"
    )
      .bind(JSON.stringify(data), Date.now(), checked)
      .run();
    return true;
  } catch (e) {
    return false;
  }
}

async function servers(base, env) {
  // Свежий проверенный список важнее сборки «на глаз»: в нём только рабочие серверы.
  const alive = await readAlive(env);
  if (alive) return alive.items;
  return serversFromSources(base);
}

async function serversFromSources(base) {
  const cache = typeof caches !== "undefined" ? caches.default : null;
  const key = new Request(base + "/__cache/servers-whitelist-v6");
  if (cache) {
    try {
      const hit = await cache.match(key);
      if (hit) return await hit.json();
    } catch (e) {
      /* кеш недоступен — считаем заново */
    }
  }

  const items = await collect();
  if (cache && items.length) {
    try {
      await cache.put(
        key,
        new Response(JSON.stringify(items), {
          headers: { "Content-Type": "application/json", "Cache-Control": "max-age=" + CACHE_TTL_SEC },
        })
      );
    } catch (e) {
      /* ответ всё равно отдадим */
    }
  }
  return items;
}

const GROUP_TITLES = {
  white: "═══ МОБИЛЬНЫЕ · БЕЛЫЙ СПИСОК ═══",
  regular: "═══ ОБЫЧНЫЕ СЕРВЕРА ═══",
};

function buildSubscription(items) {
  const lines = [
    "#profile-title: " + PROFILE_TITLE,
    "#profile-update-interval: " + Math.max(1, Math.round(UPDATE_INTERVAL_MIN / 60)),
    "#support-url: " + SUPPORT_URL,
    // Happ: замерять задержку при открытии подписки.
    // Сортировку по пингу не включаем — она перемешала бы группы с заголовками.
    "#subscription-ping-onopen-enabled: 1",
  ];
  let group = "";
  for (const item of items) {
    if (item.group && item.group !== group) {
      group = item.group;
      lines.push(separator(GROUP_TITLES[group] || group));
    }
    lines.push(item.uri);
  }
  return lines.join("\n") + "\n";
}

async function payload(request, base, env) {
  const items = await servers(base, env);
  // Свой ключ — если узнали пользователя; иначе старый общий, чтобы ничего не сломалось.
  const personal = await personalToken(request, env);
  const token = personal || LEGACY_SUB_TOKEN;
  const url = base + "/sub/" + token;
  return {
    title: PROFILE_TITLE,
    subscription_url: url,
    token: token,
    personal: Boolean(personal),
    happ: "happ://add/" + url,
    incy: "incy://add/" + url,
    demo: false,
    mode: "cloudflare",
    interval_min: UPDATE_INTERVAL_MIN,
    stats: { alive: items.length, checked: 0, updated_at: new Date().toISOString() },
    servers: items.map((item) => ({
      name: item.name,
      scheme: item.scheme,
      host: item.host,
      port: item.port,
      latency: null,
      best: false,
    })),
  };
}

/**
 * Telegram-бот без сервера: Telegram присылает апдейты сюда (webhook), а мы
 * отвечаем тем же ключом из D1, что и мини-приложение, — ссылка одна и та же.
 */
async function tgApi(env, method, body) {
  if (!env || !env.BOT_TOKEN) return null;
  try {
    const res = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    return await res.json();
  } catch (e) {
    return null;
  }
}

function escapeHtml(text) {
  return String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function startText(base, token) {
  return (
    "<b>Noyume VPN</b>\n\n" +
    "Ваша личная подписка — одна постоянная ссылка:\n" +
    "<code>" + escapeHtml(base + "/sub/" + token) + "</code>\n\n" +
    "Добавьте её в Happ или Incy: серверы обновляются автоматически."
  );
}

async function handleTelegram(request, env, base) {
  const secret = (env && env.TG_WEBHOOK_SECRET) || "";
  if (!secret) return new Response("webhook disabled", { status: 404 });
  if (request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== secret) {
    return new Response("forbidden", { status: 403 });
  }

  let update;
  try {
    update = await request.json();
  } catch (e) {
    return new Response("ok");
  }

  const msg = (update && (update.message || update.edited_message)) || null;
  if (!msg || !msg.chat || msg.chat.type !== "private" || !msg.text) return new Response("ok");

  const chatId = msg.chat.id;
  const command = String(msg.text).trim().split(/[\s@]/)[0].toLowerCase();
  const known = command === "/start" || command === "/help" || command === "/link" || command === "/app";
  const token = await tokenForOwner(env, "tg:" + String(chatId));

  if (!token) {
    await tgApi(env, "sendMessage", {
      chat_id: chatId,
      text: "Сервис временно недоступен, попробуйте через пару минут.",
    });
    return new Response("ok");
  }

  const reply = {
    chat_id: chatId,
    text: known ? startText(base, token) : "Напишите /start — пришлю вашу личную ссылку.",
    parse_mode: "HTML",
    link_preview_options: { is_disabled: true },
  };
  const keyboard = { inline_keyboard: [[{ text: "Открыть приложение", web_app: { url: base + "/" } }]] };

  let sent = await tgApi(env, "sendMessage", { ...reply, reply_markup: keyboard });
  if (!sent || !sent.ok) {
    // web_app-кнопка требует https и настроек мини-приложения — без неё шлём обычную ссылку.
    sent = await tgApi(env, "sendMessage", {
      ...reply,
      reply_markup: { inline_keyboard: [[{ text: "Открыть приложение", url: base + "/" }]] },
    });
  }
  if (!sent || !sent.ok) await tgApi(env, "sendMessage", reply);
  return new Response("ok");
}

function json(data, status) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...CORS },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const base = url.origin;

    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });

    if (path === "/" || path === "/app" || path === "/index.html") {
      return new Response(HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...CORS },
      });
    }

    if (path === "/tg" || path === "/tg/webhook") {
      if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
      return handleTelegram(request, env, base);
    }

    if (path === "/healthz" || path === "/health") return json({ ok: true, mode: "cloudflare" });
    if (path === "/api/subscription") return json(await payload(request, base, env));

    // Приём проверенного списка из GitHub Actions и его состояние.
    if (path === "/alive") {
      if (request.method === "GET") {
        // С токеном отдаём сам пул: по нему Actions перепроверяет старые серверы,
        // прежде чем добирать новые (так список не прыгает).
        if (request.headers.get("x-alive-token") === ALIVE_TOKEN) {
          const pool = await readAlivePool(env);
          return json(pool || { ok: false, reason: "пул пуст" });
        }
        const alive = await readAlive(env);
        return json(
          alive
            ? {
                ok: true,
                servers: alive.items.length,
                checked: alive.checked,
                updated_at: new Date(alive.updated_at).toISOString(),
              }
            : { ok: false, reason: "нет свежего проверенного списка" }
        );
      }
      if (request.headers.get("x-alive-token") !== ALIVE_TOKEN) return json({ error: "forbidden" }, 403);
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      let data;
      try {
        data = await request.json();
      } catch (e) {
        return json({ error: "bad json" }, 400);
      }
      const clean = (list) =>
        (Array.isArray(list) ? list : [])
          .filter(
            (uri) =>
              typeof uri === "string" && uri.length > 12 && uri.length < 4096 && uri.indexOf("://") > 0
          )
          .slice(0, 300);
      const white = clean(data.white);
      const regular = clean(data.regular);
      if (!white.length && !regular.length) return json({ error: "empty" }, 400);
      const saved = await saveAlive(env, { white, regular }, Number(data.checked) || 0);
      return json(
        saved ? { ok: true, white: white.length, regular: regular.length } : { error: "storage unavailable" },
        saved ? 200 : 503
      );
    }

    if (path === "/api/qr") {
      const qrToken = url.searchParams.get("token") || LEGACY_SUB_TOKEN;
      if (!(await tokenValid(env, qrToken))) return json({ error: "unknown subscription" }, 404);
      try {
        return new Response(qrSvg(base + "/sub/" + qrToken), {
          headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "no-store", ...CORS },
        });
      } catch (e) {
        return json({ error: "qr unavailable" }, 502);
      }
    }

    const sub = path.match(/^\/sub\/([^/]+)$/);
    if (sub) {
      if (!(await tokenValid(env, sub[1]))) {
        return new Response("unknown subscription", { status: 404, headers: { "Content-Type": "text/plain" } });
      }
      const items = await servers(base, env);
      if (!items.length) {
        return new Response("# серверы ещё собираются, попробуйте через пару минут\n", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Retry-After": "120", ...CORS },
        });
      }
      const body = buildSubscription(items);
      if (url.searchParams.get("format") === "base64") {
        return new Response(btoa(unescape(encodeURIComponent(body))), {
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...CORS },
        });
      }
      return new Response(body, {
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Profile-Update-Interval": String(Math.max(1, Math.round(UPDATE_INTERVAL_MIN / 60))),
          "Support-Url": SUPPORT_URL,
          "Subscription-Ping-Onopen-Enabled": "1",
          "Cache-Control": "no-store",
          ...CORS,
        },
      });
    }

    return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
  },
};
