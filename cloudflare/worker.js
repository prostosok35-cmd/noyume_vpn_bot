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
// ничего не публикуется в открытые файлы. Токен — секрет сайта ALIVE_TOKEN
// (Sites → Secrets); в репозитории он живёт тем же секретом (GitHub → Settings
// → Secrets and variables → Actions → ALIVE_TOKEN) для check-alive.yml.
// Возраст пула оцениваем градацией, а не «жив/пусто»: Actions ходит раз в
// 2 часа (плюс dispatch воркера). До 2 интервалов — живой, до 6 — устаревший
// (показываем «последняя проверка N ч назад»), дальше — неизвестный: не
// выдаём его как рабочий, но и не удаляем из D1.
const ALIVE_CHECK_INTERVAL_HOURS = 2;
const ALIVE_STALE_HOURS = ALIVE_CHECK_INTERVAL_HOURS * 2;
const ALIVE_UNKNOWN_HOURS = ALIVE_CHECK_INTERVAL_HOURS * 6;
const PROFILE_TITLE = "Noyume VPN";
// Кнопка поддержки в карточке подписки (Happ/Incy): ссылка на Telegram
// показывает иконку Telegram справа. Меняется здесь и в SUPPORT_URL (Python).
const SUPPORT_URL = "https://t.me/noyume_vpn_bot";
// Подписка привязана к аккаунту Telegram (id из initData), а не к ссылке-ключу.
// Бесплатно — 1 устройство. Каждое следующее: 10 звёзд на 30 дней
// (Telegram Stars, валюта XTR). Купленные слоты складываются и продлеваются.
const BASE_DEVICES = 1;
const SLOT_STARS = 10;
const SLOT_DAYS = 30;
// Подпись initData принимаем недельной давности: вкладка мини-приложения
// может быть открыта долго, а старые данные всё равно не нужны.
const INITDATA_MAX_AGE_SEC = 7 * 86400;
// «Последний визит» обновляем не чаще раза в 6 часов — D1 считает записи.
const LAST_SEEN_STEP_MS = 6 * 3600 * 1000;
const UPDATE_INTERVAL_MIN = 30;
const CACHE_TTL_SEC = 900;
const MAX_SERVERS = 150;
// 80% — белые списки, 20% — обычные публичные серверы. Чем строже доля белых,
// тем чаще пул остаётся полупустым: публичные конфиги живут часами.
const WHITE_SHARE = 0.8;
// TCP-порты не фильтруем заранее: рабочесть определяет проверка подключением.
// UDP-схемы (hysteria/tuic) этот чекер не проверяет.
// Если «мобильных» конфигов меньше этого числа — не выбрасываем остальной пул,
// а отдаём мобильные первыми и добиваем остальным: пустая подписка хуже,
// чем лишний нестандартный порт.
const MOBILE_MIN = 6;
// SNI российских сайтов из белых списков операторов: TLS к ним пропускают
// всегда, поэтому такие конфиги идут первыми. Google/YouTube в РФ замедляют,
// так что они ниже — как и любые «иностранные» SNI.
const RU_SNI = [
  "gosuslugi", "vk.com", "userapi", "mail.ru", "ok.ru", "sber", "ozon",
  "wildberries", "avito", "yandex", "ya.ru", "mts.ru", "beeline", "megafon",
  "tele2", "rt.ru", "tinkoff", "alfabank", "2gis", "kinopoisk", "dns-shop",
];
// Популярные иностранные SNI: часто проходят, но в РФ их могут замедлять.
const PREFERRED_SNI = [
  "google", "gstatic", "googleapis", "youtube",
  "microsoft", "windowsupdate", "live.com", "bing",
  "apple", "icloud", "mzstatic",
  "cloudflare", "cdn",
];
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
  // Вторая мобильная подписка igareck (150 CIDR-конфигов): в основном
  // репозитории файл удалён (404), но в форках сохранился, и адреса там
  // другие — именно их и проверяет телефон.
  "https://raw.githubusercontent.com/RuslanStrogov/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
  "https://raw.githubusercontent.com/SeamniZ/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
  "https://raw.githubusercontent.com/artembsk/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile-2.txt",
  // Не белый список, но мобильные конфиги: живыми их всё равно оставит проверка.
  IGARECK + "BLACK_VLESS_RUS_mobile.txt",
  // Подписка под белые списки, пересобирается каждый час: свежие адреса
  // появляются быстрее, чем в статических сборниках.
  "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
  // Большие белые сборники: в них есть другие адреса из сетей 82.202.*
  // (Lime: 82.202.179.107, Aetris: 82.202.181.16) и запас белых узлов.
  "https://raw.githubusercontent.com/ksenkovsolo/HardVPN-bypass-WhiteLists-/main/vpn-lte/WHITELIST-ALL.txt",
  "https://raw.githubusercontent.com/LimeHi/LimeVPN/main/whitelist.txt",
  "https://raw.githubusercontent.com/flaafix/AetrisVPN-white-list-lite/main/AetrisVPN.txt",
  "https://raw.githubusercontent.com/kort0881/vpn-checker-backend/main/checked/RU_Best/ru_white_all_WHITE.txt",
  // Добавлены 09.12.2026: старые 20 источников давали всего ~810 уникальных
  // адресов, и телефон упирался в них. Эти пять дают ещё ~4400 адресов,
  // тоже собранных под белые списки РФ. Проверено: файлы живые и отдают
  // vless-ссылки. goida и PulseProxy — большие сборники, у них квота
  // на источник отсекает хвост, а не голову.
  "https://raw.githubusercontent.com/whoahaow/rjsxrd/refs/heads/main/githubmirror/bypass/bypass-all.txt",
  "https://raw.githubusercontent.com/Hidashimora/free-vpn-anti-rkn/main/configs/30.txt",
  "https://raw.githubusercontent.com/aneek0/goida-vpn-configs/main/githubmirror/26.txt",
  "https://raw.githubusercontent.com/indelingDanil/MyAppVPN-subs/output/mobile.txt",
  "https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/30.txt",
];

// Обычные публичные сборники — только для группы «обычные серверы».
// Список широкий намеренно: телефон берёт кандидатов через /candidates, а
// бесплатные серверы живут часами, поэтому чем больше источников, тем больше
// пройдёт проверку с сети оператора.
const REGULAR_SOURCES = [
  "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
  "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
  "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
  "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
  "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
  "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
  "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
  "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
  "https://raw.githubusercontent.com/freefq/free/master/v2",
  "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
];

const SUPPORTED = new Set(["vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic"]);

// Внешний CORS не нужен: страница и подписка живут на одном домене, а Happ
// и Incy — нативные клиенты, они CORS не проверяют. Открытый `*` позволял
// любому сайту дёргать API от имени посетителя.
const BASE_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

const SUB_TOKEN_RE = /^[A-Za-z0-9_-]{16,64}$/;

// Защита от флуда: лимиты в памяти изолята (best-effort, на каждый контейнер).
const RATE_PER_MIN = {
  "/api/subscription": 60,
  "/api/buy": 6,
  "/api/device/revoke": 12,
  "/api/qr": 30,
  "/alive": 30,
  "/candidates": 20,
  "/tg": 60,
  "/cron/check": 6,
  "/ping": 12,
};
const rateHits = new Map();

/** true — запрос пропускаем, false — пора ответить 429. */
function allowRequest(key, limit, windowMs) {
  const now = Date.now();
  const hit = rateHits.get(key);
  if (!hit || now - hit.start >= windowMs) {
    if (rateHits.size > 20000) rateHits.clear();
    else if (rateHits.size > 4096) {
      for (const [k, v] of rateHits) if (now - v.start >= windowMs) rateHits.delete(k);
    }
    rateHits.set(key, { start: now, count: 1 });
    return true;
  }
  hit.count += 1;
  return hit.count <= limit;
}

function clientIp(request) {
  return String(request.headers.get("CF-Connecting-IP") || "local").slice(0, 64);
}

/** Тело больше лимита не читаем: экономим CPU и память воркера. */
function bodyTooLarge(request, limit) {
  const length = Number(request.headers.get("Content-Length") || 0);
  return Number.isFinite(length) && length > limit;
}

/**
 * Читает JSON, обрывая поток, как только он больше limit. Одного заголовка
 * Content-Length мало: запрос может прийти без него (chunked) и большим.
 */
async function readJsonLimited(request, limit) {
  if (bodyTooLarge(request, limit)) return { tooLarge: true };
  if (!request.body) return { data: null };
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        try {
          await reader.cancel();
        } catch (e) {
          /* поток уже закрыт */
        }
        return { tooLarge: true };
      }
      chunks.push(value);
    }
  } catch (e) {
    return { bad: true };
  }
  const merged = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { data: JSON.parse(new TextDecoder().decode(merged)) };
  } catch (e) {
    return { bad: true };
  }
}

/** Токен служебных операций: секрет сайта ALIVE_TOKEN. */
function aliveToken(env) {
  return (env && env.ALIVE_TOKEN) || "";
}

/** Токен служебных запросов: Authorization: Bearer (старый X-Alive-Token ещё принимаем). */
function isAliveRequest(request, env) {
  const expected = aliveToken(env);
  if (!expected) return false;
  const auth = request.headers.get("Authorization") || "";
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (m && m[1] === expected) return true;
  // Совместимость с уже установленными Termux/старыми скриптами.
  return request.headers.get("x-alive-token") === expected;
}

// Внешний запуск проверки конфигов. С конца октября 2026 GitHub массово
// теряет события schedule (0 запусков при правильном cron), поэтому воркер
// сам дёргает workflow_dispatch, когда пул устарел. Нужен секрет сайта
// GH_DISPATCH_TOKEN — токен GitHub с правом Actions: write на этот репозиторий.
const GH_OWNER = "prostosok35-cmd";
const GH_REPO = "noyume_vpn_bot";
const GH_WORKFLOW = "check-alive.yml";
const GH_REF = "main";
const REFRESH_EVERY_MS = 50 * 60 * 1000;
// Actions по расписанию ходит раз в 2 часа. Если heartbeat нет дольше двух
// интервалов — значит проверки замолчали, даже если сайт ещё отвечает старым пулом.
const HEARTBEAT_INTERVAL_MIN = 120;
const HEARTBEAT_STALE_MS = 2 * HEARTBEAT_INTERVAL_MIN * 60 * 1000;
const ALERT_EVERY_MS = 3 * 60 * 60 * 1000;

let lastDispatchAttempt = 0;

// Монитор без Cron Trigger: Cloudflare не даёт включить расписание этого
// воркера, а GitHub schedule массово теряет запуски. Поэтому сторож живёт на
// обычном трафике сайта — в приложении и при каждом обновлении подписки в
// Happ. Не чаще раза в 10 минут, в фоне: ответ страницы не задерживается.
const INLINE_MONITOR_EVERY_MS = 10 * 60 * 1000;
let lastInlineMonitor = 0;

function scheduleMonitor(env, ctx) {
  if (!env || !env.DB || !ctx || !ctx.waitUntil) return;
  const now = Date.now();
  if (now - lastInlineMonitor < INLINE_MONITOR_EVERY_MS) return;
  lastInlineMonitor = now;
  ctx.waitUntil(monitor(env, false).catch(() => {}));
}

/** Запускает проверку в GitHub Actions. force — без суточной/часовой паузы. */
async function dispatchCheck(env, force) {
  const token = (env && env.GH_DISPATCH_TOKEN) || "";
  if (!token) return { ok: false, reason: "no token" };
  if (!env || !env.DB) return { ok: false, reason: "no db" };
  try {
    await ensureSubs(env);
    const now = Date.now();
    if (!force) {
      if (now - lastDispatchAttempt < REFRESH_EVERY_MS) return { ok: true, skipped: true };
      const row = await env.DB.prepare("SELECT v FROM meta WHERE k = ?").bind("dispatch_at").first();
      if (row && now - Number(row.v) < REFRESH_EVERY_MS) return { ok: true, skipped: true };
    }
    // Даже force не должен позволять одному пользователю жечь минуты Actions:
    // не больше 6 запусков в час на весь воркер.
    const rl = await rateLimit(env, "dispatch", 6, 3600 * 1000);
    if (!rl.ok) return { ok: true, skipped: true, reason: "rate limit", count: rl.count };
    lastDispatchAttempt = now;
    // Отметку ставим до запроса: параллельные изоляты не запустят десяток прогонов.
    await env.DB.prepare(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"
    )
      .bind("dispatch_at", String(now))
      .run();
    const res = await fetch(
      "https://api.github.com/repos/" + GH_OWNER + "/" + GH_REPO + "/actions/workflows/" + GH_WORKFLOW + "/dispatches",
      {
        method: "POST",
        headers: {
          Authorization: "Bearer " + token,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "noyume-vpn-worker",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ref: GH_REF }),
      }
    );
    // 204 — запуск создан. Иначе отдаём текст ошибки GitHub (там нет секретов),
    // чтобы поломку токена было видно прямо из /cron/check.
    let detail = "";
    if (res.status !== 204) {
      try {
        detail = (await res.text()).slice(0, 200);
      } catch (e) {
        detail = "";
      }
    }
    await metaSet(env, "dispatch_status", String(res.status));
    await metaSet(env, "dispatch_error", res.status === 204 ? "" : detail || "");
    return { ok: res.status === 204, status: res.status, detail: detail || undefined };
  } catch (e) {
    try {
      await metaSet(env, "dispatch_status", "network");
      await metaSet(env, "dispatch_error", String((e && e.message) || e).slice(0, 200));
    } catch (ignored) {
      /* нечего записывать */
    }
    return { ok: false, reason: "network" };
  }
}

/** Когда таблица пула обновлялась в последний раз. null — таблицы нет или D1 не ответил. */
async function tableAge(env, table) {
  try {
    const row = await env.DB.prepare("SELECT updated_at FROM " + table + " WHERE id = 1").first();
    const updated = Number(row && row.updated_at) || 0;
    return updated || null;
  } catch (e) {
    return null;
  }
}

/** Кому слать алерт: владельцу первого ключа в D1 или ALERT_CHAT_ID. */
async function alertAdmin(env, text) {
  await ensureSubs(env);
  let chat = "";
  try {
    const row = await env.DB.prepare(
      "SELECT owner FROM subs WHERE owner LIKE 'tg:%' ORDER BY created_at LIMIT 1"
    ).first();
    if (row && row.owner) chat = String(row.owner).slice(3);
  } catch (e) {
    chat = "";
  }
  if (!chat && env && env.ALERT_CHAT_ID) chat = String(env.ALERT_CHAT_ID);
  if (!chat) return { ok: false, reason: "no admin" };
  const res = await tgApi(env, "sendMessage", {
    chat_id: chat,
    text: text,
    parse_mode: "HTML",
    disable_web_page_preview: true,
  });
  return {
    ok: Boolean(res && res.ok),
    detail: res && res.description ? String(res.description).slice(0, 120) : undefined,
  };
}

/**
 * Deadman's switch: проверяет, не замолчал ли Actions, и шлёт алерт админу.
 * dry=1 — только посчитать состояние, без Telegram (для проверки).
 */
async function monitor(env, dry) {
  if (!env || !env.DB) return { ok: false, reason: "no db" };
  await ensureSubs(env);
  const now = Date.now();
  const hbTs = Number(await metaGet(env, "heartbeat_ts")) || 0;
  const hbAge = hbTs ? now - hbTs : 0;
  const hbOk = String((await metaGet(env, "heartbeat_ok")) || "") === "1";
  const dispatchStatus = await metaGet(env, "dispatch_status");
  const dispatchError = await metaGet(env, "dispatch_error");
  let reason = "";
  // Просроченный/отозванный GH-токен важнее возраста пула: dispatch уже
  // не работает, и без отдельной ветки это всплыло бы только через 4 часа.
  if (dispatchStatus === "401" || dispatchStatus === "403") {
    reason =
      "dispatch Actions отвечает " +
      dispatchStatus +
      (dispatchError ? ": " + dispatchError : "");
  } else if (!hbTs) {
    // После деплоя первый heartbeat придёт только со следующим прогоном
    // Actions. Не паникуем, пока пул ещё свежий; через 4 часа — алерт.
    const autoAge = Date.now() - (Number(await tableAge(env, "alive")) || 0);
    if (autoAge < HEARTBEAT_STALE_MS) {
      return {
        ok: true,
        waiting: true,
        heartbeat_age_min: null,
        dispatch_status: dispatchStatus || undefined,
      };
    }
    reason = "heartbeat ещё не приходил";
  } else if (hbAge > HEARTBEAT_STALE_MS) {
    reason =
      "Actions молчит " +
      Math.round(hbAge / 3600000) +
      " ч (последний heartbeat " +
      new Date(hbTs).toISOString() +
      ")";
  } else if (!hbOk) {
    reason = "последний прогон Actions завершился ошибкой";
  }
  const state = {
    ok: !reason,
    reason: reason || undefined,
    heartbeat_age_min: hbTs ? Math.round(hbAge / 60000) : null,
    heartbeat_ok: hbOk,
    dispatch_status: dispatchStatus || undefined,
  };
  if (!reason) return state;
  if (dry) return { ...state, alerted: false, dry: true };
  const lastAlert = Number(await metaGet(env, "alert_at")) || 0;
  if (now - lastAlert < ALERT_EVERY_MS) {
    return { ...state, alerted: false, throttled: true };
  }
  const text =
    "<b>Noyume VPN: проверка Actions</b>\n" +
    escapeHtml(reason) +
    "\n\nПодписка работает на прошлом пуле. Проверьте GitHub Actions и GH_DISPATCH_TOKEN.";
  const sent = await alertAdmin(env, text);
  if (sent.ok) await metaSet(env, "alert_at", String(now));
  return {
    ...state,
    alerted: sent.ok,
    alert_error: sent.ok ? undefined : sent.reason || sent.detail,
  };
}

/** Пул старше 50 минут — запускаем проверку в фоне, ответ не задерживаем. */
async function refreshIfStale(env) {
  if (!env || !env.DB) return;
  // Actions обновляет только свой пул (alive), телефонный (alive_phone) — Termux.
  // Решает свежесть alive, но если этой таблицы ещё нет (первый прогон) или D1
  // не ответил, смотрим телефонный пул: так отсутствие таблицы больше не
  // блокирует запуск проверки навсегда.
  const auto = await tableAge(env, "alive");
  const phone = await tableAge(env, "alive_phone");
  const freshest = auto !== null ? auto : phone;
  if (freshest !== null && Date.now() - freshest < REFRESH_EVERY_MS) return;
  await dispatchCheck(env, false);
}

/** Случайный ключ подписки: 128 бит в hex, угадать нельзя. */
function newToken() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function utf8(text) {
  return new TextEncoder().encode(text);
}

function toHex(buffer) {
  const bytes = new Uint8Array(buffer);
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

async function hmacSha256(keyBytes, msgBytes) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return crypto.subtle.sign("HMAC", key, msgBytes);
}

function sameHex(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * Аккаунт Telegram из initData — только после проверки подписи ботом.
 * Подпись: HMAC-SHA256(ключ = HMAC-SHA256("WebAppData", токен бота), данные).
 * Без проверки любой, зная чужой id, забрал бы чужую подписку.
 */
async function verifiedTelegram(request, env) {
  const raw = request.headers.get("X-Telegram-Init-Data") || "";
  const botToken = (env && env.BOT_TOKEN) || "";
  if (!raw || !botToken) return null;

  let params;
  try {
    params = new URLSearchParams(raw);
  } catch (e) {
    return null;
  }
  const hash = String(params.get("hash") || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hash)) return null;

  const secret = await hmacSha256(utf8("WebAppData"), utf8(botToken));
  const pairs = [];
  for (const [key, value] of params) if (key !== "hash") pairs.push([key, value]);
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  // Новые клиенты добавляют поле signature — часть библиотек исключает его
  // из проверки, часть нет. Принимаем оба варианта.
  let ok = false;
  for (const skip of [null, "signature"]) {
    const text = pairs
      .filter((pair) => pair[0] !== skip)
      .map((pair) => pair[0] + "=" + pair[1])
      .join("\n");
    if (sameHex(toHex(await hmacSha256(secret, utf8(text))), hash)) {
      ok = true;
      break;
    }
  }
  if (!ok) return null;

  const authDate = Number(params.get("auth_date") || 0);
  const nowSec = Date.now() / 1000;
  if (!authDate || nowSec - authDate > INITDATA_MAX_AGE_SEC || authDate - nowSec > 300) return null;

  let user;
  try {
    user = JSON.parse(params.get("user") || "{}");
  } catch (e) {
    return null;
  }
  if (!user || !user.id) return null;

  return {
    id: String(user.id).slice(0, 24),
    name: [user.first_name, user.last_name].filter(Boolean).join(" ").slice(0, 60),
    username: String(user.username || "").slice(0, 40),
  };
}

/** Идентификатор этого устройства (страница хранит его в localStorage). */
function deviceId(request) {
  const raw = (request.headers.get("X-Device-Id") || "").trim();
  return SUB_TOKEN_RE.test(raw) ? raw : "";
}

/** Понятная подпись устройства: «iPhone», «Android», «Desktop» от Telegram. */
function deviceLabel(request) {
  const raw = (request.headers.get("X-Device-Name") || "").trim();
  // Буквы любых алфавитов: страница присылает «Компьютер»/«Браузер».
  return /^[\p{L}\p{N} .()\-]{1,40}$/u.test(raw) ? raw : "";
}

// Схему создаём один раз на изолят: DDL на каждом запросе — лишние запросы к D1.
let schemaReady = false;

async function ensureSubs(env) {
  if (schemaReady) return;
  // Один batch вместо пяти последовательных DDL: D1 на бесплатном плане
  // чувствителен к числу обращений, а схема создаётся один раз на изолят.
  const ddl = [
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS subs (token TEXT PRIMARY KEY, owner TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, last_seen INTEGER)"
    ),
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS devices (telegram_id TEXT NOT NULL, device TEXT NOT NULL, token TEXT NOT NULL, label TEXT, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (telegram_id, device))"
    ),
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS slots (charge_id TEXT PRIMARY KEY, telegram_id TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, stars INTEGER NOT NULL)"
    ),
    env.DB.prepare(
      "CREATE INDEX IF NOT EXISTS slots_tg ON slots (telegram_id, expires_at)"
    ),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)"),
    env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS rate_limit (key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL)"
    ),
  ];
  try {
    await env.DB.batch(ddl);
  } catch (e) {
    // Если batch в этом окружении не поддержан — не оставляем сайт без схемы.
    for (const statement of ddl) await statement.run();
  }
  schemaReady = true;
}

/** Чтение/запись служебных отметок в meta. */
async function metaGet(env, key) {
  try {
    const row = await env.DB.prepare("SELECT v FROM meta WHERE k = ?").bind(key).first();
    return row && row.v !== undefined ? String(row.v) : "";
  } catch (e) {
    return "";
  }
}

async function metaSet(env, key, value) {
  try {
    await env.DB.prepare(
      "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v"
    )
      .bind(key, String(value))
      .run();
  } catch (e) {
    /* D1 недоступен — монитор просто не увидит отметку */
  }
}

/** Fixed-window лимит в D1: переживает изолят и ретраи. */
async function rateLimit(env, key, limit, windowMs) {
  const now = Date.now();
  const windowStart = Math.floor(now / windowMs) * windowMs;
  await env.DB.prepare(
    "INSERT INTO rate_limit (key, window_start, count) VALUES (?, ?, 1) " +
      "ON CONFLICT(key) DO UPDATE SET " +
      "count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END, " +
      "window_start = excluded.window_start"
  )
    .bind(key, windowStart)
    .run();
  const row = await env.DB.prepare(
    "SELECT window_start, count FROM rate_limit WHERE key = ?"
  )
    .bind(key)
    .first();
  const count = row && Number(row.window_start) === windowStart ? Number(row.count) || 0 : 1;
  return { ok: count <= limit, count: count };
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

/** Сколько дополнительных устройств оплачено сейчас (слоты живут 30 дней). */
async function activeSlots(env, telegramId) {
  try {
    const row = await env.DB.prepare(
      "SELECT COUNT(*) AS n, MAX(expires_at) AS until FROM slots WHERE telegram_id = ? AND expires_at > ?"
    )
      .bind(telegramId, Date.now())
      .first();
    return { count: Number(row && row.n) || 0, until: Number(row && row.until) || 0 };
  } catch (e) {
    return { count: 0, until: 0 };
  }
}

/** Лимит устройств: 1 бесплатно + докупленные. */
async function deviceLimit(env, telegramId) {
  const slots = await activeSlots(env, telegramId);
  return BASE_DEVICES + slots.count;
}

/**
 * Ключ для устройства в аккаунте Telegram.
 * Первое устройство забирает уже существующий ключ аккаунта (tg:<id>) — ссылка,
 * которую человек уже добавил в Happ, не меняется. Каждое следующее получает
 * собственный ключ, поэтому устройство можно отвязать, не трогая остальные.
 */
async function issueForTelegram(env, account, device, label, restore) {
  if (!env || !env.DB || !device) return { token: "", reason: "unavailable" };
  try {
    await ensureSubs(env);
    const tgId = account.id;
    const existing = await env.DB.prepare(
      "SELECT token, revoked, last_seen FROM devices WHERE telegram_id = ? AND device = ?"
    )
      .bind(tgId, device)
      .first();

    const active = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM devices WHERE telegram_id = ? AND revoked = 0"
    )
      .bind(tgId)
      .first();
    const used = Number(active && active.n) || 0;
    const limit = await deviceLimit(env, tgId);

    if (existing && Number(existing.revoked) === 0) {
      if (Date.now() - (Number(existing.last_seen) || 0) > LAST_SEEN_STEP_MS) {
        await env.DB.prepare("UPDATE devices SET last_seen = ? WHERE telegram_id = ? AND device = ?")
          .bind(Date.now(), tgId, device)
          .run();
      }
      return { token: existing.token };
    }
    // Устройство удалили сами. Пассивная загрузка страницы не должна молча
    // возвращать его и снова занимать слот — только явная кнопка «Подключить».
    if (existing && Number(existing.revoked) === 1 && !restore) {
      return { token: "", reason: "removed" };
    }
    if (used >= limit) return { token: "", reason: "limit" };

    if (existing) {
      // Отвязанное устройство возвращается по той же ссылке — ключ не меняем.
      await env.DB.prepare("UPDATE devices SET revoked = 0, last_seen = ? WHERE telegram_id = ? AND device = ?")
        .bind(Date.now(), tgId, device)
        .run();
      await env.DB.prepare("INSERT OR IGNORE INTO subs (token, owner, created_at, last_seen) VALUES (?, ?, ?, ?)")
        .bind(existing.token, "tg:" + tgId + ":" + device, Date.now(), Date.now())
        .run();
      return { token: existing.token };
    }

    // Булево «основное устройство» — единственный ключ без суффикса устройства.
    const token =
      used === 0
        ? await tokenForOwner(env, "tg:" + tgId)
        : await tokenForOwner(env, "tg:" + tgId + ":" + device);
    if (!token) return { token: "", reason: "unavailable" };

    const now = Date.now();
    if (existing) {
      await env.DB.prepare(
        "UPDATE devices SET token = ?, revoked = 0, last_seen = ? WHERE telegram_id = ? AND device = ?"
      )
        .bind(token, now, tgId, device)
        .run();
    } else {
      await env.DB.prepare(
        "INSERT OR REPLACE INTO devices (telegram_id, device, token, label, created_at, last_seen, revoked) VALUES (?, ?, ?, ?, ?, ?, 0)"
      )
        .bind(tgId, device, token, String(label || "").slice(0, 40), now, now)
        .run();
    }

    // Параллельные запросы могли проскочить проверку лимита — перепроверяем.
    const after = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM devices WHERE telegram_id = ? AND revoked = 0"
    )
      .bind(tgId)
      .first();
    if (Number(after && after.n) > limit) {
      await env.DB.prepare("UPDATE devices SET revoked = 1 WHERE telegram_id = ? AND device = ?")
        .bind(tgId, device)
        .run();
      return { token: "", reason: "limit" };
    }
    return { token };
  } catch (e) {
    return { token: "", reason: "unavailable" };
  }
}

/**
 * Удаляет устройство из аккаунта и освобождает слот.
 * Удалить можно любое устройство, включая текущее и основное: после удаления
 * его ссылка перестаёт работать. Основной ключ общий с ботом, поэтому его
 * строка в subs удаляется — при следующем открытии приложения выдастся новый.
 */
async function revokeDevice(env, telegramId, device) {
  if (!env || !env.DB || !device) return { ok: false, reason: "unknown" };
  try {
    await ensureSubs(env);

    const row = await env.DB.prepare(
      "SELECT token FROM devices WHERE telegram_id = ? AND device = ?"
    )
      .bind(telegramId, device)
      .first();
    if (!row) return { ok: false, reason: "unknown" };
    const owner = await env.DB.prepare("SELECT owner FROM subs WHERE token = ?").bind(row.token).first();
    const primary = Boolean(owner && String(owner.owner) === "tg:" + telegramId);

    // Строку не удаляем: помечаем отвязанной, чтобы пассивный запрос страницы
    // не создал её заново. Слот при этом свободен — считаются только revoked = 0.
    await env.DB.prepare("UPDATE devices SET revoked = 1, last_seen = ? WHERE telegram_id = ? AND device = ?")
      .bind(Date.now(), telegramId, device)
      .run();

    if (primary) {
      // Основной ключ общий с ботом: удаляем и его, чтобы старая ссылка умерла.
      await env.DB.prepare("DELETE FROM subs WHERE token = ? AND owner = ?")
        .bind(row.token, "tg:" + telegramId)
        .run();
    }
    return { ok: true, primary };
  } catch (e) {
    return { ok: false, reason: "unknown" };
  }
}

/** Активные устройства аккаунта: по порядку добавления, текущее отмечено. */
async function deviceSummary(env, telegramId, currentToken) {
  const limit = await deviceLimit(env, telegramId);
  const slots = await activeSlots(env, telegramId);
  let rows = [];
  try {
    const res = await env.DB.prepare(
      "SELECT device, token, label, created_at, last_seen FROM devices WHERE telegram_id = ? AND revoked = 0 ORDER BY created_at ASC, device ASC"
    )
      .bind(telegramId)
      .all();
    rows = (res && res.results) || [];
  } catch (e) {
    rows = [];
  }
  const items = rows.map((row, index) => ({
    id: row.device,
    label: row.label || "",
    created_at: Number(row.created_at) || 0,
    last_seen: Number(row.last_seen) || 0,
    current: Boolean(currentToken && row.token === currentToken),
    primary: index === 0,
  }));
  return {
    limit,
    used: items.length,
    extra: slots.count,
    paid_until: slots.until ? new Date(slots.until).toISOString() : "",
    price_stars: SLOT_STARS,
    days: SLOT_DAYS,
    items,
  };
}

/**
 * Состояние ключа подписки: существует ли, не отвязано ли устройство и
 * укладывается ли оно в оплаченный лимит.
 */
async function subState(env, token) {
  if (!token) return { ok: false, reason: "unknown" };
  if (token === LEGACY_SUB_TOKEN) return { ok: true, legacy: true };
  if (!env || !env.DB || !SUB_TOKEN_RE.test(token)) return { ok: false, reason: "unknown" };
  try {
    await ensureSubs(env);
    const row = await env.DB.prepare("SELECT owner, last_seen FROM subs WHERE token = ?").bind(token).first();
    if (!row) return { ok: false, reason: "unknown" };
    if (Date.now() - (Number(row.last_seen) || 0) > LAST_SEEN_STEP_MS) {
      await env.DB.prepare("UPDATE subs SET last_seen = ? WHERE token = ?").bind(Date.now(), token).run();
    }

    const owner = String(row.owner || "");
    const match = /^tg:(\d{1,24}):([A-Za-z0-9_-]{16,64})$/.exec(owner);
    if (match) {
      const dev = await env.DB.prepare(
        "SELECT revoked, created_at FROM devices WHERE telegram_id = ? AND device = ?"
      )
        .bind(match[1], match[2])
        .first();
      if (!dev) return { ok: false, reason: "unknown" };
      if (Number(dev.revoked)) return { ok: false, reason: "revoked" };
      const older = await env.DB.prepare(
        "SELECT COUNT(*) AS n FROM devices WHERE telegram_id = ? AND revoked = 0 AND created_at < ?"
      )
        .bind(match[1], Number(dev.created_at) || 0)
        .first();
      const limit = await deviceLimit(env, match[1]);
      if (Number(older && older.n) >= limit) return { ok: false, reason: "limit" };
    }
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: "unknown" };
  }
}

/**
 * Счёт на дополнительное устройство в звёздах Telegram (XTR).
 * Ссылку открывает мини-приложение (openInvoice) или кнопка в боте.
 */
async function slotInvoiceLink(env, telegramId) {
  const payload = "slot:" + telegramId + ":" + newToken().slice(0, 10);
  const res = await tgApi(env, "createInvoiceLink", {
    title: "Noyume VPN · ещё одно устройство",
    description:
      "Дополнительное устройство для вашей подписки на " + SLOT_DAYS + " дней. Лимит вырастет сразу после оплаты.",
    payload: payload,
    currency: "XTR",
    prices: [{ label: "Ещё одно устройство · " + SLOT_DAYS + " дней", amount: SLOT_STARS }],
  });
  return res && res.ok ? String(res.result || "") : "";
}

/** Засчитывает оплату: слот живёт 30 дней, продление прибавляется к текущему сроку. */
async function addSlot(env, telegramId, chargeId, stars) {
  if (!env || !env.DB) return { ok: false };
  try {
    await ensureSubs(env);
    const row = await env.DB.prepare("SELECT MAX(expires_at) AS until FROM slots WHERE telegram_id = ?")
      .bind(telegramId)
      .first();
    const now = Date.now();
    const base = Math.max(now, Number(row && row.until) || 0);
    const expires = base + SLOT_DAYS * 86400 * 1000;
    const res = await env.DB.prepare(
      "INSERT OR IGNORE INTO slots (charge_id, telegram_id, created_at, expires_at, stars) VALUES (?, ?, ?, ?, ?)"
    )
      .bind(chargeId, telegramId, now, expires, stars)
      .run();
    const saved = res && res.meta ? Number(res.meta.changes) > 0 : true;
    return { ok: true, saved, expires_at: expires };
  } catch (e) {
    return { ok: false };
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
.dot{width:7px;height:7px;border-radius:50%;background:#4ade80;box-shadow:0 0 0 4px rgba(74,222,128,.15);animation:breath 3s ease-in-out infinite}
.dot.bad{background:#f87171;box-shadow:0 0 0 4px rgba(248,113,113,.15);animation:none}
@keyframes breath{0%,100%{opacity:.8;box-shadow:0 0 0 3px rgba(74,222,128,.16)}50%{opacity:1;box-shadow:0 0 0 7px rgba(74,222,128,.04)}}
.card{background:linear-gradient(180deg,rgba(255,255,255,.085),rgba(255,255,255,.028));
border:1px solid var(--line);border-radius:var(--radius);backdrop-filter:blur(16px);
box-shadow:0 18px 44px rgba(4,6,20,.55);padding:18px}
.label{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin-bottom:10px}
.key{display:flex;align-items:center;gap:10px}
.key-text{flex:1;min-width:0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;
color:#d7dcff;background:rgba(4,6,20,.45);border:1px solid rgba(167,139,250,.18);border-radius:14px;
padding:12px 13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.icon-btn{flex:none;width:42px;height:42px;border-radius:14px;border:1px solid var(--line);
background:rgba(255,255,255,.06);color:var(--ink);font-size:17px;cursor:pointer;display:grid;place-items:center;
transition:transform .12s ease,background .12s ease}
.icon-btn:active{transform:scale(.94);background:rgba(255,255,255,.12)}
.actions{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px}
.btn{display:flex;align-items:center;justify-content:center;height:50px;border-radius:16px;font-size:14.5px;
font-weight:600;text-decoration:none;color:#fff;border:1px solid transparent;transition:transform .12s ease,filter .12s ease}
.btn:active{transform:scale(.975)}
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
.stat b.good{color:#86efac}
.stat b.mid{color:#fcd34d}
.stat b.slow{color:#fca5a5}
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
.ping{flex:none;font-size:12px;font-weight:600;padding:6px 10px;border-radius:999px;background:rgba(74,222,128,.12);color:#86efac}
.ping.mid{background:rgba(251,191,36,.13);color:#fcd34d}
.ping.slow{background:rgba(248,113,113,.13);color:#fca5a5}
.ping.na{background:rgba(255,255,255,.06);color:var(--muted)}
.empty{padding:26px 18px;text-align:center;color:var(--muted);font-size:13px;line-height:1.6;
border:1px dashed rgba(167,139,250,.28);border-radius:18px}
footer{margin-top:24px;text-align:center;font-size:11.5px;color:var(--muted);line-height:1.6}
.toast{position:fixed;left:50%;bottom:26px;transform:translate(-50%,20px);opacity:0;background:rgba(12,16,44,.94);
border:1px solid var(--line);color:var(--ink);padding:11px 18px;border-radius:999px;font-size:13px;
transition:.22s ease;pointer-events:none;z-index:9}
.toast.show{opacity:1;transform:translate(-50%,0)}
.skeleton{height:54px;border-radius:16px;background:linear-gradient(90deg,rgba(255,255,255,.04),rgba(255,255,255,.1),rgba(255,255,255,.04));background-size:220% 100%;animation:sh 1.4s infinite}
@keyframes sh{from{background-position:120% 0}to{background-position:-120% 0}}
.who{font-size:13.5px;font-weight:650;margin-bottom:6px}
.dev-count{font-size:12.5px;color:var(--muted);margin-bottom:12px;line-height:1.5}
.dev-list{display:flex;flex-direction:column;gap:8px;margin-bottom:12px}
.dev{display:flex;align-items:center;gap:10px;padding:11px 12px;border-radius:14px;background:rgba(255,255,255,.05);border:1px solid rgba(167,139,250,.14)}
.dev-main{flex:1;min-width:0}
.dev-name{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.dev-sub{font-size:11px;color:var(--muted);margin-top:2px}
.dev .badge{font-size:10px;font-weight:700;color:#0a0f2e;background:linear-gradient(135deg,#4ade80,#22c55e);padding:3px 8px;border-radius:999px}
.dev button{flex:none;background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.35);color:#ffb4b4;border-radius:10px;padding:6px 10px;font-size:11.5px;cursor:pointer}
.buy-btn{width:100%;margin-top:4px}
.buy-btn[disabled]{opacity:.55}
.login-card{display:none}
.login-card p{margin:0 0 4px;font-size:13px;line-height:1.55;color:var(--muted)}
/* ---- art, backgrounds and surface effects ---- */
body::after{content:"";position:fixed;inset:0;z-index:-2;pointer-events:none;
background:url('/art/bg.webp') center 16%/cover no-repeat;opacity:.19;filter:saturate(.9) blur(1.5px);
-webkit-mask-image:linear-gradient(180deg,#000 0%,rgba(0,0,0,.6) 52%,transparent 100%);
mask-image:linear-gradient(180deg,#000 0%,rgba(0,0,0,.6) 52%,transparent 100%)}
html::after{content:"";position:fixed;inset:0;z-index:6;pointer-events:none;opacity:.045;mix-blend-mode:overlay;
background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.8' numOctaves='2'/%3E%3C/filter%3E%3Crect width='160' height='160' filter='url(%23n)'/%3E%3C/svg%3E")}
main{z-index:1}
.logo{background-image:url('/art/avatar.webp');background-size:cover;background-position:50% 38%;
background-color:#6d5efc;border:1px solid rgba(216,180,254,.55);
box-shadow:0 8px 22px rgba(109,94,252,.45),0 0 0 4px rgba(168,85,247,.12)}
.hero{position:relative;isolation:isolate;overflow:hidden;display:flex;align-items:center;
min-height:236px;margin-bottom:14px;border-radius:26px;border:1px solid rgba(192,132,252,.3);
background:linear-gradient(130deg,#1b1042 0%,#2a1060 46%,#0b0820 100%);
box-shadow:0 22px 56px rgba(3,4,18,.65),inset 0 1px 0 rgba(255,255,255,.12)}
.hero-bg{position:absolute;inset:0;z-index:0;background:url('/art/bg.webp') center 20%/cover no-repeat;
opacity:.5;transform:scale(1.08);filter:blur(7px) saturate(1.05)}
.hero::before{content:"";position:absolute;inset:0;z-index:1;
background:linear-gradient(90deg,rgba(9,6,28,.95) 0%,rgba(11,7,32,.74) 44%,rgba(11,7,32,.04) 74%),
linear-gradient(0deg,rgba(6,5,20,.88) 0%,rgba(6,5,20,0) 58%)}
.hero-aura{position:absolute;right:-36px;bottom:-24px;z-index:1;width:250px;height:250px;border-radius:50%;
background:radial-gradient(circle,rgba(168,85,247,.55),rgba(99,102,241,.18) 55%,transparent 72%);
filter:blur(16px);animation:aura 7s ease-in-out infinite}
.hero-art{position:absolute;right:-20px;bottom:-4px;z-index:2;height:226px;width:auto;
filter:drop-shadow(0 14px 26px rgba(0,0,0,.55));animation:float 7s ease-in-out infinite;
user-select:none;-webkit-user-drag:none}
.hero::after{content:"";position:absolute;left:-60%;top:-70%;z-index:2;width:55%;height:240%;pointer-events:none;
background:linear-gradient(90deg,transparent,rgba(255,255,255,.09),transparent);
transform:rotate(16deg);animation:sheen 10s ease-in-out infinite}
.hero-copy{position:relative;z-index:3;max-width:60%;padding:20px 18px}
.hero-tag{font-size:9px;font-weight:700;letter-spacing:.2em;text-transform:uppercase;color:#d8b4fe}
.hero h1{margin:8px 0 8px;font-size:23px;line-height:1.1;font-weight:800;letter-spacing:-.02em}
.hero p{margin:0;font-size:11.5px;line-height:1.5;color:#c7c9ea}
.hero-dot{display:inline-block;width:6px;height:6px;margin-right:7px;border-radius:50%;background:#4ade80;
box-shadow:0 0 0 4px rgba(74,222,128,.16);animation:pulse 2.6s ease-in-out infinite;vertical-align:1px}
.card{position:relative;overflow:hidden;box-shadow:inset 0 1px 0 rgba(255,255,255,.12),0 18px 44px rgba(4,6,20,.55)}
.card::after{content:"";position:absolute;top:-80%;left:-140%;width:55%;height:260%;pointer-events:none;
background:linear-gradient(90deg,transparent,rgba(255,255,255,.06),transparent);
transform:rotate(16deg);animation:sheen 14s ease-in-out infinite}
.srv{transition:transform .18s ease,border-color .18s ease,background .18s ease,box-shadow .18s ease}
.srv:active{transform:scale(.995)}
@media (hover:hover){
.btn:hover{filter:brightness(1.08)}
.icon-btn:hover{background:rgba(255,255,255,.12)}
.nav button:hover{color:#c3c8ec}
.srv:hover{transform:translateY(-1px);border-color:rgba(192,132,252,.4);background:linear-gradient(180deg,rgba(255,255,255,.08),rgba(255,255,255,.03));box-shadow:0 8px 22px rgba(109,94,252,.16)}
}
@keyframes float{0%,100%{transform:translateY(0) rotate(0)}50%{transform:translateY(-7px) rotate(-1.1deg)}}
@keyframes aura{0%,100%{opacity:.72;transform:scale(1)}50%{opacity:1;transform:scale(1.08)}}
@keyframes pulse{0%,100%{box-shadow:0 0 0 3px rgba(74,222,128,.18)}50%{box-shadow:0 0 0 6px rgba(74,222,128,.05)}}
@keyframes sheen{0%,64%{left:-60%}88%,100%{left:140%}}
@media (max-width:380px){.hero{min-height:214px}.hero-art{height:222px;right:-34px}.hero h1{font-size:21px}.hero-copy{padding:15px;max-width:68%}}
.premium{position:relative;isolation:isolate;overflow:hidden;display:flex;align-items:center;
min-height:168px;margin-top:14px;border-radius:24px;border:1px solid rgba(212,175,55,.34);
background:linear-gradient(120deg,#2a0710 0%,#4a0d1c 48%,#180409 100%);
box-shadow:0 18px 44px rgba(20,3,8,.55),inset 0 1px 0 rgba(255,215,130,.16)}
.premium::before{content:"";position:absolute;inset:0;z-index:0;
background:radial-gradient(300px 170px at 86% 18%,rgba(212,175,55,.22),transparent 70%),
radial-gradient(240px 160px at 8% 100%,rgba(190,24,93,.28),transparent 70%)}
.premium::after{content:"";position:absolute;left:-60%;top:-70%;z-index:2;width:55%;height:240%;pointer-events:none;
background:linear-gradient(90deg,transparent,rgba(255,225,150,.10),transparent);
transform:rotate(16deg);animation:sheen 12s ease-in-out infinite}
.premium-art{position:absolute;right:-12px;bottom:-6px;z-index:1;height:172px;width:auto;
filter:drop-shadow(0 12px 26px rgba(0,0,0,.6));animation:float 8s ease-in-out infinite}
.premium-copy{position:relative;z-index:3;max-width:64%;padding:18px}
.premium-tag{font-size:9px;font-weight:700;letter-spacing:.2em;text-transform:uppercase;color:#f3d98b}
.premium h2{margin:7px 0 5px;font-size:20px;line-height:1.1;font-weight:800;color:#fff4e0}
.premium p{margin:0;font-size:11.5px;line-height:1.5;color:#e6c9c9}
@media (max-width:380px){.premium{min-height:152px}.premium-art{height:154px;right:-16px}.premium h2{font-size:18px}.premium-copy{padding:15px;max-width:66%}}
@media (prefers-reduced-motion:reduce){.hero-art,.hero-aura,.hero-dot,.dot,.hero::after,.card::after,.premium-art,.premium::after,.tab.active{animation:none}.hero::after,.card::after,.premium::after{display:none}}
/* ---- mini app shell ---- */
main{padding-bottom:112px}
.tab{display:none}
.tab.active{display:block;animation:tabIn .22s ease}
@keyframes tabIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.sub-servers{display:flex;align-items:center;justify-content:space-between;gap:10px;width:100%;
margin-top:12px;padding:11px 2px 0;border:0;border-top:1px solid rgba(167,139,250,.16);
background:none;color:var(--muted);font:inherit;font-size:12px;cursor:pointer;text-align:left}
.sub-servers b{color:var(--ink)}
.sub-servers-go{color:var(--accent);font-weight:600;white-space:nowrap}
.premium{cursor:pointer}
.premium-more{display:inline-block;margin-top:9px;font-size:10.5px;font-weight:600;color:#f3d98b}
.nav{position:fixed;left:50%;bottom:12px;transform:translateX(-50%);z-index:30;
width:min(420px,calc(100% - 24px));display:flex;gap:4px;padding:7px;border-radius:22px;
background:rgba(10,8,28,.86);border:1px solid rgba(167,139,250,.22);
backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);box-shadow:0 18px 44px rgba(0,0,0,.55)}
.nav button{flex:1;display:flex;flex-direction:column;align-items:center;gap:3px;padding:8px 2px 7px;
border:0;background:none;color:#8f97c4;font:inherit;font-size:10px;border-radius:16px;cursor:pointer;
transition:color .15s ease,background .15s ease}
.nav button.active{color:#fff;background:linear-gradient(180deg,rgba(139,123,255,.3),rgba(139,123,255,.08))}
.nav svg{width:20px;height:20px}
.faq{border-top:1px solid rgba(167,139,250,.14);padding:12px 0}
.faq:first-of-type{border-top:0;padding-top:0}
.faq summary{cursor:pointer;font-size:13px;font-weight:600;list-style:none;display:flex;justify-content:space-between;gap:10px}
.faq summary::-webkit-details-marker{display:none}
.faq summary::after{content:"+";color:#a78bfa;font-weight:700}
.faq[open] summary::after{content:"–"}
.faq p{margin:8px 0 0;font-size:12px;line-height:1.55;color:var(--muted)}
.sheet{position:fixed;inset:0;z-index:40;display:grid;place-items:center;padding:20px}
.sheet[hidden]{display:none}
.sheet-backdrop{position:absolute;inset:0;background:rgba(3,4,14,.74);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px)}
.sheet-card{position:relative;width:100%;max-width:360px;overflow:hidden;padding:22px;border-radius:26px;
background:linear-gradient(160deg,#2a0710,#180409);border:1px solid rgba(212,175,55,.4);
box-shadow:0 30px 80px rgba(0,0,0,.6)}
.sheet-art{position:absolute;right:-26px;top:-12px;height:190px;opacity:.5;filter:blur(.3px);pointer-events:none}
.sheet-card h2{position:relative;z-index:1;margin:8px 0 6px;font-size:22px;line-height:1.1;color:#fff4e0}
.sheet-card p{position:relative;z-index:1;margin:0;max-width:78%;font-size:12.5px;line-height:1.55;color:#e6c9c9}
.sheet-card .btn{position:relative;z-index:1;margin-top:16px}
.toast{bottom:96px}
</style>
</head>
<body>
<main>
<header>
<div class="brand"><div class="logo" aria-hidden="true"></div><div>Noyume VPN</div></div>
<div class="pill"><span class="dot" id="statusDot"></span><span id="statusText">загрузка…</span></div>
</header>
<section class="tab active" id="tab-home">
<section class="hero" aria-label="Noyume VPN — waifu edition">
<div class="hero-bg"></div>
<div class="hero-aura"></div>
<img class="hero-art" src="/art/character.webp" alt="">
<div class="hero-copy">
<span class="hero-tag">Noyume · Waifu edition</span>
<h1>VPN<br>с характером</h1>
<p><span class="hero-dot"></span><span id="heroMeta">Серверы проверяются…</span></p>
</div>
</section>
<section class="card" id="linkCard">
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
<div class="hint">Ссылка одна и навсегда: она привязана к вашему аккаунту Telegram и не меняется. Серверы внутри обновляются автоматически — приложение подхватит их само.</div>
<button class="sub-servers" id="showServers" type="button">
<span><b id="subServerCount">—</b> <span id="subServerWord">серверов</span> в подписке</span>
<span class="sub-servers-go">Список →</span>
</button>
<div class="qr" id="qrWrap"><img id="qrImage" alt="QR подписки"></div>
</section>
<section class="card login-card" id="loginCard">
<div class="label">Вход по аккаунту</div>
<p id="loginText">Откройте приложение через бота @noyume_vpn_bot — подписка привяжется к вашему аккаунту Telegram.</p>
<a class="btn primary" id="botLink" href="https://t.me/noyume_vpn_bot" style="margin-top:12px">Открыть бота</a>
<button class="btn primary" id="restoreBtn" type="button" style="display:none;margin-top:12px">Подключить это устройство</button>
</section>
<section class="stats">
<div class="stat"><b>100</b><span>Мбит/с</span></div>
<div class="stat"><b id="statPing">—</b><span>средний пинг</span></div>
<div class="stat"><b id="statUpd">—</b><span>обновление</span></div>
</section>
<section class="premium" id="premiumCard" role="button" tabindex="0" aria-label="Premium — скоро">
<div class="premium-copy">
<span class="premium-tag">Premium · скоро</span>
<h2>Покои демонессы</h2>
<p>Свои серверы, отдельно от общих списков.</p>
<span class="premium-more">Подробнее →</span>
</div>
<img class="premium-art" src="/art/demon.webp" alt="">
</section>
</section>
<section class="tab" id="tab-servers">
<div class="section-head"><h2>Серверы подписки</h2><button id="refreshBtn">Обновить</button></div>
<div class="servers" id="servers"><div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div></div>
</section>
<section class="tab" id="tab-profile">
<section class="card">
<div class="label">Подписка</div>
<div class="who">Noyume VPN</div>
<div class="dev-count">Серверов: <span id="profServers">—</span> · обновление каждые <span id="profInterval">—</span> мин</div>
<div class="hint">Ссылка привязана к аккаунту Telegram. Серверы внутри обновляются автоматически.</div>
</section>
<section class="card" id="devicesCard" style="display:none;margin-top:14px">
<div class="label">Аккаунт и устройства</div>
<div class="who" id="who">—</div>
<div class="dev-count" id="devCount">—</div>
<div class="dev-list" id="devList"></div>
<button class="btn primary buy-btn" id="buyBtn" type="button">Добавить устройство · 10 ⭐</button>
<div class="hint" id="devHint"></div>
</section>
</section>
<section class="tab" id="tab-help">
<section class="card">
<div class="label">Помощь</div>
<details class="faq"><summary>Как добавить подписку?</summary><p>Скопируйте ссылку на главной или нажмите «Добавить в Happ». Ссылка одна и не меняется.</p></details>
<details class="faq"><summary>Почему список серверов меняется?</summary><p>Публичные серверы живут недолго. Ссылка остаётся одной, а серверы внутри обновляются сами.</p></details>
<details class="faq"><summary>Что такое Premium?</summary><p>Это свои серверы. Пока они не готовы — все серверы бесплатны.</p></details>
<details class="faq"><summary>Почему у серверов нет пинга?</summary><p>Сейчас серверы идут через временный режим Cloudflare, поэтому пинг не проверяется. Когда проверка включится, цвет будет подсказывать скорость: зелёный — быстрый, жёлтый — средний, красный — медленный.</p></details>
<a class="btn ghost" href="https://t.me/noyume_vpn_bot" style="margin-top:12px">Поддержка в Telegram</a>
</section>
</section>
<footer id="footer">Обновление серверов: каждые 30 минут</footer>
</main>
<nav class="nav" aria-label="Разделы">
<button type="button" data-tab="home" class="active">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 10.5 12 3l9 7.5"/><path d="M5 9.5V21h14V9.5"/></svg>
<span>Главная</span>
</button>
<button type="button" data-tab="servers">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/></svg>
<span>Серверы</span>
</button>
<button type="button" data-tab="profile">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6 8-6s8 2 8 6"/></svg>
<span>Профиль</span>
</button>
<button type="button" data-tab="help">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .9-1 1.7"/><path d="M12 17h.01"/></svg>
<span>Помощь</span>
</button>
</nav>
<div class="sheet" id="premiumSheet" hidden>
<div class="sheet-backdrop" id="premiumBackdrop"></div>
<div class="sheet-card" role="dialog" aria-modal="true" aria-labelledby="premiumTitle">
<img class="sheet-art" src="/art/demon.webp" alt="">
<span class="premium-tag">Premium · скоро</span>
<h2 id="premiumTitle">Покои демонессы</h2>
<p>Премиум — это свои серверы. Они появятся позже. Сейчас все серверы бесплатны.</p>
<button class="btn primary" id="premiumClose" type="button">Понятно</button>
</div>
</div>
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
  headers['X-Device-Name'] = (function () {
    var names = { android: 'Android', ios: 'iPhone', tdesktop: 'Компьютер', macos: 'Mac', web: 'Браузер', weba: 'Браузер', webk: 'Браузер' };
    var platform = tg && tg.platform ? String(tg.platform) : '';
    return names[platform] || (platform ? platform.slice(0, 20) : 'Браузер');
  })();
  var data = null;
  // Один раз после удаления текущего устройства: явный запрос на новую привязку.
  var restoreOnce = false;

  function $(id) { return document.getElementById(id); }
  function toast(text) {
    var el = $('toast'); el.textContent = text; el.classList.add('show');
    clearTimeout(toast.t); toast.t = setTimeout(function () { el.classList.remove('show'); }, 1800);
  }
  function haptic(type) { try { tg && tg.HapticFeedback && tg.HapticFeedback.impactOccurred(type); } catch (e) {} }

  var tabs = Array.prototype.slice.call(document.querySelectorAll('.nav button'));
  function showTab(name) {
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (s) {
      s.classList.toggle('active', s.id === 'tab-' + name);
    });
    tabs.forEach(function (b) { b.classList.toggle('active', b.dataset.tab === name); });
    window.scrollTo(0, 0);
  }
  tabs.forEach(function (b) { b.addEventListener('click', function () { haptic('light'); showTab(b.dataset.tab); }); });
  $('showServers').addEventListener('click', function () { haptic('light'); showTab('servers'); });

  var sheet = $('premiumSheet');
  function openPremium() { sheet.hidden = false; haptic('light'); }
  function closePremium() { sheet.hidden = true; }
  $('premiumCard').addEventListener('click', openPremium);
  $('premiumCard').addEventListener('keydown', function (e) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openPremium(); }
  });
  $('premiumClose').addEventListener('click', closePremium);
  $('premiumBackdrop').addEventListener('click', closePremium);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !sheet.hidden) closePremium(); });

  function fmtDate(ts) {
    if (!ts) return '';
    try { return new Date(ts).toLocaleDateString('ru-RU', { day: 'numeric', month: 'short' }); } catch (e) { return ''; }
  }

  function revoke(id, btn, isCurrent) {
    var text = isCurrent
      ? 'Удалить это устройство? Его ссылка перестанет работать, а приложение сразу выдаст новую.'
      : 'Удалить устройство? Его ссылка перестанет работать, слот освободится.';
    function go() {
      btn.disabled = true;
      fetch('/api/device/revoke', {
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json' }, headers),
        body: JSON.stringify({ device: id })
      })
        .then(function (res) { if (!res.ok) throw new Error('Не удалось удалить устройство'); return res.json(); })
        .then(function () { toast('Устройство удалено'); haptic('light'); load(); })
        .catch(function (err) { btn.disabled = false; toast(String(err.message || err)); });
    }
    if (tg && tg.showConfirm) tg.showConfirm(text, function (ok) { if (ok) go(); });
    else if (window.confirm(text)) go();
  }

  function renderDevices() {
    var card = $('devicesCard');
    var d = data && data.devices;
    if (!d) { card.style.display = 'none'; return; }
    card.style.display = 'block';

    var acc = data.account || {};
    var who = acc.name || 'Telegram';
    if (acc.username) who += ' · @' + acc.username;
    if (acc.id) who += ' · ID ' + acc.id;
    $('who').textContent = who;
    $('devCount').textContent = 'Устройства: ' + d.used + ' из ' + d.limit +
      (d.extra ? ' (доп. слотов: ' + d.extra + ')' : '') +
      (d.paid_until ? ', доп. до ' + fmtDate(d.paid_until) : '');

    var list = $('devList');
    list.innerHTML = '';
    (d.items || []).forEach(function (item) {
      var row = document.createElement('div'); row.className = 'dev';
      var main = document.createElement('div'); main.className = 'dev-main';
      var name = document.createElement('div'); name.className = 'dev-name';
      name.textContent = item.label || (item.primary ? 'Основное устройство' : 'Устройство');
      var sub = document.createElement('div'); sub.className = 'dev-sub';
      sub.textContent = (item.current ? 'это устройство · ' : '') + 'добавлено ' + (fmtDate(item.created_at) || '—');
      main.appendChild(name); main.appendChild(sub); row.appendChild(main);

      if (item.current) {
        var badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = 'СЕЙЧАС';
        row.appendChild(badge);
      }
      var btn = document.createElement('button'); btn.type = 'button'; btn.textContent = 'Удалить';
      btn.addEventListener('click', function () { revoke(item.id, btn, Boolean(item.current)); });
      row.appendChild(btn);
      list.appendChild(row);
    });

    $('devHint').textContent = 'Свободных слотов: ' + Math.max(0, d.limit - d.used) +
      '. Удаление устройства освобождает слот; ссылка удалённого устройства сразу перестаёт работать.' +
      ' Ещё одно устройство — ' + d.price_stars + ' ⭐ на ' + d.days + ' дней (продлевается покупкой ещё раз).';
  }

  function buy() {
    if (!tg || !tg.openInvoice) { toast('Покупка — в приложении Telegram'); return; }
    var btn = $('buyBtn');
    btn.disabled = true;
    fetch('/api/buy', { method: 'POST', headers: headers })
      .then(function (res) {
        if (!res.ok) throw new Error(res.status === 401 ? 'Откройте приложение через Telegram' : 'Не удалось создать счёт');
        return res.json();
      })
      .then(function (json) {
        tg.openInvoice(json.invoice_link, function (status) {
          btn.disabled = false;
          if (status === 'paid') { toast('Устройство добавлено'); haptic('medium'); load(); }
          else if (status === 'pending') { toast('Платёж обрабатывается'); load(); }
          else if (status === 'cancelled') { toast('Оплата отменена'); }
          else { toast('Оплата не прошла'); }
        });
      })
      .catch(function (err) { btn.disabled = false; toast(String(err.message || err)); });
  }

  // Список серверов не зависит от входа: даже без Telegram человек видит,
  // что в подписке есть. Иначе вкладка оставалась на скелетонах.
  function pingClass(ms) { return ms == null ? 'na' : ms < 180 ? '' : ms < 450 ? 'mid' : 'slow'; }
  function serversWord(n) {
    var m = Math.abs(n) % 100, d = m % 10;
    if (d === 1 && m !== 11) return 'сервер';
    if (d >= 2 && d <= 4 && (m < 12 || m > 14)) return 'сервера';
    return 'серверов';
  }

  function renderServerRows(servers) {
    var known = servers.filter(function (s) { return s.latency != null; });
    var pingEl = $('statPing');
    if (known.length) {
      var avg = Math.round(known.reduce(function (a, s) { return a + s.latency; }, 0) / known.length);
      pingEl.textContent = avg + ' мс';
      pingEl.className = avg < 180 ? 'good' : avg < 450 ? 'mid' : 'slow';
    } else {
      pingEl.textContent = '—';
      pingEl.className = '';
    }
    var box = $('servers');
    if (!servers.length) {
      box.innerHTML = '<div class="empty">Серверы ещё собираются.<br>Загляните через пару минут — список появится сам.</div>';
      return;
    }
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
      ping.className = 'ping ' + pingClass(s.latency);
      ping.textContent = s.latency == null ? '—' : s.latency + ' мс';
      row.appendChild(main); row.appendChild(ping);
      box.appendChild(row);
    });
  }

  function render() {
    if (!data) return;
    $('footer').textContent = 'Обновление серверов: каждые ' + data.interval_min + ' минут';
    var heroServers = data.servers || [];
    $('heroMeta').textContent = heroServers.length ? heroServers.length + ' ' + serversWord(heroServers.length) + ' в подписке' : 'Серверы проверяются…';
    $('subServerCount').textContent = heroServers.length;
    $('subServerWord').textContent = serversWord(heroServers.length);
    $('profServers').textContent = heroServers.length;
    $('profInterval').textContent = data.interval_min || '—';
    var missing = !data.subscription_url;
    $('linkCard').style.display = missing ? 'none' : 'block';
    $('loginCard').style.display = missing ? 'block' : 'none';
    if (missing) {
      var removed = Boolean(data.removed);
      $('loginText').textContent = removed
        ? 'Устройство удалено, слот свободен. Ссылка этого устройства больше не работает — подключите его снова кнопкой ниже, когда понадобится.'
        : data.account
          ? 'Лимит устройств исчерпан. Удалите старое устройство в разделе «Профиль», чтобы освободить слот, — или добавьте ещё одно за 10 ⭐.'
          : 'Ссылка выдаётся по аккаунту Telegram. Откройте приложение через бота @noyume_vpn_bot — подписка привяжется к аккаунту.';
      $('botLink').style.display = removed ? 'none' : '';
      $('restoreBtn').style.display = removed ? '' : 'none';
      renderDevices();
      $('statusText').textContent = data.account ? 'нужно устройство' : 'нет входа';
      $('statusDot').classList.add('bad');
      renderServerRows(heroServers);
      $('statUpd').textContent = data.interval_min + ' мин';
      return;
    }
    $('subUrl').textContent = data.subscription_url;
    $('subUrl').title = data.personal ? 'Личная ссылка — не меняется' : 'Откройте приложение из Telegram, чтобы получить личную ссылку';
    $('happBtn').href = data.happ;
    $('incyBtn').href = data.incy;

    var servers = data.servers || [];
    $('statUpd').textContent = data.interval_min + ' мин';
    renderServerRows(servers);

    $('statusText').textContent = servers.length ? 'Онлайн' : 'нет серверов';
    $('statusDot').classList.toggle('bad', !servers.length);

    renderDevices();
  }

  function load() {
    var h = headers;
    if (restoreOnce) { h = Object.assign({}, headers); h['X-Device-Restore'] = '1'; }
    return fetch('/api/subscription', { headers: h, cache: 'no-store' })
      .then(function (res) { if (!res.ok) throw new Error('сервис вернул ' + res.status); return res.json(); })
      .then(function (json) { restoreOnce = false; data = json; render(); })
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

  $('buyBtn').addEventListener('click', function () { haptic('light'); buy(); });
  $('restoreBtn').addEventListener('click', function () {
    var btn = $('restoreBtn');
    btn.disabled = true;
    restoreOnce = true;
    haptic('light');
    toast('Подключаем устройство…');
    load().then(function () { btn.disabled = false; });
  });
  $('refreshBtn').addEventListener('click', function () { haptic('light'); load(); toast('Обновлено'); });
  ['happBtn', 'incyBtn'].forEach(function (id) { $(id).addEventListener('click', function () { haptic('medium'); }); });

  load();
  setInterval(load, 60000);
})();
</script>
</body>
</html>`;
// Арт мини-приложения. Отдаём отдельными ответами с долгим кэшем,
// чтобы страница (no-store) не тянула картинки заново при каждом открытии.
const ART_FILES = {
  "/art/character.webp": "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",
  "/art/bg.webp": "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",
  "/art/avatar.webp": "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",
  "/art/demon.webp": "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",
};


function b64decode(text) {
  let s = String(text).replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  while (s.length % 4) s += "=";
  return atob(s);
}

/** Убирает одиночные суррогаты: их не переживает encodeURIComponent. */
function wellFormed(value) {
  const text = String(value || "");
  if (typeof text.toWellFormed === "function") return text.toWellFormed();
  return text.replace(
    /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(^|[^\uD800-\uDBFF])([\uDC00-\uDFFF])/g,
    (match, before) => (before || "") + "\uFFFD"
  );
}

function cleanName(value) {
  const text = String(value || "").replace(/\s+/g, " ").trim();
  // Array.from режет по code points: slice(0, 60) мог разрезать emoji/флаг
  // на два суррогата, и encodeURIComponent падал с «URI malformed».
  return wellFormed(Array.from(text).slice(0, 60).join(""));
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
  let queryText = "";
  const q = rest.indexOf("?");
  if (q >= 0) {
    queryText = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  rest = rest.trim();
  if (!rest) return null;

  let host = "";
  let port = 0;
  let security = "";
  let sni = "";
  let pbk = "";

  if (scheme === "vmess") {
    try {
      const cfg = JSON.parse(b64decode(rest));
      host = String(cfg.add || "").trim();
      port = parseInt(cfg.port, 10);
      sni = String(cfg.sni || cfg.host || "").trim();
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

  if (scheme !== "vmess" && queryText) {
    try {
      const params = new URLSearchParams(queryText);
      security = (params.get("security") || "").toLowerCase();
      sni = params.get("sni") || params.get("peer") || params.get("host") || "";
      pbk = params.get("pbk") || "";
    } catch (e) {
      /* кривой query — конфиг всё равно попробуем */
    }
  }

  host = host.replace(/\s+/g, "");
  if (!host || host.length > 100 || !/^[a-z0-9._:\-]+$/i.test(host)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  name = cleanName(name) || host + ":" + port;
  const reality = security === "reality" || Boolean(pbk);
  return { scheme, host, port, name, uri, sni, pbk, reality };
}

/** Кандидаты на проверку: TCP на любом порту; UDP-схемы исключены. */
function isMobileServer(item) {
  return Boolean(item) && !UDP_SCHEMES.has(item.scheme);
}

/** 0 — российский SNI из белых списков, 1 — популярный иностранный, 2 — любой, 3 — нет. */
function sniScore(item) {
  const sni = String(item.sni || "").toLowerCase();
  if (!sni) return 3;
  if (RU_SNI.some((known) => sni.includes(known))) return 0;
  if (PREFERRED_SNI.some((known) => sni.includes(known))) return 1;
  return 2;
}

/** Идентичность сервера для дедупа: хост + SNI + публичный ключ Reality. */
function identityOf(item) {
  return (item.host + "|" + (item.sni || "") + "|" + (item.pbk || "")).toLowerCase();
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

/** Локальные и служебные адреса: такие конфиги не должны попадать в подписку. */
function isPrivateHost(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localhost")) return true;
  if (h.includes(":")) {
    // IPv6: петля, link-local и unique-local — служебные адреса.
    return h === "::1" || h.startsWith("fe80:") || h.startsWith("fd") || h.startsWith("fc");
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return false;
  const parts = h.split(".").map(Number);
  if (parts.some((part) => part > 255)) return true;
  const a = parts[0];
  const b = parts[1];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

/** Только разбираемые конфиги поддерживаемых схем, без дублей host:port и локалки. */
function sanitizeServers(list, limit) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(list) ? list : []) {
    if (typeof raw !== "string") continue;
    const uri = raw.trim();
    if (uri.length < 12 || uri.length > 2048) continue;
    const item = endpointOf(uri);
    if (!item || isPrivateHost(item.host)) continue;
    const key = (item.host + ":" + item.port).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(uri);
    if (out.length >= limit) break;
  }
  return out;
}

async function fetchOne(url, timeout = 12000) {
  try {
    const res = await fetch(url, {
      cf: { cacheTtl: CACHE_TTL_SEC, cacheEverything: true },
      signal: AbortSignal.timeout(timeout),
    });
    if (!res.ok) return [];
    return parseSource(await res.text());
  } catch (e) {
    return [];
  }
}

/**
 * Зеркало jsdelivr для raw-ссылки.
 *
 * raw.githubusercontent.com с общих адресов Cloudflare иногда отвечает 429,
 * и источник молча выпадал из списка. jsdelivr отдаёт тот же файл с другого
 * хоста и держит свою копию.
 */
function mirrorUrl(url) {
  const m = /^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/.exec(url);
  if (!m) return "";
  let [, owner, repo, ref, path] = m;
  // Ссылки вида /refs/heads/main/... превращаем в ветку main.
  if (ref === "refs") {
    const parts = path.split("/");
    if (parts[0] === "heads" && parts.length > 2) {
      ref = parts[1];
      path = parts.slice(2).join("/");
    }
  }
  return `https://cdn.jsdelivr.net/gh/${owner}/${repo}@${ref}/${path}`;
}

/**
 * Качает источники порциями по 6.
 *
 * Cloudflare держит не больше шести одновременных соединений на запрос.
 * При Promise.all на 25 источников хвост ждал в очереди, а таймаут у него
 * уже шёл — и источники молча возвращали пусто. С порциями каждый файл
 * получает свой таймаут целиком.
 */
const SOURCE_BATCH = 6;

async function fetchSourceLists(sources) {
  const byUrl = new Map();
  // Первым идёт raw: jsdelivr держит копию до 12 часов и отстаёт от списков,
  // которые пересобираются каждый час. Если raw не ответил, повторяем через
  // jsdelivr: он выручает, когда GitHub режет запросы с адресов Cloudflare.
  const primary = (url) => url;
  for (let i = 0; i < sources.length; i += SOURCE_BATCH) {
    const part = sources.slice(i, i + SOURCE_BATCH);
    const pairs = await Promise.all(
      part.map(async (url) => [url, await fetchOne(primary(url))])
    );
    for (const [url, list] of pairs) byUrl.set(url, list);
  }
  // Повтор только для пустых источников и не больше восьми за раз:
  // Cloudflare считает подзапросы на запрос, и запас нужен.
  const empty = sources
    .filter((url) => !(byUrl.get(url) || []).length && mirrorUrl(url))
    .slice(0, 8);
  for (let i = 0; i < empty.length; i += SOURCE_BATCH) {
    const part = empty.slice(i, i + SOURCE_BATCH);
    const pairs = await Promise.all(
      part.map(async (url) => [url, await fetchOne(url, 10000)])
    );
    for (const [url, list] of pairs) byUrl.set(url, list);
  }
  return sources.map((url) => byUrl.get(url) || []);
}

/**
 * Кандидаты для проверки с телефона.
 *
 * С мобильной сети РФ GitHub закрыт целиком: и github.com, и
 * raw.githubusercontent.com не отвечают, поэтому прогон в Termux не мог
 * скачать ни одного источника. Зато домен сайта открыт, а у Cloudflare
 * GitHub доступен — воркер скачивает источники сам и отдаёт их телефону.
 * Порядок источников сохраняется: свежее и проверенное остаётся в начале.
 */
const CANDIDATES_TTL_SEC = 600;
// Сколько URI берём с одного источника. У больших сборников (goida, PulseProxy)
// хвост отсекается, но голова — самые перспективные для сети оператора адреса.
const CANDIDATES_PER_SOURCE = 200;
const CANDIDATES_WHITE_LIMIT = 2400;
const CANDIDATES_REGULAR_LIMIT = 2000;

// У каждого источника своя квота, внутри квоты — сначала самые перспективные
// для сети оператора.
async function gatherCandidates(sources, limit, perSource = CANDIDATES_PER_SOURCE) {
  const seen = new Set();
  const out = [];
  const counts = [];
  const lists = await fetchSourceLists(sources);
  for (const list of lists) {
    // У каждого источника своя квота: раньше общий лимит выбирался в порядке
    // списка, и белые списки из его конца не доходили до телефона вообще.
    const fresh = [];
    for (const uri of list) {
      const item = endpointOf(uri);
      if (!item || isPrivateHost(item.host)) continue;
      const key = (item.host + ":" + item.port).toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      fresh.push({ uri: uri, item: item });
      if (fresh.length >= perSource) break;
    }
    // Внутри источника первыми идут самые перспективные для сети оператора:
    // 443/80, SNI из белых списков РФ, Reality. Обрезка квоты тогда отсеивает
    // хвост, а не случайные строки из начала.
    fresh.sort((a, b) => mobileScore(a.item) - mobileScore(b.item));
    for (const entry of fresh) {
      out.push(entry.uri);
      if (out.length >= limit) break;
    }
    counts.push(fresh.length);
    if (out.length >= limit) break;
  }
  // counts — сколько строк дал каждый источник: по нему видно, жив ли он.
  return { list: out, counts };
}

async function candidatePayload(ctx) {
  // Версия в ключе кеша: после деплоя новый список собирается сразу, а не
  // ждёт, пока истечёт десятиминутный кеш старой версии.
  const key = new Request("https://noyume.internal/candidates?v=6");
  const cache = typeof caches !== "undefined" ? caches.default : null;
  if (cache) {
    try {
      const hit = await cache.match(key);
      if (hit) return await hit.text();
    } catch (e) {
      /* кеш недоступен — просто собираем заново */
    }
  }
  const [whitePool, regularPool] = await Promise.all([
    gatherCandidates(WHITELIST_SOURCES, CANDIDATES_WHITE_LIMIT),
    gatherCandidates(REGULAR_SOURCES, CANDIDATES_REGULAR_LIMIT),
  ]);
  const body = JSON.stringify({
    ok: true,
    white: whitePool.list,
    regular: regularPool.list,
    // По сколько строк дал каждый источник: видно, какой замолчал.
    white_sources: whitePool.counts,
    regular_sources: regularPool.counts,
    updated_at: new Date().toISOString(),
  });
  if (cache) {
    const stored = new Response(body, {
      headers: { "Content-Type": "application/json", "Cache-Control": "max-age=" + CANDIDATES_TTL_SEC },
    });
    try {
      if (ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, stored));
      else await cache.put(key, stored);
    } catch (e) {
      /* без кеша тоже работает */
    }
  }
  return body;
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
  for (const item of items) {
    item.name = wellFormed(item.name);
    repeated.set(item.name, (repeated.get(item.name) || 0) + 1);
  }
  const used = new Set();
  for (const item of items) {
    // Иконка страны — из подписи, из города/страны в имени или из домена.
    // Без неё запись остаётся как есть: лучше безымянный рабочий сервер,
    // чем выброшенный.
    const flag = flagOf(item);
    if (flag && !FLAG_RE.test(item.name)) item.name = flag + " " + item.name;
    const endpoint = item.host + ":" + item.port;
    const hash = shortHash(item.uri);
    let base = repeated.get(item.name) > 1 ? item.name + " · " + endpoint : item.name;
    let name = base + " · " + hash;
    let suffix = 2;
    while (used.has(name)) name = base + " · " + hash + " (" + suffix++ + ")";
    used.add(name);
    item.name = name;
    item.uri = item.uri.split("#")[0] + "#" + encodeURIComponent(wellFormed(name));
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

// Иконки стран: по ним видно, что это за сервер, без «серых» строк в Happ.
// Порядок важен: сначала длинные названия, потом двухбуквенные коды (они
// ищутся отдельным словом, чтобы "de" не совпало внутри другого слова).
const COUNTRY_FLAGS = [
  ["\u{1F1F3}\u{1F1F1}", ["netherlands", "holland", "amsterdam", "rotterdam", "nl"]],
  ["\u{1F1E9}\u{1F1EA}", ["germany", "deutschland", "frankfurt", "berlin", "nuremberg", "de"]],
  ["\u{1F1FA}\u{1F1F8}", ["united states", "usa", "america", "new york", "los angeles", "seattle", "dallas", "miami", "ashburn", "us"]],
  ["\u{1F1EC}\u{1F1E7}", ["united kingdom", "england", "london", "manchester", "uk", "gb"]],
  ["\u{1F1EB}\u{1F1F7}", ["france", "paris", "marseille", "fr"]],
  ["\u{1F1EB}\u{1F1EE}", ["finland", "helsinki", "fi"]],
  ["\u{1F1F8}\u{1F1EA}", ["sweden", "stockholm", "se"]],
  ["\u{1F1E8}\u{1F1ED}", ["switzerland", "zurich", "geneva", "ch"]],
  ["\u{1F1E6}\u{1F1F9}", ["austria", "vienna", "at"]],
  ["\u{1F1F5}\u{1F1F1}", ["poland", "warsaw", "pl"]],
  ["\u{1F1F1}\u{1F1F9}", ["lithuania", "vilnius", "lt"]],
  ["\u{1F1F1}\u{1F1FB}", ["latvia", "riga", "lv"]],
  ["\u{1F1EA}\u{1F1EA}", ["estonia", "tallinn", "ee"]],
  ["\u{1F1F9}\u{1F1F7}", ["turkey", "istanbul", "tr"]],
  ["\u{1F1F8}\u{1F1EC}", ["singapore", "sg"]],
  ["\u{1F1EF}\u{1F1F5}", ["japan", "tokyo", "osaka", "jp"]],
  ["\u{1F1ED}\u{1F1F0}", ["hong kong", "hongkong", "hk"]],
  ["\u{1F1F0}\u{1F1F7}", ["korea", "seoul", "kr"]],
  ["\u{1F1E8}\u{1F1E6}", ["canada", "toronto", "montreal", "ca"]],
  ["\u{1F1E6}\u{1F1FA}", ["australia", "sydney", "au"]],
  ["\u{1F1E7}\u{1F1F7}", ["brazil", "sao paulo", "br"]],
  ["\u{1F1EE}\u{1F1F3}", ["india", "mumbai", "in"]],
  ["\u{1F1E6}\u{1F1EA}", ["emirates", "dubai", "ae"]],
  ["\u{1F1EE}\u{1F1F1}", ["israel", "tel aviv", "il"]],
  ["\u{1F1E8}\u{1F1FF}", ["czech", "prague", "cz"]],
  ["\u{1F1F7}\u{1F1F4}", ["romania", "bucharest", "ro"]],
  ["\u{1F1E7}\u{1F1EC}", ["bulgaria", "sofia", "bg"]],
  ["\u{1F1ED}\u{1F1FA}", ["hungary", "budapest", "hu"]],
  ["\u{1F1FA}\u{1F1E6}", ["ukraine", "kyiv", "kiev", "ua"]],
  ["\u{1F1F2}\u{1F1E9}", ["moldova", "chisinau", "md"]],
  ["\u{1F1E6}\u{1F1F2}", ["armenia", "yerevan", "am"]],
  ["\u{1F1EC}\u{1F1EA}", ["georgia", "tbilisi", "ge"]],
  ["\u{1F1F0}\u{1F1FF}", ["kazakhstan", "almaty", "kz"]],
  ["\u{1F1EE}\u{1F1F9}", ["italy", "milan", "rome", "it"]],
  ["\u{1F1EA}\u{1F1F8}", ["spain", "madrid", "barcelona", "es"]],
  ["\u{1F1F3}\u{1F1F4}", ["norway", "oslo", "no"]],
  ["\u{1F1E9}\u{1F1F0}", ["denmark", "copenhagen", "dk"]],
  ["\u{1F1EE}\u{1F1EA}", ["ireland", "dublin", "ie"]],
  ["\u{1F1E7}\u{1F1EA}", ["belgium", "brussels", "be"]],
  ["\u{1F1F1}\u{1F1FA}", ["luxembourg", "lu"]],
  ["\u{1F1EE}\u{1F1F8}", ["iceland", "reykjavik", "is"]],
  ["\u{1F1F2}\u{1F1FD}", ["mexico", "mx"]],
  ["\u{1F1E6}\u{1F1F7}", ["argentina", "buenos aires", "ar"]],
  ["\u{1F1FF}\u{1F1E6}", ["south africa", "johannesburg", "za"]],
  ["\u{1F1F9}\u{1F1ED}", ["thailand", "bangkok", "th"]],
  ["\u{1F1FB}\u{1F1F3}", ["vietnam", "hanoi", "vn"]],
  ["\u{1F1EE}\u{1F1E9}", ["indonesia", "jakarta", "id"]],
  ["\u{1F1F2}\u{1F1FE}", ["malaysia", "kuala lumpur", "my"]],
  ["\u{1F1F5}\u{1F1ED}", ["philippines", "manila", "ph"]],
  ["\u{1F1F7}\u{1F1FA}", ["russia", "russian", "moscow", "spb", "saint petersburg", "novosibirsk", "ru"]],
];
const FLAG_RE = /[\u{1F1E6}-\u{1F1FF}]{2}/u;

/**
 * Флаг страны из текста подписи: сначала полные названия, потом коды.
 * Двухбуквенный код учитывается только капсом ("DE", "NL"): строчные "in",
 * "no", "at", "is" — обычные английские слова, и без этого список стран
 * раскрашивался бы случайно.
 */
function flagFromText(text) {
  const raw = String(text || "");
  const low = " " + raw.toLowerCase().replace(/[_/|·()[\]]+/g, " ") + " ";
  if (!low.trim()) return "";
  const codes = new Set(
    raw
      .split(/[^A-Za-z]+/)
      .filter((token) => token.length === 2 && token === token.toUpperCase())
      .map((token) => token.toUpperCase())
  );
  for (const [flag, words] of COUNTRY_FLAGS) {
    for (const word of words) {
      if (word.length <= 2 ? codes.has(word.toUpperCase()) : low.includes(word)) return flag;
    }
  }
  return "";
}

/** Иконка сервера: готовая из имени, иначе страна/город, иначе домен SNI. */
function flagOf(item) {
  const own = String(item.name || "").match(FLAG_RE);
  if (own) return own[0];
  const byName = flagFromText(item.name);
  if (byName) return byName;
  for (const host of [item.sni, item.host]) {
    const text = String(host || "");
    if (!text.includes(".")) continue;
    const tld = text.split(".").pop().toUpperCase();
    const flag = flagFromText(tld);
    if (flag) return flag;
  }
  return "";
}

/** Российский сервер: в подписке не нужен, VPN берут ради зарубежного интернета. */
function isRussianItem(item) {
  if (flagOf(item) === "\u{1F1F7}\u{1F1FA}") return true;
  const text = String(item.name || "").toLowerCase();
  if (text.includes("\u0440\u043e\u0441\u0441\u0438\u044f") || text.includes("\u043c\u043e\u0441\u043a\u0432\u0430")) return true;
  return /(^|[\s|·(\-_])(ru|rus|russia|russian|moscow|spb)([\s|·)\-_.]|$)/.test(text);
}

function isRussianUri(uri) {
  const item = endpointOf(uri);
  return Boolean(item) && isRussianItem(item);
}

/**
 * 443 и 80 остаются приоритетными при проверке, но нестандартные TCP-порты
 * не отбрасываются. Далее учитываются SNI и Reality.
 */
function mobileScore(item) {
  // Предпочитаем 443 и 80, но проверяем и остальные TCP-порты.
  // SNI важнее Reality: на мобильном ТСПУ режет Reality с зарубежным SNI
  // первым, а VLESS/WS на 443 с SNI из белого списка РФ проходит.
  const port = item.port === 443 ? 0 : item.port === 80 ? 100 : 200;
  const sni = sniScore(item) * 10;
  const reality = item.reality ? 0 : 1;
  return port + sni + reality;
}

/**
 * Собирает и сортирует одну группу источников. Оставляет TCP-конфиги на
 * любых портах, отбрасывает повторы по host+SNI+pbk и не даёт
 * одному хосту занять больше двух мест.
 */
async function collectGroup(sources, seen) {
  const items = [];
  const lists = await fetchSourceLists(sources);
  const identities = new Set();
  const perHost = new Map();

  for (const list of lists) {
    for (const uri of list) {
      const item = endpointOf(uri);
      if (!isMobileServer(item)) continue;
      const host = item.host.toLowerCase();
      const taken = perHost.get(host) || 0;
      // Хост из другой группы не берём, а внутри группы — не больше двух
      // записей: иначе один IP с пачкой SNI съест весь список.
      if (taken === 0 && seen.has(host)) continue;
      if (taken >= 2) continue;
      const identity = identityOf(item);
      if (identities.has(identity)) continue;
      seen.add(host);
      identities.add(identity);
      perHost.set(host, taken + 1);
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

/** Один общий список для всех: 90% белые + 10% обычные, без повторов host:port. */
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

/** Возраст проверки: «5 мин назад», «2 ч назад», «3 дн назад». */
function ageLabel(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return "нет данных";
  const min = Math.floor(ms / 60000);
  if (min < 2) return "только что";
  if (min < 60) return min + " мин назад";
  const hours = Math.floor(min / 60);
  if (hours < 48) return hours + " ч назад";
  return Math.floor(hours / 24) + " дн назад";
}

/** alive — свежий, stale — пора обновлять, unknown — нельзя считать рабочим. */
function freshState(updatedAt) {
  const ts = Number(updatedAt) || 0;
  if (!ts) return "unknown";
  const age = Date.now() - ts;
  if (age > ALIVE_UNKNOWN_HOURS * 3600 * 1000) return "unknown";
  if (age > ALIVE_STALE_HOURS * 3600 * 1000) return "stale";
  return "alive";
}

/** Заголовок группы с возрастом последней проверки. */
function groupTitle(group, checkedAt) {
  const base = GROUP_TITLES[group] || group;
  const ts = Number(checkedAt) || 0;
  const state = freshState(ts);
  const age = ageLabel(ts ? Date.now() - ts : 0);
  const tail =
    state === "alive"
      ? "проверено " + age
      : state === "stale"
        ? "последняя проверка " + age
        : ts
          ? "последняя попытка " + age
          : "нет данных";
  return base.replace(/ ═══$/, " · " + tail + " ═══");
}

/** Пул из одной таблицы: alive — проверено в Actions, alive_phone — с телефона. */
async function readAliveTable(env, table) {
  let row;
  try {
    row = await env.DB.prepare(
      "SELECT data, updated_at, checked FROM " + table + " WHERE id = 1"
    ).first();
  } catch (e) {
    // Таблицы ещё нет (первый прогон с телефона) — это не повод терять второй пул.
    return null;
  }
  if (!row || !row.data) return null;
  const updatedAt = Number(row.updated_at) || 0;
  const state = freshState(updatedAt);
  let data;
  try {
    data = JSON.parse(row.data);
  } catch (e) {
    return null;
  }
  const items = [];
  for (const uri of data.white || []) {
    const item = endpointOf(uri);
    if (item) {
      item.group = "white";
      item.checked_at = updatedAt;
      item.state = state;
      items.push(item);
    }
  }
  for (const uri of data.regular || []) {
    const item = endpointOf(uri);
    if (item) {
      item.group = "regular";
      item.checked_at = updatedAt;
      item.state = state;
      items.push(item);
    }
  }
  if (!items.length) return null;
  // Даже проверенный пул пропускаем только по TCP. Если подходящих совсем
  // мало, TCP-конфиги всё равно идут первыми, а UDP не берём никогда. UDP
  // (hysteria2/tuic) запасом не берём никогда: в старом пуле такие записи
  // ещё могут лежать, а мобильный оператор их душит целиком.
  const mobile = items.filter(isMobileServer);
  const fallback = items.filter(
    (item) => !isMobileServer(item) && !UDP_SCHEMES.has(item.scheme)
  );
  const chosen = mobile.length >= MOBILE_MIN ? mobile : mobile.concat(fallback);
  return {
    items: chosen,
    updated_at: updatedAt,
    checked: Number(row.checked) || 0,
    state: state,
  };
}

/**
 * Общий пул для подписки: сначала проверенные через сеть оператора (телефон),
 * потом — проверенные в GitHub Actions. Один host:port — одна запись.
 * Два списка не перетирают друг друга: они лежат в разных таблицах.
 *
 * Живые/устаревшие записи идут в своих группах с возрастом проверки;
 * неизвестные (старше 6 интервалов) уходят в отдельную группу «НЕ ПРОВЕРЕНО»
 * в конце. Их не удаляем: старый пул может ожить, а другой сети он может
 * подойти. Но и не выдаём за только что проверенный.
 */
async function readAlive(env) {
  if (!env || !env.DB) return null;
  try {
    const phone = await readAliveTable(env, "alive_phone");
    const auto = await readAliveTable(env, "alive");
    const seen = new Set();
    const working = [];
    const unknown = [];
    const sources = [];
    if (phone) sources.push({ data: phone, phone: true });
    if (auto) sources.push({ data: auto, phone: false });

    const add = (item, source) => {
      const key = (item.host + ":" + item.port).toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      item.group = source.data.state === "unknown" ? "unknown" : source.phone ? "phone" : item.group;
      item.checked_at = source.data.updated_at;
      item.state = source.data.state;
      (item.group === "unknown" ? unknown : working).push(item);
    };

    // Сначала живые/устаревшие: при совпадении host:port они важнее неизвестных.
    for (const source of sources) {
      if (source.data.state === "unknown") continue;
      for (const item of source.data.items) {
        if (!source.phone && item.group === "regular" && isRussianItem(item)) continue;
        add(item, source);
      }
    }
    for (const source of sources) {
      if (source.data.state !== "unknown") continue;
      for (const item of source.data.items) {
        if (!source.phone && item.group === "regular" && isRussianItem(item)) continue;
        add(item, source);
      }
    }

    const items = working.concat(unknown);
    if (!items.length) return null;
    return {
      items: relabel(items),
      updated_at: Math.max(phone ? phone.updated_at : 0, auto ? auto.updated_at : 0),
      checked: (phone ? phone.checked : 0) + (auto ? auto.checked : 0),
      state: working.length ? "checked" : "unknown",
    };
  } catch (e) {
    console.error("readAlive failed: " + String((e && e.stack) || e));
    return null;
  }
}

/** GET /alive: оба пула вместе — телефон перепроверяет и серверы из Actions. */
async function readAlivePool(env) {
  if (!env || !env.DB) return null;
  try {
    const phone = await readAliveTable(env, "alive_phone");
    const auto = await readAliveTable(env, "alive");
    if (!phone && !auto) return null;
    const white = [];
    const regular = [];
    const seen = new Set();
    for (const source of [phone, auto]) {
      if (!source) continue;
      for (const item of source.items) {
        const key = (item.host + ":" + item.port).toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        (item.group === "white" ? white : regular).push(item.uri);
      }
    }
    return {
      ok: true,
      white: white,
      regular: regular,
      checked: (phone ? phone.checked : 0) + (auto ? auto.checked : 0),
      updated_at: new Date(
        Math.max(phone ? phone.updated_at : 0, auto ? auto.updated_at : 0)
      ).toISOString(),
      phone: Boolean(phone),
    };
  } catch (e) {
    return null;
  }
}

async function saveAlive(env, data, checked, table, ts) {
  if (!env || !env.DB) return false;
  const name = table === "alive_phone" ? "alive_phone" : "alive";
  const updatedAt =
    Math.max(0, Math.min(Date.now() + 5 * 60 * 1000, Number(ts) || Date.now()));
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS " + name + " (id INTEGER PRIMARY KEY, data TEXT NOT NULL, updated_at INTEGER NOT NULL, checked INTEGER NOT NULL DEFAULT 0)"
    ).run();
    // WHERE не даёт запоздавшему ретраю старого прогона перетереть новый пул.
    await env.DB.prepare(
      "INSERT INTO " + name + " (id, data, updated_at, checked) VALUES (1, ?, ?, ?) " +
        "ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, checked = excluded.checked " +
        "WHERE excluded.updated_at >= " + name + ".updated_at"
    )
      .bind(JSON.stringify(data), updatedAt, checked)
      .run();
    return true;
  } catch (e) {
    return false;
  }
}

// Стереть пул: нужно, когда прогон собрал его при включённом VPN — такие
// «живые» серверы на самом деле не проверены сетью оператора.
async function clearAliveTable(env, table) {
  if (!env || !env.DB) return false;
  const name = table === "alive_phone" ? "alive_phone" : "alive";
  try {
    await env.DB.prepare("DELETE FROM " + name + " WHERE id = 1").run();
    return true;
  } catch (e) {
    // Таблицы ещё нет (прогонов с телефона не было) — очищать нечего.
    return /no such table/i.test(String((e && e.message) || e));
  }
}

async function servers(base, env) {
  // Свежий проверенный список важнее сборки «на глаз»: в нём только рабочие серверы.
  const alive = await readAlive(env);
  if (alive) {
    return { items: alive.items, checked: alive.checked, updated_at: alive.updated_at };
  }
  const items = await serversFromSources(base);
  // Ни одной таблицы ещё нет: это первый запуск. Конфиги не проверены —
  // не выдаём их как рабочие. Отдельная группа «НЕ ПРОВЕРЕНО» без timestamp.
  for (const item of items) {
    item.group = "unknown";
    item.checked_at = 0;
    item.state = "unknown";
  }
  return { items: items, checked: 0, updated_at: 0 };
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
  phone: "═══ ПРОВЕРЕНО НА МОБИЛЬНОЙ СЕТИ ═══",
  white: "═══ МОБИЛЬНЫЕ · БЕЛЫЙ СПИСОК ═══",
  regular: "═══ ОБЫЧНЫЕ СЕРВЕРА ═══",
  unknown: "═══ НЕ ПРОВЕРЕНО ═══",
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
      // Возраст проверки виден прямо в заголовке группы: пользователь не
      // должен думать, что старый конфиг проверен только что.
      lines.push(separator(groupTitle(group, item.checked_at)));
    }
    lines.push(item.uri);
  }
  return lines.join("\n") + "\n";
}

async function payload(request, base, env) {
  const pool = await servers(base, env);
  const items = pool.items;
  const account = await verifiedTelegram(request, env);
  const device = deviceId(request);

  let token = "";
  let reason = "";
  const restore = (request.headers.get("X-Device-Restore") || "") === "1";
  if (account) {
    if (device) {
      const issued = await issueForTelegram(env, account, device, deviceLabel(request), restore);
      token = issued.token;
      reason = issued.reason || "";
    } else {
      // В редком браузере без localStorage устройство не назвать, но аккаунт
      // подтверждён — отдаём основной ключ аккаунта.
      token = await tokenForOwner(env, "tg:" + account.id);
    }
  }
  // Без подтверждённого аккаунта новый ключ не создаём: иначе любой анонимный
  // запрос добавлял бы строку в базу и получал бесконечные бесплатные ссылки.

  const url = token ? base + "/sub/" + token : "";
  const devices = account ? await deviceSummary(env, account.id, token) : null;

  return {
    title: PROFILE_TITLE,
    subscription_url: url,
    token: token,
    personal: Boolean(token),
    account: account ? { id: account.id, name: account.name, username: account.username } : null,
    login_required: !token && Boolean(account),
    limit_reached: reason === "limit",
    removed: reason === "removed",
    devices,
    price: { stars: SLOT_STARS, days: SLOT_DAYS },
    happ: url ? "happ://add/" + url : "",
    incy: url ? "incy://add/" + url : "",
    demo: false,
    mode: "cloudflare",
    interval_min: UPDATE_INTERVAL_MIN,
    stats: {
      alive: items.length,
      unknown: items.filter((item) => item.group === "unknown").length,
      checked: pool.checked,
      updated_at: pool.updated_at ? new Date(pool.updated_at).toISOString() : "",
    },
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
    "Добавьте её в Happ или Incy: серверы обновляются автоматически.\n\n" +
    "Команда /devices — сколько устройств подключено и как добавить ещё одно."
  );
}

async function handleTelegram(request, env, base, update) {
  const secret = (env && env.TG_WEBHOOK_SECRET) || "";
  if (!secret) return new Response("webhook disabled", { status: 404 });
  if (request.headers.get("X-Telegram-Bot-Api-Secret-Token") !== secret) {
    return new Response("forbidden", { status: 403 });
  }

  // Telegram запрашивает подтверждение оплаты и ждёт ответ 10 секунд.
  const pay = update && update.pre_checkout_query;
  if (pay) {
    const parts = String(pay.invoice_payload || "").split(":");
    const ok =
      parts[0] === "slot" &&
      String(pay.from && pay.from.id) === parts[1] &&
      pay.currency === "XTR" &&
      Number(pay.total_amount) === SLOT_STARS;
    await tgApi(
      env,
      "answerPreCheckoutQuery",
      ok
        ? { pre_checkout_query_id: pay.id, ok: true }
        : { pre_checkout_query_id: pay.id, ok: false, error_message: "Счёт устарел — откройте покупку заново." }
    );
    return new Response("ok");
  }

  const msg = (update && (update.message || update.edited_message)) || null;
  if (!msg || !msg.chat || msg.chat.type !== "private") return new Response("ok");

  // Оплаченный счёт: звёзды списаны, нужно выдать слот устройства.
  const sp = msg.successful_payment;
  if (sp) {
    const parts = String(sp.invoice_payload || "").split(":");
    const tgId = String(msg.from && msg.from.id);
    let text = "Платёж получен, но не удалось его зачесть. Напишите /help.";
    if (
      parts[0] === "slot" &&
      parts[1] === tgId &&
      sp.currency === "XTR" &&
      Number(sp.total_amount) === SLOT_STARS
    ) {
      const chargeId = String(sp.telegram_payment_charge_id || "").trim();
      const added = chargeId ? await addSlot(env, tgId, chargeId, SLOT_STARS) : { ok: false };
      if (added.ok) {
        const limit = await deviceLimit(env, tgId);
        text =
          "<b>Оплата прошла — устройство добавлено.</b>\n\n" +
          "Теперь на аккаунт можно подключить " +
          limit +
          " устройств(а). Откройте приложение: там ваша ссылка и список устройств.";
      }
    }
    let sent = await tgApi(env, "sendMessage", {
      chat_id: msg.chat.id,
      text: text,
      parse_mode: "HTML",
      reply_markup: { inline_keyboard: [[{ text: "Открыть приложение", web_app: { url: base + "/" } }]] },
    });
    if (!sent || !sent.ok) sent = await tgApi(env, "sendMessage", { chat_id: msg.chat.id, text: text, parse_mode: "HTML" });
    return new Response("ok");
  }

  if (!msg.text) return new Response("ok");

  const chatId = msg.chat.id;
  const tgId = String(chatId);
  const command = String(msg.text).trim().split(/[\s@]/)[0].toLowerCase();
  const token = await tokenForOwner(env, "tg:" + tgId);

  if (!token) {
    await tgApi(env, "sendMessage", {
      chat_id: chatId,
      text: "Сервис временно недоступен, попробуйте через пару минут.",
    });
    return new Response("ok");
  }

  if (command === "/buy" || command === "/devices") {
    const limit = await deviceLimit(env, tgId);
    const link = await slotInvoiceLink(env, tgId);
    const body =
      "<b>Устройства подписки</b>\n\n" +
      "На аккаунт можно подключить " +
      limit +
      " устройств(а). Удалить ненужное устройство можно в приложении: «Аккаунт и устройства» — кнопка «Удалить» освобождает слот.\n\n" +
      "Ещё одно устройство — " +
      SLOT_STARS +
      " ⭐ Telegram на " +
      SLOT_DAYS +
      " дней. Продлевается покупкой ещё раз.";
    const reply = { chat_id: chatId, text: body, parse_mode: "HTML", link_preview_options: { is_disabled: true } };
    if (link) {
      await tgApi(env, "sendMessage", {
        ...reply,
        reply_markup: { inline_keyboard: [[{ text: "Добавить устройство · " + SLOT_STARS + " ⭐", url: link }]] },
      });
    } else {
      await tgApi(env, "sendMessage", { ...reply, text: body + "\n\nСчёт сейчас не создаётся, попробуйте позже." });
    }
    return new Response("ok");
  }

  const known = command === "/start" || command === "/help" || command === "/link" || command === "/app";
  const reply = {
    chat_id: chatId,
    text: known ? startText(base, token) : "Напишите /start — пришлю вашу личную ссылку.",
    parse_mode: "HTML",
    link_preview_options: { is_disabled: true },
  };
  const keyboard = {
    inline_keyboard: [[{ text: "Открыть приложение", web_app: { url: base + "/" } }]],
  };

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
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...BASE_HEADERS,
    },
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const base = url.origin;

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: BASE_HEADERS });

    // Каждое открытие сайта и каждое обновление подписки — бесплатный «тик»
    // сторожа. /ping и /monitor проверяют сами, их не дублируем.
    if ((request.method === "GET" || request.method === "HEAD") && path !== "/ping" && path !== "/monitor") {
      scheduleMonitor(env, ctx);
    }

    const perMinute = RATE_PER_MIN[path];
    if (perMinute && !allowRequest(path + "|" + clientIp(request), perMinute, 60000)) {
      return new Response(JSON.stringify({ error: "too many requests" }), {
        status: 429,
        headers: { "Content-Type": "application/json; charset=utf-8", "Retry-After": "60", ...BASE_HEADERS },
      });
    }

    if (path.startsWith("/art/")) {
      const raw = ART_FILES[path];
      if (!raw) return new Response("not found", { status: 404 });
      const bin = atob(raw);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Response(bytes, {
        headers: {
          "Content-Type": "image/webp",
          "Cache-Control": "public, max-age=31536000, immutable",
          ...BASE_HEADERS,
        },
      });
    }

    if (path === "/" || path === "/app" || path === "/index.html") {
      return new Response(HTML, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          // Свой и Telegram-скрипт, никаких внешних загрузок и фреймов-сюрпризов.
          "Content-Security-Policy":
            "default-src 'none'; script-src 'self' 'unsafe-inline' https://telegram.org; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; form-action 'none'",
          ...BASE_HEADERS,
        },
      });
    }

    if (path === "/tg" || path === "/tg/webhook") {
      if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
      const parsed = await readJsonLimited(request, 200 * 1024);
      if (parsed.tooLarge) return json({ error: "too large" }, 413);
      return handleTelegram(request, env, base, parsed.bad ? null : parsed.data);
    }

    // Разовая установка webhook без токена на руках: секреты остаются в Worker.
    // GET — состояние (getWebhookInfo), POST — переустановить с оплатой звёздами.
    if (path === "/tg/setup") {
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      if (request.method === "GET") return json((await tgApi(env, "getWebhookInfo", {})) || { ok: false });
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      const secret = (env && env.TG_WEBHOOK_SECRET) || "";
      if (!secret) return json({ error: "no webhook secret" }, 503);
      const res = await tgApi(env, "setWebhook", {
        url: base + "/tg",
        secret_token: secret,
        allowed_updates: ["message", "pre_checkout_query"],
        drop_pending_updates: false,
      });
      return json({ ok: Boolean(res && res.ok), telegram: res }, res && res.ok ? 200 : 502);
    }

    if (path === "/healthz" || path === "/health") return json({ ok: true, mode: "cloudflare" });

    // Ручной/внешний триггер проверки: GET или POST с Authorization: Bearer.
    // force=1 — не ждать, пока пул состарится (но часовой лимит всё равно есть).
    if (path === "/cron/check") {
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      return json(await dispatchCheck(env, url.searchParams.get("force") === "1"));
    }

    // Heartbeat из GitHub Actions: «я жив, последний прогон такой-то».
    if (path === "/heartbeat") {
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      await ensureSubs(env);
      const parsed = await readJsonLimited(request, 8 * 1024);
      if (parsed.tooLarge) return json({ error: "too large" }, 413);
      if (parsed.bad) return json({ error: "bad json" }, 400);
      const data = parsed.data || {};
      let ts = Number(data.ts) || Date.now();
      if (ts < 1e12) ts *= 1000;
      ts = Math.max(0, Math.min(Date.now() + 5 * 60 * 1000, ts));
      const prev = Number(await metaGet(env, "heartbeat_ts")) || 0;
      // Запоздавший heartbeat старого прогона не должен «омолаживать» статус.
      if (prev && ts < prev) return json({ ok: true, ignored: true, reason: "older heartbeat" });
      const runId = String(data.run_id || "").slice(0, 80);
      const ok = data.ok === true || data.ok === "true" || data.ok === 1;
      await metaSet(env, "heartbeat_ts", String(ts));
      await metaSet(env, "heartbeat_run", runId);
      await metaSet(env, "heartbeat_ok", ok ? "1" : "0");
      return json({ ok: true, ts: ts, run_id: runId, heartbeat_ok: ok });
    }

    // Deadman's switch: cron/внешний монитор дёргает этот endpoint.
    // dry=1 — посчитать, но не отправлять Telegram (для проверки).
    if (path === "/monitor") {
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      const result = await monitor(env, url.searchParams.get("dry") === "1");
      return json(result, result.ok ? 200 : 503);
    }

    // Публичный «тик» для внешнего планировщика: ни токена, ни данных.
    // Достаточно, чтобы cron-job.org или UptimeRobot открывали URL раз в
    // 5–15 минут. Сам алерт в Telegram всё равно не чаще раза в 3 часа.
    if (path === "/ping") {
      const result = await monitor(env, false);
      return json({ ok: true, alerted: Boolean(result && result.alerted) }, 200);
    }

    if (path === "/api/subscription") {
      // Открытие приложения — повод обновить пул, если он устарел.
      if (ctx && ctx.waitUntil) ctx.waitUntil(refreshIfStale(env));
      return json(await payload(request, base, env));
    }

    // Счёт на дополнительное устройство — только для подтверждённого аккаунта Telegram.
    if (path === "/api/buy") {
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      const parsed = await readJsonLimited(request, 8 * 1024);
      if (parsed.tooLarge) return json({ error: "too large" }, 413);
      const account = await verifiedTelegram(request, env);
      if (!account) return json({ error: "login required" }, 401);
      const link = await slotInvoiceLink(env, account.id);
      if (!link) return json({ error: "invoice unavailable" }, 502);
      return json({ invoice_link: link, stars: SLOT_STARS, days: SLOT_DAYS });
    }

    // Отвязка устройства: его личный ключ сразу перестаёт работать.
    if (path === "/api/device/revoke") {
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      const parsed = await readJsonLimited(request, 8 * 1024);
      if (parsed.tooLarge) return json({ error: "too large" }, 413);
      if (parsed.bad) return json({ error: "bad json" }, 400);
      const account = await verifiedTelegram(request, env);
      if (!account) return json({ error: "login required" }, 401);
      const body = parsed.data;
      const target = String((body && body.device) || "").trim();
      if (!SUB_TOKEN_RE.test(target)) return json({ error: "bad device" }, 400);
      const result = await revokeDevice(env, account.id, target);
      if (!result.ok) return json({ error: result.reason }, result.reason === "primary" ? 409 : 404);
      return json({ ok: true, devices: await deviceSummary(env, account.id, "") });
    }

    // Приём проверенного списка из GitHub Actions и его состояние.
    if (path === "/alive") {
      if (request.method === "GET") {
        // С токеном отдаём сам пул: по нему Actions перепроверяет старые серверы,
        // прежде чем добирать новые (так список не прыгает).
        if (isAliveRequest(request, env)) {
          // ?pool=phone — только пул с телефона: Actions перепроверяет свой
          // пул сам, и телефону незачем тратить на него половину прогона.
          if (url.searchParams.get("pool") === "phone") {
            const phone = await readAliveTable(env, "alive_phone");
            if (!phone) return json({ ok: false, reason: "телефонный пул пуст" });
            return json({
              ok: true,
              white: phone.items.filter((item) => item.group === "white").map((item) => item.uri),
              regular: phone.items.filter((item) => item.group === "regular").map((item) => item.uri),
              checked: phone.checked,
              updated_at: new Date(phone.updated_at).toISOString(),
              phone: true,
            });
          }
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
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405);
      const parsed = await readJsonLimited(request, 2 * 1024 * 1024);
      if (parsed.tooLarge) return json({ error: "too large" }, 413);
      if (parsed.bad) return json({ error: "bad json" }, 400);
      const data = parsed.data || {};
      // Принимаем только разбираемые конфиги поддерживаемых схем без локальных
      // адресов: иначе через утёкший токен можно подсунуть пользователям чужой сервер.
      // Очистка пула с телефона. Только его: пул Actions из телефона не трогаем.
      if (data.clear) {
        if (String(data.origin || "") !== "phone") return json({ error: "clear only for phone pool" }, 400);
        const cleared = await clearAliveTable(env, "alive_phone");
        return json(
          cleared ? { ok: true, cleared: "phone" } : { error: "storage unavailable" },
          cleared ? 200 : 503
        );
      }
      const origin = String(data.origin || "");
      // Время проверки, а не время доставки: запоздавший ретрай не должен
      // выглядеть свежее, чем есть, и не должен перетереть новый пул.
      let ts = Number(data.ts) || Date.now();
      if (ts < 1e12) ts *= 1000;
      ts = Math.max(0, Math.min(Date.now() + 5 * 60 * 1000, ts));
      let white = sanitizeServers(data.white, 600);
      let regular = sanitizeServers(data.regular, 600);
      // Actions присылает и белые списки (обход белых/чёрных списков РКН), и
      // иностранные серверы. Российские адреса выкидываем только из «обычных»:
      // через них не открыть заблокированные сайты. В белой группе российский
      // адрес — норма: там важен SNI из белого списка, а не страна выхода.
      // С телефона берём всё, что реально работает: там фильтр — сеть оператора.
      if (origin !== "phone") {
        regular = regular.filter((uri) => !isRussianUri(uri));
        // Серверы с иконкой страны — вперёд: в Happ такие видно сразу,
        // а безымянные остаются запасом, когда с серверами туго.
        const rank = (uri) => {
          const item = endpointOf(uri);
          return item && flagOf(item) ? 0 : 1;
        };
        white.sort((a, b) => rank(a) - rank(b));
        regular.sort((a, b) => rank(a) - rank(b));
      }
      if (!white.length && !regular.length) return json({ error: "empty" }, 400);
      // Пул с телефона (Termux) лежит отдельно от пула Actions: они не
      // перетирают друг друга, а склеиваются в подписке (телефонные первыми).
      const table = origin === "phone" ? "alive_phone" : "alive";
      const saved = await saveAlive(env, { white, regular }, Number(data.checked) || 0, table, ts);
      return json(
        saved ? { ok: true, white: white.length, regular: regular.length, ts: ts } : { error: "storage unavailable" },
        saved ? 200 : 503
      );
    }

    // Кандидаты для проверки с телефона (Termux): GitHub с мобильной сети
    // недоступен, а этот домен открыт. Отдаём только проверяющему — token.
    if (path === "/candidates") {
      if (request.method !== "GET") return json({ error: "method not allowed" }, 405);
      if (!isAliveRequest(request, env)) return json({ error: "forbidden" }, 403);
      const body = await candidatePayload(ctx);
      return new Response(body, {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          ...BASE_HEADERS,
        },
      });
    }

    if (path === "/api/qr") {
      const qrToken = url.searchParams.get("token") || "";
      const state = await subState(env, qrToken);
      if (!state.ok) return json({ error: "unknown subscription" }, 404);
      try {
        return new Response(qrSvg(base + "/sub/" + qrToken), {
          headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "no-store", ...BASE_HEADERS },
        });
      } catch (e) {
        return json({ error: "qr unavailable" }, 502);
      }
    }

    const sub = path.match(/^\/sub\/([^/]+)$/);
    if (sub) {
      // Клиент обновляет подписку раз в полчаса; больше не нужно даже при сбоях.
      if (!allowRequest("sub|" + sub[1].slice(0, 12) + "|" + clientIp(request), 60, 60000)) {
        return new Response("# too many requests\n", {
          status: 429,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Retry-After": "60", ...BASE_HEADERS },
        });
      }
      if (ctx && ctx.waitUntil) ctx.waitUntil(refreshIfStale(env));
      const state = await subState(env, sub[1]);
      if (!state.ok) {
        const text =
          state.reason === "limit"
            ? "# Лимит устройств исчерпан: добавьте устройство в приложении (" + SLOT_STARS + " звёзд на " + SLOT_DAYS + " дней).\n"
            : state.reason === "revoked"
              ? "# Устройство отвязано. Добавьте его снова в приложении.\n"
              : "unknown subscription\n";
        return new Response(text, {
          status: state.reason === "limit" ? 402 : state.reason === "revoked" ? 403 : 404,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }
      const items = (await servers(base, env)).items;
      if (!items.length) {
        return new Response("# серверы ещё собираются, попробуйте через пару минут\n", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Retry-After": "120", ...BASE_HEADERS },
        });
      }
      const body = buildSubscription(items);
      if (url.searchParams.get("format") === "base64") {
        return new Response(btoa(unescape(encodeURIComponent(body))), {
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...BASE_HEADERS },
        });
      }
      return new Response(body, {
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Profile-Update-Interval": String(Math.max(1, Math.round(UPDATE_INTERVAL_MIN / 60))),
          "Support-Url": SUPPORT_URL,
          "Subscription-Ping-Onopen-Enabled": "1",
          "Cache-Control": "no-store",
          ...BASE_HEADERS,
        },
      });
    }

    return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain", ...BASE_HEADERS } });
  },

  // Cloudflare Cron Trigger (если однажды включат) или ручной вызов:
  // deadman's switch. Сейчас расписание недоступно, сторожа двигают
  // обычный трафик сайта и внешний планировщик на /ping.
  async scheduled(event, env, ctx) {
    const task = monitor(env, false);
    if (ctx && ctx.waitUntil) ctx.waitUntil(task);
    else await task;
  },
};

// Для проверки из Node; на работу Worker не влияет.
export { ageLabel, freshState, groupTitle, endpointOf, relabel, isRussianItem, readAlive };
