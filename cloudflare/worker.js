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
</style>
</head>
<body>
<main>
<header>
<div class="brand"><div class="logo">🛡</div><div>Noyume VPN</div></div>
<div class="pill"><span class="dot" id="statusDot"></span><span id="statusText">загрузка…</span></div>
</header>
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
<div class="qr" id="qrWrap"><img id="qrImage" alt="QR подписки"></div>
</section>
<section class="card login-card" id="loginCard">
<div class="label">Вход по аккаунту</div>
<p id="loginText">Откройте приложение через бота @noyume_vpn_bot — подписка привяжется к вашему аккаунту Telegram.</p>
<a class="btn primary" id="botLink" href="https://t.me/noyume_vpn_bot" style="margin-top:12px">Открыть бота</a>
<button class="btn primary" id="restoreBtn" type="button" style="display:none;margin-top:12px">Подключить это устройство</button>
</section>
<section class="card" id="devicesCard" style="display:none;margin-top:14px">
<div class="label">Аккаунт и устройства</div>
<div class="who" id="who">—</div>
<div class="dev-count" id="devCount">—</div>
<div class="dev-list" id="devList"></div>
<button class="btn primary buy-btn" id="buyBtn" type="button">Добавить устройство · 10 ⭐</button>
<div class="hint" id="devHint"></div>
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

  function render() {
    if (!data) return;
    var missing = !data.subscription_url;
    $('linkCard').style.display = missing ? 'none' : 'block';
    $('loginCard').style.display = missing ? 'block' : 'none';
    if (missing) {
      var removed = Boolean(data.removed);
      $('loginText').textContent = removed
        ? 'Устройство удалено, слот свободен. Ссылка этого устройства больше не работает — подключите его снова кнопкой ниже, когда понадобится.'
        : data.account
          ? 'Лимит устройств исчерпан. Удалите старое устройство ниже, чтобы освободить слот, — или добавьте ещё одно за 10 ⭐.'
          : 'Ссылка выдаётся по аккаунту Telegram. Откройте приложение через бота @noyume_vpn_bot — подписка привяжется к аккаунту.';
      $('botLink').style.display = removed ? 'none' : '';
      $('restoreBtn').style.display = removed ? '' : 'none';
      renderDevices();
      $('statusText').textContent = data.account ? 'нужно устройство' : 'нет входа';
      $('statusDot').classList.add('bad');
      $('statServers').textContent = (data.servers || []).length;
      $('statUpd').textContent = data.interval_min + ' мин';
      return;
    }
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
  const lists = await Promise.all(sources.map(fetchSource));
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
