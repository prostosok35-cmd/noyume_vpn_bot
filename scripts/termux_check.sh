#!/data/data/com.termux/files/usr/bin/bash
# Проверка конфигов прямо с телефона (Termux) через вашу мобильную сеть.
#
# Зачем: чекер в GitHub Actions стоит за границей, поэтому «живым» у него бывает
# сервер, который ваш оператор не пропускает. Здесь проверка идёт с той же SIM,
# что и Happ, — такие серверы попадают в подписку отдельной группой
# «ПРОВЕРЕНО НА МОБИЛЬНОЙ СЕТИ», выше результатов Actions. Оба пула хранятся
# отдельно и не перетирают друг друга: телефон пишет только в свою таблицу.
#
# Что проверяет телефон, а что нет. С мобильной сети зарубежные адреса
# закрыты напрямую (curl до Cloudflare отдаёт 000), поэтому иностранный
# сервер отсюда проверить нельзя в принципе — он падает ещё до sing-box.
# Поэтому здесь проверяются только белые списки (обход через SNI)
# и прочие конфиги, до которых сеть оператора реально доходит
# (--skip-foreign). Обычные зарубежные серверы собирает и проверяет
# GitHub Actions, у него зарубежная сеть: подписка складывает оба пула.
#
# Установка (один раз), в Termux:
#   pkg update && pkg install -y python sing-box git
#   pip install aiohttp
#   termux-wake-lock
#
# Запуск:
#   bash scripts/termux_check.sh  # один прогон (обычно 5–15 минут, потолок 30)
# Токен скрипт берёт из ~/.noyume_alive_token — личный файл на телефоне
# (в репозитории токена нет: он публичный). export ALIVE_TOKEN=... нужен
# только чтобы подставить другой токен.
#   bash scripts/termux_check.sh --loop   # обновлять каждые 30 минут
#   bash scripts/termux_check.sh --publish # дослать отложенный список (сеть пропадала)
#   bash scripts/termux_check.sh --check   # 20 секунд: сайт, токен и кандидаты
#   bash scripts/termux_check.sh --why     # почему белые не проходят: TCP, TLS по SNI
#   bash scripts/termux_check.sh --why-uri 'vless://…'  # то же для одного конфига
#   bash scripts/termux_check.sh --why-uri 'https://…'  # или для подписки (до 5)
#   bash scripts/termux_check.sh --why-host host:port [sni]  # один адрес без конфига
#   bash scripts/termux_check.sh --update  # обновить код с GitHub (нужен VPN или NOYUME_PROXY)
#
# VPN на телефоне можно не выключать. Включите в VPN-клиенте раздельное
# туннелирование (App bypass / Routing) и исключите Termux: весь телефон
# останется под VPN, а Termux пойдёт напрямую через оператора — именно этого
# требует проверка. Чтобы сайт и обновление кода при этом всё равно шли через
# VPN, укажите HTTP-порт клиента (v2rayNG — 10809, Hiddify — 12334):
#   export NOYUME_PROXY=http://127.0.0.1:10809
# Проверка конфигов через этот прокси не идёт никогда.
#
# Как чекер понимает, что проверка честная: по стране внешнего IP (Россия —
# трафик идёт через оператора) и по маршруту по умолчанию (tun*/wg*/ppp* —
# туннель, wlan* — Wi-Fi). Если прогон всё же остановлен с «Termux идёт не через
# оператора», проверьте, что телефон на мобильных данных, Termux в исключениях
# клиента и Termux перезапущен после этого. Пропустить страховку вручную:
# ALLOW_VPN=1 bash scripts/termux_check.sh.
#
# Телефон и GitHub Actions работают параллельно: пул с телефона пишется
# в отдельную таблицу и в подписке идёт первым, результаты Actions — запасом.
#
# Если адреса сайта (Cloudflare) с этой сети не открываются, прогон сам
# поднимает локальный прокси через уже проверенный конфиг и ходит на сайт
# через него. Проверка конфигов при этом идёт напрямую, без туннеля.

set -euo pipefail

ALIVE_URL="${ALIVE_URL:-https://noyume-vpn-90fo5n.freebuff.site/alive}"
REPO_DIR="${REPO_DIR:-$HOME/noyume_vpn_bot}"
INTERVAL="${INTERVAL:-1800}"
# Жёсткий потолок одного прогона: --budget-minutes 24 — внутренний бюджет
# проверок, а сверху ещё время на публикацию, туннель и повторы сети.
# Пауза между прогонами считается как INTERVAL минус длительность прогона:
# при 1800 и прогоне в 8–24 минуты перерыв выходит от 6 до 22 минут. Свежие
# белые списки (igareck) меняют входной адрес каждый час, поэтому раз в 30
# минут телефон успевает проверить свежие адреса, а не только вчерашние.
# Если чекер всё-таки зависнет вне бюджетной логики, обрываем его сами,
# чтобы --loop не стоял вечно. Переопределение: RUN_TIMEOUT=3600 …
RUN_TIMEOUT="${RUN_TIMEOUT:-2100}"

# timeout(1) есть в coreutils (в Termux обычно стоит), но если его нет —
# запускаем без потолка, а не ломаем команду «timeout: not found».
with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  else
    "$@"
  fi
}

# HTTP-порт VPN-клиента (v2rayNG — 10809, Hiddify — 12334, Clash — 7890,
# NekoBox — 2080; список шире, см. цикл ниже). Нужен, чтобы сайт, кандидаты и GitHub открывались через
# VPN, пока сам Termux выведен из VPN и проверка идёт напрямую с сети
# оператора. Задавать руками не обязательно: если порт не задан, ищем
# слушающий локальный порт сами. Без этого прогон на телефоне кончался
# «туннель не поднялся» и список не отправлялся.
if [ -z "${NOYUME_PROXY:-}" ]; then
  # Одного «порт слушает» мало: рядом бывают socks-порт и панель клиента, а
  # HTTP-прокси только один. Поэтому порт проверяется запросом к сайту через
  # него, и берётся первый, который ответил.
  for port in 10809 12334 7890 2080 1080 1081 10808 2081 2334 7891 8118 8888 1087 9090; do
    (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || continue
    found="http://127.0.0.1:$port"
    if command -v curl >/dev/null 2>&1; then
      code=$(curl -s -o /dev/null -m 8 -x "$found" -w '%{http_code}' "$ALIVE_URL" 2>/dev/null)
      case "$code" in
        2*|3*|4*) ;;  # прокси ответил (401/403 тоже), значит годен
        *)
          echo "порт $port слушает, но как прокси не работает — пробую другой"
          continue
          ;;
      esac
    fi
    NOYUME_PROXY="$found"
    export NOYUME_PROXY
    echo "NOYUME_PROXY не задан — нашёл локальный прокси VPN-клиента: $NOYUME_PROXY"
    break
  done
fi

# Обновление кода — отдельным режимом, а не перед каждым прогоном.
# С мобильной сети РФ github.com не открывается: обычное `git pull` висело
# две минуты и всё равно падало. Кандидатов и пул телефон теперь берёт с сайта,
# поэтому проверка работает и без GitHub; код обновляется редко и с VPN.
if [ "${1:-}" = "--update" ]; then
  # git умеет и socks5h://, поэтому прокси подходит любой.
  export GIT_TERMINAL_PROMPT=0
  # Прокси, который принял соединение и замолчал, держит git минутами;
  # обрываем попытку сами.
  try_pull() {
    local label="$1"
    shift
    echo "Обновляю код из GitHub ($label)..."
    with_timeout 90 git -C "$REPO_DIR" \
      -c http.lowSpeedLimit=1 -c http.lowSpeedTime=20 -c http.version=HTTP/1.1 \
      "$@" pull --ff-only
  }

  ok=0
  if [ -n "${NOYUME_PROXY:-}" ]; then
    # Через прокси бывает обрыв TLS на середине рукопожатия (`unexpected eof`):
    # узел закрыл туннель. Это часто лечится повтором — вторая попытка.
    for attempt in 1 2; do
      try_pull "через $NOYUME_PROXY, попытка $attempt" \
        -c "http.proxy=$NOYUME_PROXY" && { ok=1; break; }
      [ "$attempt" = 1 ] && sleep 3
    done
    # Прокси мог быть мёртвым узлом: пробуем напрямую (с раздельным
    # туннелированием Termux иногда выпускают в интернет и без VPN).
    if [ "$ok" = 0 ]; then
      try_pull "напрямую" && ok=1
    fi
  else
    try_pull "напрямую" && ok=1
  fi

  if [ "$ok" = 1 ]; then
    echo "Код обновлён."
    exit 0
  fi

  echo
  echo "Не удалось обновить код: GitHub не открылся ни одним способом."
  echo "Что можно сделать:"
  echo "  1) включить VPN и задать прокси-порт клиента (v2rayNG — 10809,"
  echo "     Hiddify — 12334): export NOYUME_PROXY=http://127.0.0.1:10809"
  echo "  2) выбрать в клиенте другой узел: обрыв TLS обычно значит, что"
  echo "     этот узел не пускает GitHub;"
  echo "  3) если NOYUME_PROXY уже задан, попробовать без него: unset NOYUME_PROXY."
  echo
  echo "Проверке конфигов обновление не нужно: кандидаты и пул она берёт с сайта."
  exit 1
fi

# Пул с воркера — общий: телефонный пул + пул GitHub Actions. Серверы
# Actions уже проверены настоящим трафиком (пусть и из-за границы), поэтому
# на SIM остаётся проверить только то, пускает ли их оператор. Отдельный
# запрос ?pool=phone раньше отдавал только телефонную таблицу (в ней была
# одна мёртвая запись) и скрывал от телефона все живые серверы Actions.
#
# Источник токена: export ALIVE_TOKEN=... (подставить на один запуск) или
# ~/.noyume_alive_token — личный файл на телефоне, в репозиторий не попадает
# (репозиторий публичный, токена в нём нет).
if [ -z "${ALIVE_TOKEN:-}" ]; then
  token_file="$HOME/.noyume_alive_token"
  if [ -f "$token_file" ]; then
    ALIVE_TOKEN=$(head -n 1 "$token_file" 2>/dev/null | tr -d '[:space:]' || true)
    if [ -n "$ALIVE_TOKEN" ]; then
      export ALIVE_TOKEN
      echo "ALIVE_TOKEN взят из $token_file"
    fi
  fi
fi

if [ -z "${ALIVE_TOKEN:-}" ]; then
  echo "Не задан ALIVE_TOKEN. Варианты:"
  echo "  1) сохранить токен на телефоне один раз:"
  echo "     printf '%s\\n' 'ваш_токен' > ~/.noyume_alive_token && chmod 600 ~/.noyume_alive_token"
  echo "  2) или экспортировать: export ALIVE_TOKEN=ваш_токен (без угловых скобок)."
  exit 1
fi

# Убрать пул, собранный с включённым VPN: такие серверы на самом деле не
# проверены сетью оператора. Проверка при этом не запускается.
if [ "${1:-}" = "--clear-phone" ]; then
  python "$REPO_DIR/scripts/check_alive.py" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --clear-phone
  exit $?
fi

# Дослать список, который проверка уже собрала, но не смогла отправить из-за
# обрыва сети. Sing-box для этого не нужен — запуск мгновенный.
if [ "${1:-}" = "--publish" ] || [ "${1:-}" = "--check" ]; then
  mode=--publish-pending
  [ "${1:-}" = "--check" ] && mode=--check-site
  python "$REPO_DIR/scripts/check_alive.py" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    "$mode"
  exit $?
fi

# Разбор «почему не проходит»: по нескольким белым конфигам из пула печатает
# TCP, TLS по SNI и настоящую строку из лога sing-box. «HTTP 502» в прогоне —
# это ответ локального sing-box («соединение не открылось»), а не ответ сервера.
if [ "${1:-}" = "--why" ]; then
  python "$REPO_DIR/scripts/check_alive.py" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --singbox "$(command -v sing-box || echo sing-box)" \
    --why "${2:-5}"
  exit $?
fi

# То же для одного конфига: ссылку можно взять в клиенте (Happ → поделиться
# профилем). Скрипт печатает только тип, адрес, порт и SNI — ключи не выводит.
if [ "${1:-}" = "--why-uri" ]; then
  python "$REPO_DIR/scripts/check_alive.py" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --singbox "$(command -v sing-box || echo sing-box)" \
    --why-uri "${2:-}" \
    --why "${3:-5}"
  exit $?
fi

# Когда узел нельзя выгрузить ссылкой (подписка в Happ не даёт экспорта):
# проверяем только адрес и SNI из профиля — этого хватает, чтобы понять,
# пропускает ли его оператор.
if [ "${1:-}" = "--why-host" ]; then
  python "$REPO_DIR/scripts/check_alive.py" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --singbox "$(command -v sing-box || echo sing-box)" \
    --why-host "${2:-}" \
    --why-sni "${3:-}"
  exit $?
fi

command -v sing-box >/dev/null 2>&1 || {
  echo "Нет sing-box. Установите: pkg install -y sing-box"
  exit 1
}
python -c "import aiohttp" 2>/dev/null || {
  echo "Нет aiohttp. Установите: pip install aiohttp"
  exit 1
}

# Не даём Android усыпить процесс и оборвать проверку.
command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock || true

run_once() {
  local started
  started=$(date +%s)
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') проверка с телефона ==="
  # Про VPN решает сам чекер: наличие tun-интерфейса ничего не говорит (при
  # раздельном туннелировании он есть, а трафик Termux идёт напрямую). Он делает
  # настоящий HTTPS-запрос к адресам, закрытым с мобильной сети, и отказывается
  # считать результаты, если запрос проходит (TCP-рукопожатие само по себе ничего
  # не доказывало: SYN проходит и при блокировке по SNI). В сообщении видно
  # маршрут по умолчанию — Wi-Fi, мобильная сеть или туннель.
  # ALLOW_VPN=1 — пропустить эту страховку: через VPN намеренно или когда у
  # вашего оператора GitHub просто открыт.
  allow=()
  if [ "${ALLOW_VPN:-0}" = "1" ]; then
    allow+=(--allow-vpn)
  fi
  # Меньше параллельных проверок, чем на сервере: телефон не выдержит 20 sing-box.
  # 12 с на конфиг и один повтор: с мобильной сети первый запрос через живой
  # белый список часто не укладывается в 8 с (вышка, CGNAT, TLS до зарубежного
  # узла) и сервер выбрасывался как «таймаут». Повтор дешевле потерянного
  # рабочего конфига: прогон всё равно упирается в бюджет 8 минут, а не в эти
  # секунды.
  # Сетевой фильтр на телефоне — самый деликатный шаг: 64 одновременных
  # TCP-рукопожатия на мобильном канале дают потери, и живой адрес отсекается
  # по таймауту ещё до sing-box (было 4 проходимых из 120, хотя те же конфиги
  # работают в Happ). 12 соединений и 8 с на адрес: медленнее, зато честно.
  # --skip-foreign: зарубежные серверы с этой сети не открываются (TCP 443
  # закрыт), поэтому их перепроверка — это сотня гарантированных 502 и десять
  # минут ожидания. Их пул собирает Actions, телефон в него не лезет.
  # Бюджет 24 минуты: потолок прогона 35 минут, поэтому время остаётся.
  # Раньше было 8 минут, и на проверку трафиком оставалось всего пара минут —
  # именно из-за этого находилось 2–4 рабочих конфига, хотя список кандидатов
  # был в разы больше.
  # --prefilter-budget 300: сетевой фильтр кандидатов ограничен по времени.
  # Без этого потолка 2500 адресов при 12 соединениях и 8 с на адрес — это
  # около 28 минут, и на проверку трафиком не оставалось ничего.
  # --prefilter-recover-max 400: отвергнутые перепроверяем не все, иначе
  # фильтр удваивается по времени и съедает весь бюджет.
  # --traffic-fallback 300: когда фильтр пропустил мало, ступень 2 всё равно
  # получает работу. Такие адреса проверяются один раз, без повторов.
  # --pool-scope all: телефон проверяет не только свой пул (он бывал из 1
  # записи), но и пул GitHub Actions — там уже отобраны серверы, которые
  # реально несут трафик. На SIM проверяется, какие из них пропускает
  # оператор; найденные попадают в телефонный пул и в подписку первыми.
  # --pool-prefilter on: адреса пула сначала проходят TCP-фильтр, и только
  # прошедшие проверяются sing-box — иначе 150 чужих конфигов съедят весь
  # бюджет прогона.
  # with_timeout: если чекер зависнет вне бюджетной логики (сеть, sing-box),
  # обрываем прогон сами — цикл --loop не должен висеть вечно.
  rc=0
  with_timeout "$RUN_TIMEOUT" python "$REPO_DIR/scripts/check_alive.py" \
    --singbox "$(command -v sing-box)" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --concurrency 8 \
    --timeout 12 \
    --retry-fresh 1 \
    --prefilter-concurrency 12 \
    --prefilter-timeout 6 \
    --prefilter-budget 300 \
    --prefilter-recover-max 400 \
    --prefilter-retry 4 \
    --prefilter-retry-timeout 6 \
    --prefilter-retry-max 600 \
    --prefilter-retry-budget 150 \
    --traffic-fallback 300 \
    --pool-prefilter on \
    --pool-scope all \
    --tls-variant "${TLS_VARIANT:-}" \
    --tls-retry chrome-fragment \
    --check-batch 20 \
    --max-checks-white 600 \
    --limit-white 150 \
    --skip-foreign \
    --no-ru-probe \
    --budget-minutes 24 \
    --pool-share 0.3 \
    "${allow[@]}" || rc=$?
  if [ "$rc" = 124 ]; then
    echo "прогон остановлен: висел дольше $((RUN_TIMEOUT / 60)) мин — пул не тронут"
  elif [ "$rc" != 0 ]; then
    echo "прогон завершился с ошибкой — пул не тронут"
  fi
  RUN_SECONDS=$(( $(date +%s) - started ))
}

if [ "${1:-}" = "--loop" ]; then
  echo "цикл: прогон сейчас, дальше каждые $((INTERVAL / 60)) мин; потолок прогона — $((RUN_TIMEOUT / 60)) мин"
  while true; do
    run_once
    # Ждём до следующего окна с учётом того, сколько шёл прогон: иначе
    # «раз в 30 минут» на деле превращается в 30 минут + время проверки.
    wait_for=$(( INTERVAL - RUN_SECONDS ))
    [ "$wait_for" -lt 60 ] && wait_for=60
    echo "прогон занял $((RUN_SECONDS / 60)) мин, следующая проверка через $((wait_for / 60)) мин"
    # Печатаем время следующего прогона: в тишине эти минуты выглядят
    # как «Termux завис», хотя всё просто ждёт своего окна.
    echo "(следующий прогон примерно в $(date -d "+${wait_for} seconds" '+%H:%M' 2>/dev/null || echo "+$((wait_for / 60)) мин"))"
    sleep "$wait_for"
  done
else
  run_once
fi
