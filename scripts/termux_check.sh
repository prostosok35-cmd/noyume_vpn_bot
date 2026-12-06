#!/data/data/com.termux/files/usr/bin/bash
# Проверка конфигов прямо с телефона (Termux) через вашу мобильную сеть.
#
# Зачем: чекер в GitHub Actions стоит за границей, поэтому «живым» у него бывает
# сервер, который ваш оператор не пропускает. Здесь проверка идёт с той же SIM,
# что и Happ, — такие серверы попадают в подписку отдельной группой
# «ПРОВЕРЕНО ЧЕРЕЗ ВАШУ СЕТЬ», выше результатов Actions. Оба пула хранятся
# отдельно и не перетирают друг друга.
#
# Установка (один раз), в Termux:
#   pkg update && pkg install -y python sing-box git
#   pip install aiohttp
#   termux-wake-lock
#
# Запуск:
#   bash scripts/termux_check.sh  # один прогон (~5–10 минут)
# Токен скрипт берёт из .github/workflows/check-alive.yml сам; export ALIVE_TOKEN=...
# нужен только чтобы подставить другой токен.
#   bash scripts/termux_check.sh --loop   # обновлять каждые 30 минут
#   bash scripts/termux_check.sh --publish # дослать отложенный список (сеть пропадала)
#   bash scripts/termux_check.sh --check   # 15 секунд: доходит ли телефон до сайта
#   bash scripts/termux_check.sh --update  # обновить код с GitHub (нужен VPN)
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

# Обновление кода — отдельным режимом, а не перед каждым прогоном.
# С мобильной сети РФ github.com не открывается: обычное `git pull` висело
# две минуты и всё равно падало. Кандидатов и пул телефон теперь берёт с сайта,
# поэтому проверка работает и без GitHub; код обновляется редко и с VPN.
if [ "${1:-}" = "--update" ]; then
  echo "Обновляю код из GitHub — нужен VPN, без него github.com не открывается."
  git -C "$REPO_DIR" pull --ff-only
  exit $?
fi

# Токен не нужно копировать руками: он уже лежит в workflow-файле этого репозитория.
# Ручной export оставлен для случая, когда надо подставить другой токен.
if [ -z "${ALIVE_TOKEN:-}" ]; then
  ALIVE_TOKEN=$(sed -n "s/.*secrets\.ALIVE_TOKEN || '\([^']*\)'.*/\1/p" \
    "$REPO_DIR/.github/workflows/check-alive.yml" 2>/dev/null | head -n 1 || true)
  if [ -n "$ALIVE_TOKEN" ]; then
    export ALIVE_TOKEN
    echo "ALIVE_TOKEN взят из .github/workflows/check-alive.yml"
  fi
fi

if [ -z "${ALIVE_TOKEN:-}" ]; then
  echo "Не задан ALIVE_TOKEN и не нашёлся в .github/workflows/check-alive.yml."
  echo "Задайте его без угловых скобок: export ALIVE_TOKEN=ваш_токен"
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

# Включённый VPN ломает саму суть проверки: трафик уходит через зарубежный
# выход, и «живыми» оказываются серверы, которые ваш оператор не пропускает.
# Один такой прогон уже попал в пул, поэтому проверяем интерфейсы.
vpn_interface() {
  local p n
  for p in /sys/class/net/*; do
    n="${p##*/}"
    case "$n" in
      tun*|tap*|wg*|tailscale*|ipsec*|xfrm*) echo "$n"; return 0 ;;
    esac
  done
  return 1
}

run_once() {
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') проверка с телефона ==="
  if vpn_if="$(vpn_interface)" && [ "${ALLOW_VPN:-0}" != "1" ]; then
    echo "!! на телефоне включён VPN ($vpn_if): проверка пошла бы через него," >&2
    echo "   а не через сеть оператора. Выключите VPN и повторите запуск." >&2
    echo "   Проверить через VPN намеренно: ALLOW_VPN=1 bash $0" >&2
    return 1
  fi
  # Меньше параллельных проверок, чем на сервере: телефон не выдержит 20 sing-box.
  python "$REPO_DIR/scripts/check_alive.py" \
    --singbox "$(command -v sing-box)" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --concurrency 6 \
    --timeout 8 \
    --prefilter-concurrency 100 \
    --prefilter-timeout 6 \
    --max-checks-white 300 \
    --max-checks-regular 60 \
    --limit-white 80 \
    --limit-regular 20 || echo "прогон завершился с ошибкой — пул не тронут"
}

if [ "${1:-}" = "--loop" ]; then
  while true; do
    run_once
    echo "следующая проверка через $((INTERVAL / 60)) мин"
    sleep "$INTERVAL"
  done
else
  run_once
fi
