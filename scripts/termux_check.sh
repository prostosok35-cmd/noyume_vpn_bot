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
#   export ALIVE_TOKEN=...        # тот же токен, что в Sites → Secrets
#   bash scripts/termux_check.sh  # один прогон (~5–10 минут)
#   bash scripts/termux_check.sh --loop   # обновлять каждые 30 минут
#
# Телефон и GitHub Actions работают параллельно: пул с телефона пишется
# в отдельную таблицу и в подписке идёт первым, результаты Actions — запасом.

set -euo pipefail

ALIVE_URL="${ALIVE_URL:-https://noyume-vpn-90fo5n.freebuff.site/alive}"
REPO_DIR="${REPO_DIR:-$HOME/noyume_vpn_bot}"
INTERVAL="${INTERVAL:-1800}"

if [ -z "${ALIVE_TOKEN:-}" ]; then
  echo "Не задан ALIVE_TOKEN. Это тот же токен, что Sites → Secrets → ALIVE_TOKEN:"
  echo '  export ALIVE_TOKEN=...'
  exit 1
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

if [ -d "$REPO_DIR/.git" ]; then
  git -C "$REPO_DIR" pull --ff-only || echo "git pull не удался — проверяю тем, что есть"
fi

run_once() {
  echo "=== $(date '+%Y-%m-%d %H:%M:%S') проверка с телефона ==="
  # Меньше параллельных проверок, чем на сервере: телефон не выдержит 20 sing-box.
  python "$REPO_DIR/scripts/check_alive.py" \
    --singbox "$(command -v sing-box)" \
    --url "$ALIVE_URL" \
    --token "$ALIVE_TOKEN" \
    --origin phone \
    --concurrency 6 \
    --timeout 8 \
    --prefilter-concurrency 50 \
    --prefilter-timeout 4 \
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
