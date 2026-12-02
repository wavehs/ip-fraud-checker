#!/bin/bash
cd "$(dirname "$0")" || exit 1

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js не найден."
  echo "Установите его с https://nodejs.org (версия 18 или новее), затем запустите снова."
  read -r -p "Нажмите Enter, чтобы закрыть…"
  exit 1
fi

exec node server.js
