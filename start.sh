#!/bin/bash
cd "$(dirname "$0")" || exit 1

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is not installed or not in PATH."
  echo "Install it from https://nodejs.org (version 18 or newer), then run again."
  exit 1
fi

exec node server.js
