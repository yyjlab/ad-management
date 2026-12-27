#!/bin/sh
# First installation only. No application credentials are written to Compose files.
set -eu
cd "$(dirname "$0")"
docker compose -f compose.fresh.yaml up -d --build --wait
docker compose -f compose.fresh.yaml exec -T employee-be python app.py --setup-code
printf '%s\n' '打开 http://服务器地址/admin 登录并配置。'
