#!/bin/bash
# 启动 CHY国际航空集团官网（gunicorn 生产模式）
cd "$(dirname "$0")"
exec python3 -m gunicorn -c gunicorn.conf.py chyweb_site:app
