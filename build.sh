#!/bin/sh
# 构建脚本：注入构建时间，便于确认运行中的二进制是不是最新编译的。
# 用法与 cargo build 一致，例如：./build.sh --release
set -e

export BUILD_TIME="$(date -u '+%Y-%m-%d %H:%M UTC')"

exec cargo build "$@"
