#!/bin/sh
# Сборка rds-agent: Windows (x86_64-pc-windows-msvc, cargo-xwin) и Linux (x86_64-unknown-linux-musl, статический)
# в docker-образе с rust + cargo-xwin + musl-tools; готовые файлы → panel/app/static/agent (раздаёт панель, в git не кладутся).
set -e
cd "$(dirname "$0")"
IMG=${RDS_RUST_IMG:-rds-rust-build}
docker run --rm -v "$PWD":/w -v "${CARGO_CACHE:-$HOME/.cache/rds-cargo}":/usr/local/cargo/registry -v "${XWIN_CACHE:-$HOME/.cache/rds-xwin}":/root/.cache/cargo-xwin -w /w "$IMG" sh -c \
  'cargo build --release --target x86_64-unknown-linux-musl && cargo xwin build --release --target x86_64-pc-windows-msvc'
mkdir -p ../panel/app/static/agent
cp target/x86_64-pc-windows-msvc/release/rds-agent.exe ../panel/app/static/agent/rds-agent.exe
cp target/x86_64-unknown-linux-musl/release/rds-agent ../panel/app/static/agent/rds-agent-linux
ls -la ../panel/app/static/agent
