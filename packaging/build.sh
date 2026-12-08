#!/usr/bin/env bash
# Build a single-file Linux executable:  ./packaging/build.sh   ->  dist/github-automation-bot
# (Run this ON Linux. A Windows .exe must be built on Windows — see build.bat or the GitHub release workflow.)
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pip install -r requirements.txt pyinstaller
python3 -m PyInstaller --noconfirm --clean --onefile --name github-automation-bot \
  --collect-data tzdata --collect-submodules telebot --hidden-import cryptography \
  bot.py
mkdir -p dist/package
cp dist/github-automation-bot dist/package/
cp .env.example dist/package/.env.example
echo "Done: dist/package/github-automation-bot  (copy .env.example to .env next to it, fill it in, run ./github-automation-bot)"
