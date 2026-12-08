# Configuration and deployment

## Configuration

| Variable | Default | Purpose |
|---|---:|---|
| `BOT_TOKEN` | — | Required Telegram token |
| `ADMIN_CHAT_ID` | — | Required primary admin ID |
| `ADMIN_IDS` | — | Extra admin IDs |
| `DATA_ENCRYPTION_KEY` | automatic local key | Production Fernet key from secret manager |
| `DATA_ENCRYPTION_KEY_OLD` | — | Previous key(s), comma-separated, used only while rotating |
| `PIN_UNLOCK_SECONDS` | `900` | How long a correct PIN keeps protected actions unlocked |
| `RATE_LIMIT_ACTIONS` / `RATE_LIMIT_WINDOW` | `40` / `10` | Per-user flood limit (admins exempt) |
| `DB_FILE` | `users.json` | Encrypted user database |
| `LOG_FILE` / `LOG_LEVEL` | `bot.log` / `INFO` | Redacted rotating logs |
| `HTTP_TIMEOUT` / `HTTP_MAX_RETRIES` | `15` / `3` | HTTP reliability controls |
| `GIT_BLOB_WORKERS` | `12` | Archive upload concurrency (1–16) |
| `BULK_REPO_WORKERS` | `2` | Batch repository concurrency (1–3) |
| `BULK_DOWNLOAD_WORKERS` | `3` | Download concurrency (1–4) |
| `CLI_THEME` | `cyber` | `cyber` or `classic` startup theme |
| `CLI_USER_LOG_TTL` | `10` | Interactive user-log lifetime; `0` disables it |

## Deployment

Persist `users.json` and `users.json.key` for local automatic encryption, or persist `users.json` and retain the same managed `DATA_ENCRYPTION_KEY` across deployments. The Docker image supplies `p7zip-full` for RAR extraction and the project includes a systemd unit for Linux services.

- **Polling conflict (409):** stop duplicate bot processes/containers; one Telegram token supports one long-polling consumer.
- **Encrypted database cannot open:** restore the original key; do not replace the key while retaining the old database.
- **Scanner blocks upload:** remove secrets, use environment variables, add local files to `.gitignore`, rotate exposed credentials, and re-upload.
- **RAR extraction fails:** use the supplied Docker setup or install `7z`/`unrar` on the host.

## Key rotation

1. Generate a new key (`python -c "from security import generate_key; print(generate_key())"`).
2. Set `DATA_ENCRYPTION_KEY_OLD=<current key>` and `DATA_ENCRYPTION_KEY=<new key>`, then restart.
3. Data stays readable and is re-encrypted with the new key as each user's record is saved.
4. After all active users have used the bot once, remove `DATA_ENCRYPTION_KEY_OLD`.

## Backups

The bot keeps three rolling encrypted copies (`users.json.bak.1–3`, hourly) and restores from them automatically if `users.json` is corrupted. Back up the key separately from the database.

## Windows `.exe` and Linux binary

No Python needed on the target machine.

**Download (recommended):** push a tag (`git tag v3.3.0 && git push --tags`) or run **Actions → Build executables**. GitHub builds `github-automation-bot-windows.zip` (with the `.exe`) and `github-automation-bot-linux.zip`, runs the tests first, and attaches them to the Release.

**Build yourself** (each OS builds its own; Windows `.exe` cannot be built on Linux):

| OS | Command | Output |
|---|---|---|
| Windows | `packaging\build.bat` | `dist\package\github-automation-bot.exe` |
| Linux | `./packaging/build.sh` | `dist/package/github-automation-bot` |

**Run:** put the executable in its own folder, copy `.env.example` to `.env` beside it, fill in `BOT_TOKEN`, `ADMIN_CHAT_ID` (and `DATA_ENCRYPTION_KEY`), then double-click it (Windows) or run `./github-automation-bot` (Linux). `users.json` and `bot.log` are created next to the executable — back them up with the key. RAR support needs 7-Zip or unrar installed on that machine.
