# 🚀 GitHub AI Repo Bot

Manage GitHub from Telegram: publish archives, create repositories from an idea, generate docs with AI, edit repos, handle issues/PRs/releases, and run a privacy-safe admin panel — via buttons **or** slash commands.

[Quick start](#quick-start) · [Commands](#commands) · [Features](#features) · [Docs](#documentation) · [Tests](#development)

## Quick start

1. Create a bot with [@BotFather](https://t.me/BotFather) and get your numeric ID from [@userinfobot](https://t.me/userinfobot).
2. `cp .env.example .env` and fill in:

```dotenv
BOT_TOKEN=123456789:your-bot-token
ADMIN_CHAT_ID=123456789
DATA_ENCRYPTION_KEY=   # python -c "from security import generate_key; print(generate_key())"
```

3. Run it:

```bash
pip install -r requirements.txt && python bot.py     # or: make run
docker compose up -d --build                          # or Docker
```

4. Open the bot, send `/start`, then `/setgithub` and (optionally) `/setai` in **private chat**.

## Using the bot

**Buttons.** `/menu` shows a compact home screen: *New Repo · AI Suggest · Archive Upload · Upload to Repo · My Repos · Edit Repo · Live Preview · GitHub Extras*, plus three grouped submenus — **🗂 Repo tools** (fork, download, star, replace, delete), **🤖 AI & accounts** (models, accounts, status, history, setup) and **⚙️ Settings & help** (language, time zone, help, guide, support).

**Commands.** Every button flow also has a typed shortcut. The native `/` menu is localised (English, हिन्दी, বাংলা, Español); admins see extra commands in their own chat only.

## Commands

<!-- COMMANDS:START -->
### 🚀 Getting started

| Command | What it does | Aliases |
|---|---|---|
| `/start` | Open the bot | — |
| `/menu` | Show the main menu | `/home` |
| `/guide` | Step-by-step setup guide | — |
| `/help` | All commands, by category | `/commands` |
| `/cancel` | Cancel the current action | — |

### 📦 Repositories

| Command | What it does | Aliases |
|---|---|---|
| `/list_repos` | Browse your repositories | `/repos` |
| `/create_new_repo` | Create a repository | `/new` |
| `/suggest` | AI-generate a repo from an idea | — |
| `/upload` | Upload files/archives into a repo | — |
| `/edit_repo` | Edit files, branches and details | `/edit` |
| `/download` | Download repositories as ZIP | `/download_repo` |
| `/replace_repo` | Replace a repo's contents (keep the repo) | — |
| `/import_repo [URL]` | Fork/import a repository | `/fork` |
| `/star_repo OWNER/REPO` | Star a GitHub repository | `/star` |
| `/preview` | Live website preview (GitHub Pages) | — |
| `/delete_repo` | Delete repositories | — |

### 🧩 GitHub extras

| Command | What it does | Aliases |
|---|---|---|
| `/extras` | Issues, PRs, releases, branches | — |
| `/issues` | Manage issues | — |
| `/pulls` | Manage pull requests | `/prs` |
| `/releases` | Manage releases and tags | `/tags` |
| `/branches` | Browse branches and commits | `/commits` |

### 🤖 AI & accounts

| Command | What it does | Aliases |
|---|---|---|
| `/setgithub (private chat)` | Connect GitHub (private chat) | — |
| `/accounts` | Switch between GitHub accounts | — |
| `/disconnectgithub` | Remove the saved GitHub connection | `/removegithub` |
| `/switch [account]` | Switch GitHub account in one tap | — |
| `/aikeys` | Saved AI keys — switch without retyping | `/keys` |
| `/setai [provider KEY MODEL]` | Connect an AI provider (private chat) | — |
| `/models` | AI providers and models | — |

### ⚙️ Settings & support

| Command | What it does | Aliases |
|---|---|---|
| `/status` | Connections and usage status | — |
| `/security` | Security centre: PIN lock, data, backups | — |
| `/lock` | Lock sensitive actions now (PIN) | — |
| `/history` | Recent activity | — |
| `/language` | Change language | — |
| `/timezone [Area/City]` | Set your time zone | — |
| `/support` | Contact support | — |
<!-- COMMANDS:END -->

Short aliases: `/new`, `/repos`, `/edit`, `/fork`, `/star`, `/prs`, `/tags`, `/commits`, `/commands`, `/home`. Full list with admin commands: [docs/COMMANDS.md](docs/COMMANDS.md).

## Features

- **Create** repositories from files, an idea (AI), or archives (ZIP, TAR.GZ/BZ2/XZ, RAR). A single wrapper folder is stripped so files land at the repo root.
- **AI documentation:** names, descriptions, commit messages, README and `.gitignore` from the real project structure. Bring your own key for Groq, Gemini, Mistral, Together, OpenAI, OpenRouter, Anthropic, xAI or DeepSeek.
- **Upload to Repo:** *Add*, *Replace* (atomic single commit) or *Clear first* at any folder path.
- **Replace Repo Contents:** wipe a repo without deleting it, optionally re-upload.
- **Edit:** browse, create, edit, move, rename and delete files; manage details and branches.
- **GitHub Extras:** issues, pull requests, releases/tags, branches and commits.
- **Live Preview:** one-tap GitHub Pages enablement, an instant HTML preview, and a built-in Novel × Manga site: 🚀 *Enable GitHub Pages* on a repo with no website turns its README (chapters) and images (panels) into an "Ink & Page" live site automatically; 📖 *Update site from README* refreshes it.
- **Multi-account:** up to 10 GitHub accounts per chat, `/switch` in one tap, token health check. Tokens and AI keys are saved once (encrypted) — never retyped; `/aikeys` switches providers.
- **Security:** optional PIN lock (`/security`, `/lock`), rate limiting, token-entry lock-outs, malware/injection scanner on every upload, key rotation, encrypted rolling backups. See [SECURITY](docs/SECURITY.md).
- **Privacy:** sensitive-data scanner before every upload, Fernet-encrypted storage, redacted logs, safe error messages. Admins see aggregates only.
- **Reliability:** decompression-bomb guards, retrying HTTP client, graceful shutdown, Docker healthcheck.

**No Python?** Download the Windows `.exe` / Linux binary from the Releases page — see [Deployment](docs/DEPLOYMENT.md#windows-exe-and-linux-binary).

## Documentation

| Doc | Contents |
|---|---|
| [docs/WORKFLOWS.md](docs/WORKFLOWS.md) | Step-by-step guides (archives, uploads, replace, preview, accounts, admin) |
| [docs/COMMANDS.md](docs/COMMANDS.md) | Complete command reference (generated) |
| [docs/SECURITY.md](docs/SECURITY.md) | Scanner, encryption, logs |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Environment variables, Docker, systemd, troubleshooting |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Project layout

```text
bot.py              Telegram handlers, workflows, menus, admin panel
commands.py         Command registry → "/" menu, /help, docs (single source of truth)
gh_actions.py       Issues, PRs, releases, branches
github_api.py       GitHub REST / Git Data client
ai_providers.py     Multi-provider AI client
security.py         Key provisioning and Fernet helpers
localization.py     UI strings (en, hi, bn, es)
config.py           Environment configuration
cli_log.py          Console UI, log redaction and rotation
tests/              Offline test suites (no network, no Telegram)
scripts/gen_docs.py Regenerates docs/COMMANDS.md and the table above
docs/  deploy/      Documentation · systemd unit
```

## Development

```bash
make test        # run every suite in tests/
make docs        # regenerate command docs after editing commands.py
make lint        # ruff (if installed)
```

Adding a command: add one entry to `commands.py`, write the handler in `bot.py`, run `make docs`. `tests/test_commands.py` fails if a handler and the registry disagree.

## License

MIT
