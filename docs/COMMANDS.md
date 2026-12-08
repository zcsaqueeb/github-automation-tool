# Commands

> Generated from `commands.py` by `scripts/gen_docs.py` — do not edit by hand.

Every command also exists as a button in the 🏠 main menu. Telegram's native `/` picker is localised (English, हिन्दी, বাংলা, Español) and shows extra admin commands only in an admin's own chat.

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

## Admin commands

### 🛡 Admin

| Command | What it does | Aliases |
|---|---|---|
| `/admin` | Admin panel | — |
| `/ban USER_ID` | Ban a user | — |
| `/unban USER_ID` | Unban a user | — |
| `/broadcast` | Send an announcement | — |
| `/addadmin USER_ID` | Add an admin | — |
| `/removeadmin USER_ID` | Remove an admin | — |
| `/reply TICKET_ID text` | Reply to a support ticket | — |
