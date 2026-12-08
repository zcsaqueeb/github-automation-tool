# Workflows

Step-by-step guides for the bot's main features. Every workflow is available both from the 🏠 menu and via a slash command (see [COMMANDS.md](COMMANDS.md)).

### Publish an archive

1. Choose **Archive Upload**.
2. Send one archive or queue a batch.
3. Review extracted files, AI suggestions, README choices, and visibility.
4. Review and fix any sensitive-data detection.
5. Confirm; the bot creates the repository and commits the project files.

## Create from an idea

Run `/suggest`, describe the project, review AI-generated repository details and starter files, choose visibility, and confirm.

## Connect GitHub and AI

Only in private chat:

```text
/setgithub
/setai
```

If GitHub is not connected, the bot automatically shows a guided setup screen with the official [GitHub token settings](https://github.com/settings/tokens) link. Create a token with access to the repositories you want the bot to manage, then return to private chat and tap **Connect token**. Credentials are verified, encrypted, and their incoming messages are removed where Telegram permissions allow it.

## Edit an existing repository

Select **Edit Repository** from the menu to browse files, edit/create/move/delete files, manage metadata, and work with branches. Use `/list_repos` to start from a repository list.

## Replace a repository's contents (archive-style reset)

Already have a repository but want to start over without losing it?

1. Choose **♻️ Replace Repo** (or run `/replace_repo`) and pick the repository.
2. **Clear + Upload:** send an archive; the bot deletes every existing file/folder and pushes your archive contents in their place — old and new swap in ONE commit, so the repository is never half-updated.
3. **Clear Only:** confirm by typing the repository name; the bot commits an empty tree, keeping the repository, its URL, stars, settings, and history intact.
4. Review the sensitive-data scan, then confirm. Folder structure inside the archive is preserved; a single wrapper folder around all files is stripped so the new contents sit at the repository root.

Use this to recycle a repository name, reset a template repo, or republish a new version of a project.

## Upload files into an existing repository

Already have a repo and just want to add files?

1. Choose **📤 Upload to Repo** (or run `/upload`) and pick the repository.
2. Choose the destination: repository root (`/`) or type a folder path such as `docs` or `assets/images` — the folder is created automatically.
3. Pick the upload mode:
   - **➕ Add files** — adds your files on top of the current contents, nothing is deleted; files with the same path are updated to your version.
   - **🔄 Replace files** — deletes what is already there first: at repository root the whole repo is synced to your upload; inside a folder only that folder is emptied. Old and new swap in ONE atomic commit, so the repo is never half-updated.
   - **🧹 Clear everything first** — empties the destination NOW (whole repo at root, or just the chosen folder), keeps the repository alive with all its settings, stars, URL and history, and then asks you to send the new files. Because of the destructive step it requires typing the repository name to confirm; ❌ Cancel keeps every file.
4. Send any documents, photos, or archives (archives are extracted, any single wrapper folder is removed, and the remaining folder structure is kept). Send as many as you like.
5. Tap **✅ Done**. The result screen shows which mode ran.
6. Open **👁 Live Preview** right from the result screen.

Typical update loop: fix code locally → 📤 Upload to Repo → same repo → 🔄 Replace → send your files → the repo now matches your local project exactly. Starting a rewrite: 📤 Upload to Repo → same repo → 🧹 Clear everything first → confirm → the repo is empty → send your fresh files.

Files up to ~19 MB each (Telegram's download limit), 150 files per batch. Duplicate filenames are resolved to the latest version you sent. The sensitive-data scanner runs on every batch.

## See a repository as a live website

1. Choose **👁 Live Preview** (or run `/preview`) and pick a repository.
2. The bot detects the default branch, looks for an entry file (`index.html` first, then any `.html` page), and checks GitHub Pages status.
3. If Pages is off, tap **🚀 Enable GitHub Pages** — the bot turns it on via the API and hands you the `https://owner.github.io/repo/` URL. The first build usually takes 1–2 minutes; tap **🔄 Refresh** to check the build status.
4. Public repos also get **⚡ Instant HTML Preview** — a browser-rendered view of `index.html` that works immediately, no Pages build needed.

Live Preview is also available from **✏️ Edit Repo** (per-repo menu) and directly on the result screens of Archive Upload, Replace Repo, and Upload to Repo.

## Manage multiple GitHub accounts at once

Run personal, work, and client accounts side by side in a single chat:

1. Choose **👥 My Accounts** (or run `/accounts`).
2. **➕ Add account** — send that account's Personal Access Token; it is verified, encrypted, and becomes the active account.
3. Tap any account in the list to make it active — repos, uploads, previews, edits, and every other feature instantly operate on that account. Starting a switch cancels any half-finished draft so nothing crosses accounts.
4. **✏️ Rename** gives accounts friendly labels such as `Work` or `Client-A`; **🗑 Remove** deletes only the bot's saved copy (nothing happens on GitHub). Removing the active account automatically falls back to another saved account.

Existing users are migrated automatically: the already-connected token shows up as the first saved account. `/setgithub` and the account list stay in sync, and **Disconnect GitHub** clears all saved accounts at once. All tokens are encrypted at rest and never displayed in chat.

## Admin panel

Run `/admin` in private chat. The panel includes user management, timed/permanent bans, support tickets, broadcasts, system health, and analytics. Analytics graph aggregate user activity, account setup, encrypted database size, host disk use, and uptime. Per-user screens show counters and connection state only.

### Broadcasts that reach every user

The 📢 Broadcast panel and `/broadcast YOUR MESSAGE` deliver to **every user recorded in the encrypted database** — not only to users who have messaged the bot since the last restart. Each user record persists its Telegram id (encrypted at rest together with the rest of the record), so user lists, ticket panels, and broadcasts keep working across restarts. Delivery is flood-safe: a short pause between sends keeps the bot inside Telegram's rate limits, 429 flood-wait responses are honoured and retried, Markdown-entity rejections fall back to plain text, and the summary reports exactly how many users were notified versus failed (blocked accounts). The button flow shows a preview with a recipient count before anything is sent; banned users are always skipped.
