# Changelog

## Unreleased — multi-account, saved keys, security

- **Site HTML:** generated site now has automatic dark mode, table of contents, previous/next chapter links, reading time, scroll-progress bar (CSS only), sticky scrolling chapter bar, skip link and focus outlines, reduced-motion support, SEO/social meta tags, favicon, print stylesheet and phone-friendly layout.

- **Delete site:** 🗑 *Delete site* (with confirmation) removes a bot-generated `index.html`; hand-written ones are never touched.
- **Duplicates fixed:** uploading, creating or extracting a file with a name already in the queue now replaces it instead of creating two entries with the same path (which broke the commit).

- **Executables:** PyInstaller build scripts (`packaging/build.bat`, `build.sh`) and a `release.yml` workflow that builds a Windows `.exe` and a Linux binary and attaches them to releases. Frozen builds keep `.env`/`users.json` beside the executable and pause on config errors.

- **Live Preview:** the live site is now the Novel × Manga site — Enable Pages auto-builds it when a repo has no HTML (existing sites are never touched); 📖 *Update site from README* appears for generated sites (`site_template.py`, "Ink & Page"): README `##` sections become chapters, repo images become manga panels, no JavaScript, CSP-locked, all text escaped.
- **Fix:** clearing a repository falls back to deleting root entries when GitHub rejects an empty tree.

- **Accounts:** one-tap `/switch`, `🔄 Check all tokens` (valid / rejected / expiry), last-used tracking, ⚠️ markers.
- **Saved keys:** AI keys are stored per provider in an encrypted vault; `/aikeys` switches without retyping. Old single-key data migrates automatically.
- **Security:** optional PIN lock (`/security`, `/lock`), rate limiting, token-entry lock-outs, strict token/key validation, data wipe, encryption-key rotation (`DATA_ENCRYPTION_KEY_OLD`), 0600 files, rolling encrypted backups with auto-recovery.
- **Malware scanner:** disguised executables, droppers, reverse shells, workflow injection, Trojan Source — built into every upload flow.
- **Deploy:** hardened Docker (read-only root, no capabilities) and systemd sandbox.

## Unreleased — commands, menus, structure

- **Commands:** new `commands.py` registry is the single source of truth for the `/` menu, `/help` and docs. Menus are localised (English, हिन्दी, বাংলা, Español) and admins get an extended menu in their own chat. New commands: `/extras`, `/issues`, `/pulls`, `/releases`, `/branches`, `/edit_repo`, `/download`; menu now also lists `/suggest`, `/history`, `/guide`. Short aliases: `/new`, `/repos`, `/edit`, `/fork`, `/star`, `/prs`, `/tags`, `/commits`, `/commands`.
- **Buttons:** Home is now a compact 6-row menu; rarely used actions moved into three grouped submenus (🗂 Repo tools, 🤖 AI & accounts, ⚙️ Settings & help). All callbacks are unchanged.
- **Structure:** tests moved to `tests/`, long README split into `docs/`, added `Makefile`, `scripts/gen_docs.py`, `.env.example`.

## Hardening release

- **AI layer:** Gemini key now sent in a header (no more `?key=` in URLs/errors); error text is scrubbed of anything that looks like a key; Gemini honours the output-token budget, joins all text parts and reports prompt blocks; OpenAI-compatible calls auto-retry without `temperature`/`top_p` when a model rejects them; transient failures (timeout/5xx/empty) retry once; clearer messages for HTTP 400/402/408/413/529; markdown ```` ``` ```` fences stripped from generated README/.gitignore; tech-stack detection uses whole words; malformed AI JSON can no longer crash repo suggestions; added Claude Opus 5.5, Haiku 5.5 and Fable 5.2 to the Anthropic list.
- **Archives:** RAR members are size-checked *before* decompression (bomb guard), 10,000-file cap, `.tbz2`/`.tbz`/`.txz` support.
- **Operations:** working Docker healthcheck (heartbeat file), graceful SIGTERM/SIGINT shutdown, smaller image (no compiler), CI runs every test file on Python 3.11–3.13.
- **Repo hygiene:** `.env`, `users.json` and `__pycache__` are no longer shipped — copy `.env.example` to `.env`.

## Full bug-fix pass (2026-11-16)

Buttons and callbacks
- Fixed the #1 cause of "tapped the button and nothing happened": the dispatcher answered every callback once at the top, and the ~20 handlers that answer again raised `query is already answered`, aborting the branch mid-way (alerts never shown, screens never refreshed). All answers now go through a safe `_answer()` wrapper.
- Edit-Repo callbacks no longer split repository names at the first underscore — repos like `my_bot` used to break every browse/file/edit/delete action. Repo and path are now separated by `|` (impossible in repo names), with legacy-keyboard fallback.
- Repo pickers and file-search results moved to index-based callbacks so long repo names / deep paths can no longer overflow Telegram's 64-byte `callback_data` limit (which made whole screens fail to render).
- Stale multi-archive buttons (after 🏠 Home, restart, or account switch) now show "Session expired — please start again" instead of crashing silently (22 branches guarded).
- 🌐 Language, 🕐 Timezone, ⭐ Star and the Replace / Upload / Preview pickers fall back to a fresh message when the original message can no longer be edited, instead of doing nothing.

Flows
- AI name/description suggestions are no longer silently dropped for password-protected archives (single and multi mode).
- Encrypted archives sent during the "add files to repo" flow now explain that a password is needed instead of a generic error.
- Multi-archive descriptions are length-checked like single-archive ones, so a long description no longer loses the whole archive at execution time.
- Fork-by-URL list no longer corrupts URLs containing `.git` anywhere but the end (`my.gitlab-backup` case).
- "✏️ Edit Name" on the AI suggestion screen now returns to the AI confirmation screen instead of dropping the user into the empty 5-step wizard; repo names are sanitized before creation.
- Permanently failed file uploads stop retrying immediately instead of burning 8 identical requests per file.
- The bot no longer advertises 7z archives (they were never supported).

Multi-account manager
- Re-submitting an already-saved token no longer corrupts the active-account label while another account's token stays active.
- Connecting an 11th account via `/setgithub` now warns that the list is full instead of silently keeping an unsavable active token.
- Tag creation uses the repository's default branch (matching the prompt) instead of hardcoded `main`→`master`.

Reliability / security
- Rate-limited (403 with `X-RateLimit-Remaining: 0`) requests report a rate-limit message with reset time instead of a misleading token-permission error.
- `push_file` no longer double-encodes base64 content (documented contract fixed); `get_file_sha` survives directory paths.
- User records are restored with every directly-indexed key, so old-schema databases can't crash `add_history`, nav, or `/start`.
- Stats counters and admin DB iteration are now actually thread-safe (the bot runs in threaded mode).
- AI responses that are valid JSON but not an object (or with missing `message`) are handled instead of raising raw `AttributeError`.
- The secret scanner no longer skips CJK/emoji text files as "binary" (the old >30%-non-ASCII heuristic was a trivial scan bypass); real binaries are still skipped.
- `HTTP_TIMEOUT=0` is clamped to 1s instead of instantly timing out every request.
- File-log redaction now covers third-party loggers (telebot/urllib3) that bypass logger-attached filters; console detail lines can no longer interleave across threads; whitespace-only display names no longer crash log tagging.
