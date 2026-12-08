# Security and privacy

### Sensitive-data scanner

Before upload, the bot scans filenames and file content for API keys, tokens, passwords, database URLs, private keys, wallet secrets, service-account files, and `.env` files. A detection screen gives a redacted report with severity and file path; users can edit/re-upload, cancel, or explicitly acknowledge the exact reviewed upload. Changed files are scanned again.

Archive extraction has per-file and total-size limits to reduce decompression-bomb risk. Never treat a private repository as safe storage for credentials: remove and rotate exposed secrets.

## Encrypted storage

`users.json` is authenticated Fernet ciphertext and is decrypted only in memory.

- In production, set `DATA_ENCRYPTION_KEY` through your platform secret manager.
- Locally, the bot automatically creates a random installation key in `users.json.key` when no environment key is configured.
- Keys are never shown in Telegram, admin screens, command output, or logs.
- A wrong/missing key fails safely rather than overwriting encrypted data.

Admins see only aggregate usage, account state, and per-user counters. They cannot view user tokens, AI keys, history, uploaded content, or encryption keys.

## Saved credentials (enter once)

GitHub tokens (multiple accounts) and AI provider keys (one per provider) are saved encrypted and survive restarts. Switch with `/switch` or `/aikeys`; nothing is retyped. Keys are only ever shown masked (`••••1234`). `🔄 Check all tokens` flags rejected or expiring GitHub tokens.

## Access protection

- **PIN lock (optional, `/security`)** — scrypt-hashed PIN; protects account/key removal, repo deletion/replacement and token setup. Unlocks for 15 minutes (`/lock` relocks). Wrong PINs escalate lock-outs (60 s → 5 min → 15 min → 1 h). Weak PINs are rejected.
- **Rate limiting** — per-user flood limit; admins exempt.
- **Token-entry lock-out** — 5 bad attempts in 10 minutes pauses token/API-key entry for 15 minutes. Inputs are format-validated and stripped of quotes, control and zero-width characters (blocks header injection).
- **Wipe my data** — `/security → Wipe` erases tokens, keys and PIN.

## Malware and injection scanning

Every upload (single, multi, add-files, archives) is scanned in addition to secrets: executables and scripts disguised as other types (magic bytes), nested archives, reverse shells, `curl | bash` droppers, obfuscated payloads, malicious GitHub Actions workflow patterns (e.g. untrusted input in `run:`), and Trojan-Source bidi characters. Findings are described, never echoed. Executables are always checked, even beyond the deep-scan file limit.

## Storage hardening

Database and key files are `0600`, written atomically, with rolling encrypted backups and automatic recovery. Key rotation: see [DEPLOYMENT](DEPLOYMENT.md#key-rotation).

## Safe errors and logs

Users receive recovery guidance, never stack traces or raw provider/GitHub errors. Redacted rotating logs protect PATs, AI keys, JWTs, Bearer headers, database URLs, and Fernet keys. The bot retries transient polling failures.
