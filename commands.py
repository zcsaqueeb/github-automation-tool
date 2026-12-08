"""
commands.py — Single source of truth for every Telegram slash command.

Everything the user sees about commands is generated from COMMANDS below:

  * the native "/" command menu (per language, plus an extra admin menu),
  * the categorised /help screen,
  * the consistency test (tests/test_commands.py) that fails if a handler in
    bot.py is missing from this registry (or vice-versa).

To add a command: add one entry here, add its handler in bot.py. That's it.
"""

from __future__ import annotations

from typing import Iterable

LANGS = ("en", "hi", "bn", "es")

# ── Categories (order = order shown in /help) ───────────────────────────────
CATEGORIES: dict[str, dict[str, str]] = {
    "start": {
        "en": "🚀 Getting started", "hi": "🚀 शुरुआत",
        "bn": "🚀 শুরু করুন", "es": "🚀 Primeros pasos",
    },
    "repos": {
        "en": "📦 Repositories", "hi": "📦 रिपॉज़िटरी",
        "bn": "📦 রিপোজিটরি", "es": "📦 Repositorios",
    },
    "extras": {
        "en": "🧩 GitHub extras", "hi": "🧩 GitHub एक्स्ट्रा",
        "bn": "🧩 GitHub এক্সট্রা", "es": "🧩 Extras de GitHub",
    },
    "ai": {
        "en": "🤖 AI & accounts", "hi": "🤖 AI और अकाउंट",
        "bn": "🤖 AI ও অ্যাকাউন্ট", "es": "🤖 IA y cuentas",
    },
    "account": {
        "en": "⚙️ Settings & support", "hi": "⚙️ सेटिंग्स और सहायता",
        "bn": "⚙️ সেটিংস ও সহায়তা", "es": "⚙️ Ajustes y soporte",
    },
    "admin": {
        "en": "🛡 Admin", "hi": "🛡 एडमिन",
        "bn": "🛡 অ্যাডমিন", "es": "🛡 Administración",
    },
}

# ── Commands ────────────────────────────────────────────────────────────────
# name        : Telegram command (lowercase, a-z 0-9 _, max 32 chars)
# cat         : key of CATEGORIES
# args        : optional usage hint shown in /help (not in the "/" menu)
# aliases     : extra names the bot also answers to (not shown in the menu)
# admin       : True → only listed for admins
# menu        : False → shown in /help but kept out of the native "/" menu
# desc        : short description per language (<= 60 chars reads best)
COMMANDS: list[dict] = [
    # ── Getting started ────────────────────────────────────────────────────
    dict(name="start", cat="start", aliases=[], desc={
        "en": "Open the bot", "hi": "बॉट खोलें", "bn": "বট খুলুন", "es": "Abrir el bot"}),
    dict(name="menu", cat="start", aliases=["home"], desc={
        "en": "Show the main menu", "hi": "मुख्य मेनू दिखाएँ",
        "bn": "মূল মেনু দেখান", "es": "Mostrar el menú principal"}),
    dict(name="guide", cat="start", aliases=[], desc={
        "en": "Step-by-step setup guide", "hi": "सेटअप गाइड",
        "bn": "সেটআপ গাইড", "es": "Guía de configuración"}),
    dict(name="help", cat="start", aliases=["commands"], desc={
        "en": "All commands, by category", "hi": "सभी कमांड, श्रेणी अनुसार",
        "bn": "সব কমান্ড, ক্যাটাগরি অনুযায়ী", "es": "Todos los comandos"}),
    dict(name="cancel", cat="start", aliases=[], desc={
        "en": "Cancel the current action", "hi": "वर्तमान कार्य रद्द करें",
        "bn": "বর্তমান কাজ বাতিল করুন", "es": "Cancelar la acción actual"}),

    # ── Repositories ───────────────────────────────────────────────────────
    dict(name="list_repos", cat="repos", aliases=["repos"], desc={
        "en": "Browse your repositories", "hi": "अपनी रिपॉज़िटरी देखें",
        "bn": "আপনার রিপোজিটরি দেখুন", "es": "Ver tus repositorios"}),
    dict(name="create_new_repo", cat="repos", aliases=["new"], desc={
        "en": "Create a repository", "hi": "रिपॉज़िटरी बनाएँ",
        "bn": "রিপোজিটরি তৈরি করুন", "es": "Crear un repositorio"}),
    dict(name="suggest", cat="repos", aliases=[], desc={
        "en": "AI-generate a repo from an idea", "hi": "आइडिया से AI रिपो बनाएँ",
        "bn": "আইডিয়া থেকে AI রিপো তৈরি", "es": "Generar un repo con IA"}),
    dict(name="upload", cat="repos", aliases=[], desc={
        "en": "Upload files/archives into a repo", "hi": "रिपो में फ़ाइलें/आर्काइव अपलोड करें",
        "bn": "রিপোতে ফাইল/আর্কাইভ আপলোড", "es": "Subir archivos a un repo"}),
    dict(name="edit_repo", cat="repos", aliases=["edit"], desc={
        "en": "Edit files, branches and details", "hi": "फ़ाइलें, ब्रांच और विवरण संपादित करें",
        "bn": "ফাইল, ব্রাঞ্চ ও বিবরণ সম্পাদনা", "es": "Editar archivos, ramas y datos"}),
    dict(name="download", cat="repos", aliases=["download_repo"], desc={
        "en": "Download repositories as ZIP", "hi": "रिपॉज़िटरी ZIP में डाउनलोड करें",
        "bn": "রিপোজিটরি ZIP হিসেবে ডাউনলোড", "es": "Descargar repos como ZIP"}),
    dict(name="replace_repo", cat="repos", aliases=[], desc={
        "en": "Replace a repo's contents (keep the repo)", "hi": "रिपो की सामग्री बदलें (रिपो रहेगा)",
        "bn": "রিপোর বিষয়বস্তু বদলান (রিপো থাকবে)", "es": "Reemplazar el contenido (conserva el repo)"}),
    dict(name="import_repo", cat="repos", aliases=["fork"], args="[URL]", desc={
        "en": "Fork/import a repository", "hi": "रिपॉज़िटरी फ़ोर्क/इम्पोर्ट करें",
        "bn": "রিপোজিটরি ফর্ক/ইমপোর্ট", "es": "Hacer fork/importar un repo"}),
    dict(name="star_repo", cat="repos", aliases=["star"], args="OWNER/REPO", desc={
        "en": "Star a GitHub repository", "hi": "GitHub रिपॉज़िटरी को स्टार करें",
        "bn": "GitHub রিপোজিটরিতে স্টার দিন", "es": "Dar estrella a un repo"}),
    dict(name="preview", cat="repos", aliases=[], desc={
        "en": "Live website preview (GitHub Pages)", "hi": "लाइव वेबसाइट प्रीव्यू",
        "bn": "লাইভ ওয়েবসাইট প্রিভিউ", "es": "Vista previa web en vivo"}),
    dict(name="delete_repo", cat="repos", aliases=[], desc={
        "en": "Delete repositories", "hi": "रिपॉज़िटरी हटाएँ",
        "bn": "রিপোজিটরি মুছুন", "es": "Eliminar repositorios"}),

    # ── GitHub extras ──────────────────────────────────────────────────────
    dict(name="extras", cat="extras", aliases=[], desc={
        "en": "Issues, PRs, releases, branches", "hi": "इश्यू, PR, रिलीज़, ब्रांच",
        "bn": "ইস্যু, PR, রিলিজ, ব্রাঞ্চ", "es": "Issues, PRs, releases, ramas"}),
    dict(name="issues", cat="extras", aliases=[], desc={
        "en": "Manage issues", "hi": "इश्यू प्रबंधित करें",
        "bn": "ইস্যু পরিচালনা", "es": "Gestionar issues"}),
    dict(name="pulls", cat="extras", aliases=["prs"], desc={
        "en": "Manage pull requests", "hi": "पुल रिक्वेस्ट प्रबंधित करें",
        "bn": "পুল রিকোয়েস্ট পরিচালনা", "es": "Gestionar pull requests"}),
    dict(name="releases", cat="extras", aliases=["tags"], desc={
        "en": "Manage releases and tags", "hi": "रिलीज़ और टैग प्रबंधित करें",
        "bn": "রিলিজ ও ট্যাগ পরিচালনা", "es": "Gestionar releases y tags"}),
    dict(name="branches", cat="extras", aliases=["commits"], desc={
        "en": "Browse branches and commits", "hi": "ब्रांच और कमिट देखें",
        "bn": "ব্রাঞ্চ ও কমিট দেখুন", "es": "Ver ramas y commits"}),

    # ── AI & accounts ──────────────────────────────────────────────────────
    dict(name="setgithub", cat="ai", args="(private chat)", desc={
        "en": "Connect GitHub (private chat)", "hi": "GitHub जोड़ें (निजी चैट)",
        "bn": "GitHub সংযুক্ত করুন (প্রাইভেট চ্যাট)", "es": "Conectar GitHub (chat privado)"}),
    dict(name="accounts", cat="ai", aliases=[], desc={
        "en": "Switch between GitHub accounts", "hi": "GitHub अकाउंट बदलें",
        "bn": "GitHub অ্যাকাউন্ট পরিবর্তন", "es": "Cambiar de cuenta de GitHub"}),
    dict(name="disconnectgithub", cat="ai", aliases=["removegithub"], desc={
        "en": "Remove the saved GitHub connection", "hi": "सहेजा गया GitHub कनेक्शन हटाएँ",
        "bn": "সংরক্ষিত GitHub সংযোগ সরান", "es": "Quitar la conexión de GitHub"}),
    dict(name="switch", cat="ai", args="[account]", desc={
        "en": "Switch GitHub account in one tap", "hi": "एक टैप में GitHub अकाउंट बदलें",
        "bn": "এক ট্যাপে GitHub অ্যাকাউন্ট বদলান", "es": "Cambiar de cuenta de GitHub al instante"}),
    dict(name="aikeys", cat="ai", aliases=["keys"], desc={
        "en": "Saved AI keys — switch without retyping", "hi": "सहेजे AI कीज़ — बिना दोबारा लिखे बदलें",
        "bn": "সংরক্ষিত AI কী — আবার না লিখে বদলান", "es": "Claves de IA guardadas: cambia sin reescribir"}),
    dict(name="setai", cat="ai", args="[provider KEY MODEL]", desc={
        "en": "Connect an AI provider (private chat)", "hi": "AI प्रदाता जोड़ें (निजी चैट)",
        "bn": "AI প্রদানকারী সংযুক্ত করুন", "es": "Conectar un proveedor de IA"}),
    dict(name="models", cat="ai", aliases=[], desc={
        "en": "AI providers and models", "hi": "AI प्रदाता और मॉडल",
        "bn": "AI প্রদানকারী ও মডেল", "es": "Proveedores y modelos de IA"}),

    # ── Settings & support ────────────────────────────────────────────────
    dict(name="status", cat="account", aliases=[], desc={
        "en": "Connections and usage status", "hi": "कनेक्शन और उपयोग की स्थिति",
        "bn": "সংযোগ ও ব্যবহারের অবস্থা", "es": "Estado de conexiones y uso"}),
    dict(name="security", cat="account", aliases=[], desc={
        "en": "Security centre: PIN lock, data, backups", "hi": "सुरक्षा केंद्र: PIN लॉक, डेटा",
        "bn": "নিরাপত্তা কেন্দ্র: PIN লক, ডেটা", "es": "Centro de seguridad: PIN y datos"}),
    dict(name="lock", cat="account", aliases=[], desc={
        "en": "Lock sensitive actions now (PIN)", "hi": "संवेदनशील कार्य अभी लॉक करें (PIN)",
        "bn": "সংবেদনশীল কাজ এখনই লক করুন (PIN)", "es": "Bloquear acciones sensibles (PIN)"}),
    dict(name="history", cat="account", aliases=[], desc={
        "en": "Recent activity", "hi": "हाल की गतिविधि",
        "bn": "সাম্প্রতিক কার্যকলাপ", "es": "Actividad reciente"}),
    dict(name="language", cat="account", aliases=[], desc={
        "en": "Change language", "hi": "भाषा बदलें",
        "bn": "ভাষা পরিবর্তন", "es": "Cambiar idioma"}),
    dict(name="timezone", cat="account", args="[Area/City]", desc={
        "en": "Set your time zone", "hi": "अपना टाइम ज़ोन सेट करें",
        "bn": "টাইম জোন সেট করুন", "es": "Configurar tu zona horaria"}),
    dict(name="support", cat="account", aliases=[], desc={
        "en": "Contact support", "hi": "सहायता से संपर्क करें",
        "bn": "সহায়তায় যোগাযোগ", "es": "Contactar con soporte"}),

    # ── Admin ──────────────────────────────────────────────────────────────
    dict(name="admin", cat="admin", admin=True, aliases=[], desc={
        "en": "Admin panel", "hi": "एडमिन पैनल", "bn": "অ্যাডমিন প্যানেল", "es": "Panel de administración"}),
    dict(name="ban", cat="admin", admin=True, args="USER_ID", aliases=[], desc={
        "en": "Ban a user", "hi": "यूज़र को बैन करें", "bn": "ব্যবহারকারী নিষিদ্ধ করুন", "es": "Bloquear a un usuario"}),
    dict(name="unban", cat="admin", admin=True, args="USER_ID", aliases=[], desc={
        "en": "Unban a user", "hi": "यूज़र का बैन हटाएँ", "bn": "নিষেধাজ্ঞা তুলুন", "es": "Desbloquear a un usuario"}),
    dict(name="broadcast", cat="admin", admin=True, aliases=[], desc={
        "en": "Send an announcement", "hi": "घोषणा भेजें", "bn": "ঘোষণা পাঠান", "es": "Enviar un anuncio"}),
    dict(name="addadmin", cat="admin", admin=True, args="USER_ID", aliases=[], desc={
        "en": "Add an admin", "hi": "एडमिन जोड़ें", "bn": "অ্যাডমিন যোগ করুন", "es": "Añadir administrador"}),
    dict(name="removeadmin", cat="admin", admin=True, args="USER_ID", aliases=[], desc={
        "en": "Remove an admin", "hi": "एडमिन हटाएँ", "bn": "অ্যাডমিন সরান", "es": "Quitar administrador"}),
    dict(name="reply", cat="admin", admin=True, args="TICKET_ID text", menu=False, aliases=[], desc={
        "en": "Reply to a support ticket", "hi": "सपोर्ट टिकट का जवाब दें",
        "bn": "সাপোর্ট টিকিটের উত্তর দিন", "es": "Responder a un ticket"}),
]

_HELP_FOOTER = {
    "en": "Prefer buttons? Send /menu — everything above is also in the main menu.",
    "hi": "बटन पसंद हैं? /menu भेजें — ऊपर की हर सुविधा मुख्य मेनू में भी है।",
    "bn": "বোতাম পছন্দ? /menu পাঠান — উপরের সবকিছু মূল মেনুতেও আছে।",
    "es": "¿Prefieres botones? Envía /menu: todo lo anterior también está en el menú principal.",
}
_HELP_TITLE = {
    "en": "🧭 *Help & commands*",
    "hi": "🧭 *सहायता और कमांड*",
    "bn": "🧭 *সহায়তা ও কমান্ড*",
    "es": "🧭 *Ayuda y comandos*",
}


def _lang(language: str | None) -> str:
    return language if language in LANGS else "en"


def all_command_names(include_aliases: bool = True) -> set[str]:
    names = {c["name"] for c in COMMANDS}
    if include_aliases:
        for c in COMMANDS:
            names.update(c.get("aliases", []))
    return names


def handler_names(name: str) -> list[str]:
    """Every name a handler for `name` must answer to (primary + aliases)."""
    for c in COMMANDS:
        if c["name"] == name:
            return [c["name"], *c.get("aliases", [])]
    return [name]


def menu_commands(language: str = "en", admin: bool = False) -> list[tuple[str, str]]:
    """(command, description) pairs for Telegram's native "/" menu."""
    lang = _lang(language)
    out = []
    for c in COMMANDS:
        if c.get("admin") and not admin:
            continue
        if c.get("menu") is False:
            continue
        out.append((c["name"], c["desc"].get(lang) or c["desc"]["en"]))
    return out


def build_help(language: str = "en", admin: bool = False) -> str:
    """Categorised Markdown help text (Telegram legacy Markdown)."""
    lang = _lang(language)
    lines = [_HELP_TITLE[lang], ""]
    for cat_key, titles in CATEGORIES.items():
        cmds = [c for c in COMMANDS if c["cat"] == cat_key and (admin or not c.get("admin"))]
        if not cmds:
            continue
        lines.append(f"*{titles[lang]}*")
        for c in cmds:
            usage = f"/{c['name']}" + (f" {c['args']}" if c.get("args") else "")
            lines.append(f"`{usage}` — {c['desc'].get(lang) or c['desc']['en']}")
        lines.append("")
    lines.append(_HELP_FOOTER[lang])
    return "\n".join(lines)


def validate() -> list[str]:
    """Return a list of problems (empty = registry is valid). Used by tests."""
    import re
    problems: list[str] = []
    seen: set[str] = set()
    for c in COMMANDS:
        for n in [c["name"], *c.get("aliases", [])]:
            if not re.fullmatch(r"[a-z0-9_]{1,32}", n):
                problems.append(f"bad command name: {n}")
            if n in seen:
                problems.append(f"duplicate command/alias: {n}")
            seen.add(n)
        if c["cat"] not in CATEGORIES:
            problems.append(f"{c['name']}: unknown category {c['cat']}")
        for lang in LANGS:
            d = c["desc"].get(lang)
            if not d:
                problems.append(f"{c['name']}: missing {lang} description")
            elif not (1 <= len(d) <= 256):
                problems.append(f"{c['name']}: {lang} description length")
    if len([c for c in COMMANDS if c.get("menu") is not False]) > 100:
        problems.append("Telegram allows at most 100 menu commands")
    return problems


def iter_registry() -> Iterable[dict]:
    return iter(COMMANDS)
