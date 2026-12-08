"""
test_commands.py — Consistency checks for the command registry, menus and help.

Run: python tests/test_commands.py
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import tempfile
os.environ.setdefault("BOT_TOKEN", "000000000:TEST-PLACEHOLDER-TOKEN-NOT-REAL-0000000000")
os.environ.setdefault("ADMIN_CHAT_ID", "1")
os.environ.setdefault("DB_FILE", os.path.join(tempfile.gettempdir(), f".cmd_test_{os.getpid()}.json"))
os.environ.setdefault("LOG_FILE", os.path.join(tempfile.gettempdir(), ".cmd_test.log"))
os.environ.setdefault("CLI_ANIMATION", "false")

import commands as cmdreg
import bot
import localization

PASSED = FAILED = 0
def check(name, cond):
    global PASSED, FAILED
    if cond: PASSED += 1; print(f"  [PASS]  {name}")
    else:    FAILED += 1; print(f"  [FAIL]  {name}")

src = open(os.path.join(ROOT, "bot.py"), encoding="utf-8").read()

print("-- registry --")
problems = cmdreg.validate()
check("registry valid " + (str(problems[:3]) if problems else ""), not problems)

print("-- every handler in bot.py is registered (and vice-versa) --")
registered = cmdreg.all_command_names()
handled = set()
for m in re.finditer(r"commands=(\[[^\]]*\]|cmdreg\.handler_names\([^)]*\))", src):
    expr = m.group(1)
    if expr.startswith("cmdreg"):
        handled.update(cmdreg.handler_names(re.search(r"['\"](\w+)['\"]", expr).group(1)))
    else:
        handled.update(re.findall(r"['\"](\w+)['\"]", expr))
check(f"no unregistered handlers: {sorted(handled - registered)}", handled <= registered)
check(f"no registry entries without a handler: {sorted(registered - handled)}", registered <= handled)

print("-- native menu --")
for lang in cmdreg.LANGS:
    user = cmdreg.menu_commands(lang)
    adm = cmdreg.menu_commands(lang, admin=True)
    check(f"{lang}: admin menu is a superset", len(adm) > len(user))
    check(f"{lang}: no admin command leaks into the user menu",
          not {c for c, _ in user} & {c["name"] for c in cmdreg.COMMANDS if c.get("admin")})
check("menu <= 100 commands", len(cmdreg.menu_commands("en", admin=True)) <= 100)

print("-- /help text --")
for lang in cmdreg.LANGS:
    for adm in (False, True):
        t = cmdreg.build_help(lang, admin=adm)
        check(f"{lang} admin={adm}: fits one Telegram message", len(t) < 4000)
        check(f"{lang} admin={adm}: balanced Markdown backticks", t.count("`") % 2 == 0)
check("user help hides admin commands", "/ban" not in cmdreg.build_help("en"))
check("admin help shows admin commands", "/ban" in cmdreg.build_help("en", admin=True))

print("-- menus --")
def datas(kb): return [b.callback_data for row in kb.keyboard for b in row if b.callback_data]
main = datas(bot.kb_main(0))
check("main menu is compact (<= 12 buttons)", len(main) <= 12)
subs = {k: datas(bot.kb_submenu(v[0], 0)) for k, v in bot._SUBMENU_ROUTES.items()}
for route in bot._SUBMENU_ROUTES:
    check(f"main menu links to {route}", route in main)
    check(f"{route} has Home button", "menu_home" in subs[route])
reach = set(main) | {d for v in subs.values() for d in v}
check("every old main-menu feature is still reachable", {
    "menu_create","menu_ai_suggest","files_archive_upload","menu_upload_files","menu_repos",
    "menu_edit_repo","menu_live_preview","menu_extras","menu_import","menu_download","menu_star",
    "menu_replace_repo","menu_delete","menu_models","menu_accounts","menu_status","menu_history",
    "menu_setup","menu_language","menu_timezone","menu_help","menu_guide","menu_support"} <= reach)
gx = open(os.path.join(ROOT, "gh_actions.py"), encoding="utf-8").read()
for d in sorted(reach - set(bot._SUBMENU_ROUTES) - {"menu_home"}):
    check(f"callback '{d}' has a handler", d in src.replace(f'callback_data="{d}"', "") or d in gx)
check("callback_data <= 64 bytes", all(len(d.encode()) <= 64 for d in reach))
for lang in localization.LANGUAGES:
    for key in ("repo_tools","ai_account","settings_help","repo_tools_title","ai_account_title","settings_title"):
        check(f"{lang}: '{key}' translated", localization.translate(lang, key) != key)

print("-- typed shortcut runs the button flow --")
from types import SimpleNamespace
sent, seen = [], []
class Chat: id = 4242; type = "private"
orig_send, orig_cb = bot.bot.send_message, bot.handle_callback
bot.bot.send_message = lambda uid, text, **k: (sent.append(text), SimpleNamespace(chat=Chat, message_id=7))[1]
bot.handle_callback = lambda call: seen.append(call.data)
bot._check_banned = lambda uid: False
bot._auto_delete_command = lambda m: None
u = bot.get_user(4242); u["github_token"] = "x"; bot.save_user(4242, u)
msg = SimpleNamespace(chat=Chat, from_user=SimpleNamespace(id=4242), text="/issues")
for fn, expect in [(bot.cmd_issues,"gx_pick_issues"),(bot.cmd_pulls,"gx_pick_pulls"),(bot.cmd_releases,"gx_pick_releases"),
                   (bot.cmd_branches,"gx_pick_branches"),(bot.cmd_extras,"menu_extras"),
                   (bot.cmd_edit_repo,"menu_edit_repo"),(bot.cmd_download,"menu_download")]:
    seen.clear(); fn(msg); check(f"{fn.__name__} -> {expect}", seen == [expect])
u = bot.get_user(4242); u["github_token"] = None; bot.save_user(4242, u)
seen.clear(); bot._send_github_token_guide = lambda uid: seen.append("guide"); bot.cmd_issues(msg)
check("shortcut without GitHub token shows setup guide", seen == ["guide"])
bot.bot.send_message, bot.handle_callback = orig_send, orig_cb

print(f"\nSUMMARY: {PASSED}/{PASSED + FAILED} passed")
sys.exit(1 if FAILED else 0)
