import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TMP = tempfile.mkdtemp()
os.environ.update(BOT_TOKEN="000000000:TEST-PLACEHOLDER-TOKEN-NOT-REAL-0000000000", ADMIN_CHAT_ID="1",
                  DB_FILE=os.path.join(TMP, "u.json"), LOG_FILE=os.path.join(TMP, "b.log"), CLI_ANIMATION="false")
from types import SimpleNamespace
import bot
P = F = 0
def t(n, c):
    global P, F
    if c: P += 1
    else: F += 1; print("[FAIL]", n)

d = {}
r = bot._merge_uploads(d, [{"name": "a.txt", "content": "1"}, {"name": "b.txt", "content": "2"}])
t("first add, nothing replaced", r == 0 and len(d["uploads"]) == 2)
r = bot._merge_uploads(d, [{"name": "a.txt", "content": "NEW"}, {"name": "c.txt", "content": "3"}, {"name": "c.txt", "content": "3b"}])
t("same name replaces (no duplicates)", [x["name"] for x in d["uploads"]] == ["a.txt", "b.txt", "c.txt"] and d["uploads"][0]["content"] == "NEW" and d["uploads"][2]["content"] == "3b" and r == 2)

# delete site: only bot-generated index.html is removed
import site_template
uid = 42
u = bot.get_user(uid); u["github_token"] = "ghp_" + "a" * 36; u["draft"]["preview_target"] = "repo"; u["draft"]["preview_owner"] = "me"; bot.save_user(uid, u)
sent, deleted = [], []
bot.bot.edit_message_text = lambda text, *a, **k: sent.append(text)
bot.bot.send_message = lambda uid_, text, **k: sent.append(text)
bot.gh.get_repo_info = lambda *a: {"default_branch": "main"}
bot.gh.get_file_sha = lambda *a: "sha1"
bot.gh.delete_file = lambda *a: deleted.append(a[3]) or True
bot._show_live_preview = lambda *a: sent.append("PREVIEW")
bot._lp_is_generated_site = lambda *a: False
bot._lp_delete_site(uid, 1)
t("hand-written index.html is never deleted", not deleted and any("not created by the bot" in x for x in sent))
bot._lp_is_generated_site = lambda *a: True
bot._lp_delete_site(uid, 1)
t("generated site deleted", deleted == ["index.html"] and sent[-1] == "PREVIEW")
kb = bot.kb_live_preview(can_update_site=True)
t("delete button shown for generated site", any(b.callback_data == "lp_site_del" for row in kb.keyboard for b in row))
kb = bot.kb_live_preview()
t("no delete button otherwise", not any(b.callback_data == "lp_site_del" for row in kb.keyboard for b in row))
print(f"{P} passed, {F} failed"); sys.exit(1 if F else 0)
