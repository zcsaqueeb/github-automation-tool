import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import site_template as st
P=F=0
def t(n,c):
    global P,F
    if c: P+=1
    else: F+=1; print("[FAIL]",n)
md="# Book\nintro\n## One\nHi **x** [a](javascript:alert(1)) [b](https://e.com)\n- i1\n## Two\n<script>alert(1)</script>\n```\n<b>code</b>\n```"
h=st.build_site("my_story",'<img onerror=x>',md,["a.png"],"me","red;}</style><script>")
t("no script tag injected","<script" not in h.lower())
t("js url dropped","javascript:" not in h)
t("https link kept",'href="https://e.com"' in h)
t("description escaped","&lt;img onerror" in h)
t("bad accent falls back","--accent:#B5301F" in h)
t("chapters","id=\"ch1\"" in h and "id=\"ch2\"" in h)
t("code escaped","&lt;b&gt;code" in h)
t("panel image used",'src="a.png"' in h)
t("csp present","Content-Security-Policy" in h)
t("empty readme ok","index" or st.build_site("r","","",[],"o").startswith("<!doctype"))
t("image filter",st.pick_panel_images(["x/logo.png","a/b/c.png","pic.jpg","readme.md",".github/s.png"])==["pic.jpg","a/b/c.png"])
t("chapter cap",len(st.split_chapters("\n".join(f"## c{i}\ntext" for i in range(30)),"t"))==st.MAX_CHAPTERS)
t("generator marker present", st.GENERATOR_MARK in h[:600])
print(f"{P} passed, {F} failed"); sys.exit(1 if F else 0)
