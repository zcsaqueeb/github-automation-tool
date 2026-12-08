#!/usr/bin/env python3
"""Generate docs/COMMANDS.md (and the command table inside README.md) from commands.py.

    python scripts/gen_docs.py           # rewrite the files
    python scripts/gen_docs.py --check   # exit 1 if they are out of date (used by CI)
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import commands as cmdreg  # noqa: E402

START, END = "<!-- COMMANDS:START -->", "<!-- COMMANDS:END -->"


def table(admin: bool) -> str:
    out = []
    for key, titles in cmdreg.CATEGORIES.items():
        cmds = [c for c in cmdreg.COMMANDS if c["cat"] == key and bool(c.get("admin")) == (key == "admin")]
        if (key == "admin") != admin or not cmds:
            continue
        out += [f"### {titles['en']}", "", "| Command | What it does | Aliases |", "|---|---|---|"]
        for c in cmds:
            usage = f"/{c['name']}" + (f" {c['args']}" if c.get("args") else "")
            al = ", ".join(f"`/{a}`" for a in c.get("aliases", [])) or "—"
            out.append(f"| `{usage}` | {c['desc']['en']} | {al} |")
        out.append("")
    return "\n".join(out).rstrip()


def build() -> dict[str, str]:
    commands_md = (
        "# Commands\n\n"
        "> Generated from `commands.py` by `scripts/gen_docs.py` — do not edit by hand.\n\n"
        "Every command also exists as a button in the 🏠 main menu. Telegram's native `/` picker is "
        "localised (English, हिन्दी, বাংলা, Español) and shows extra admin commands only in an admin's own chat.\n\n"
        + table(False) + "\n\n## Admin commands\n\n" + table(True) + "\n"
    )
    readme = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    block = f"{START}\n{table(False)}\n{END}"
    readme = re.sub(re.escape(START) + r".*?" + re.escape(END), lambda _m: block, readme, flags=re.S)
    return {"docs/COMMANDS.md": commands_md, "README.md": readme}


def main() -> int:
    files, bad = build(), []
    for rel, text in files.items():
        path = os.path.join(ROOT, rel)
        cur = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if cur != text:
            bad.append(rel)
            if "--check" not in sys.argv:
                open(path, "w", encoding="utf-8").write(text)
    if "--check" in sys.argv:
        if bad:
            print("Out of date (run: python scripts/gen_docs.py):", ", ".join(bad))
            return 1
        print("docs up to date")
    else:
        print("updated:", ", ".join(bad) or "nothing (already current)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
