import sys,io,tarfile,zipfile,os
sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
import bot
ok=fail=0
def t(n,c):
    global ok,fail
    if c: ok+=1
    else: fail+=1; print("FAIL",n)
def mk_tar(mode,n=3):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode=mode) as tf:
        for i in range(n):
            d=b"hi%d"%i; ti=tarfile.TarInfo(f"a/f{i}.txt"); ti.size=len(d); tf.addfile(ti,io.BytesIO(d))
    return b.getvalue()
for ext,mode in [("x.tbz2","w:bz2"),("x.txz","w:xz"),("x.tar.gz","w:gz"),("x.tbz","w:bz2")]:
    t(ext,len(bot._extract_archive(mk_tar(mode),ext))==3)
b=io.BytesIO()
with zipfile.ZipFile(b,"w") as z:
    for i in range(bot._ARCHIVE_MAX_FILES+1): z.writestr(f"f{i}","x")
try: bot._extract_archive(b.getvalue(),"big.zip"); t("count",False)
except bot.ArchiveTooLargeError: t("count",True)
class I: 
    def __init__(s,n,sz): s.filename=n;s.file_size=sz
try: bot._rar_guard(I("a",bot._ARCHIVE_MAX_FILE_BYTES+1),0); t("rar big",False)
except bot.ArchiveTooLargeError: t("rar big",True)
try: bot._rar_guard(I("a",10),bot._ARCHIVE_MAX_TOTAL_BYTES); t("rar total",False)
except bot.ArchiveTooLargeError: t("rar total",True)
t("rar small", bot._rar_guard(I("a",10),5)==15)
# zip slip
b=io.BytesIO()
with zipfile.ZipFile(b,"w") as z: z.writestr("../../etc/passwd","x")
t("slip", [f["path"] for f in bot._extract_archive(b.getvalue(),"s.zip")]==["etc/passwd"])
print(ok,"passed",fail,"failed")
sys.exit(1 if fail else 0)
