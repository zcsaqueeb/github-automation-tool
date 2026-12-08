import sys; sys.path.insert(0, __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
import ai_providers as ai, json
from unittest.mock import MagicMock
ok=fail=0
def t(name,c):
    global ok,fail
    if c: ok+=1
    else: fail+=1; print("FAIL",name)
class R:
    def __init__(s,code,js,text=None): s.status_code=code;s._j=js;s.text=text or json.dumps(js)
    def json(s): return s._j
# fences
t("fence", ai._strip_fences("```markdown\n# Hi\n```")=="# Hi")
t("nofence", ai._strip_fences("# Hi\n```py\nx\n```\nend")=="# Hi\n```py\nx\n```\nend")
# scrub
t("scrub", "SECRETKEY123456" not in ai._scrub("GET https://x/y?key=SECRETKEY123456&a=1"))
# stack
t("html", ai._detect_tech_stack("a good html email page")=="general")
t("py", "Python" in ai._detect_tech_stack("telegram bot in python"))
t("go", "Go" in ai._detect_tech_stack("a go service"))
# gemini header + parts + maxOutputTokens
calls=[]
def post(url,**k): calls.append((url,k)); return R(200,{"candidates":[{"content":{"parts":[{"text":"thinking","thought":True},{"text":"Hello "},{"text":"world"}]}}]})
ai._session=MagicMock(post=post)
out=ai.generate("gemini","KEYKEYKEY1","gemini-3.8-flash","hi",max_tokens=2000)
t("gem out", out=="Hello world")
t("gem nokeyurl", "KEYKEYKEY1" not in calls[0][0] and "params" not in calls[0][1])
t("gem hdr", calls[0][1]["headers"]["x-goog-api-key"]=="KEYKEYKEY1")
t("gem max", calls[0][1]["json"]["generationConfig"]["maxOutputTokens"]==2000)
# openai temp retry
seq=[R(400,{"error":{"message":"Unsupported value: 'temperature'"}}),R(200,{"choices":[{"message":{"content":"ok"}}]})]
bodies=[]
def post2(url,**k): bodies.append(dict(k["json"])); return seq.pop(0)
ai._session=MagicMock(post=post2)
t("temp retry", ai.generate("openai","k","gpt-6-luna","x")=="ok" and "temperature" not in bodies[1] and "temperature" in bodies[0])
# status mapping
for c,code in [(400,"bad_request"),(402,"payment_required"),(529,"server_error"),(413,"too_large"),(408,"timeout")]:
    t(f"http{c}", ai._diagnose_http(c,{},"openai").code==code)
# transient retry in generate_safe
import time; time.sleep=lambda s:None; ai.time.sleep=lambda s:None
seq=[R(503,{}),R(200,{"choices":[{"message":{"content":"fine"}}]})]
ai._session=MagicMock(post=lambda u,**k: seq.pop(0))
t("transient", ai.generate_safe("openai","k","gpt-6-luna","x")==("fine",None))
# repo suggestion robust to weird JSON
spec='{"repo_name":123,"one_liner":["x"],"main_language":null,"key_features":"single","install_steps":[{"a":1}],"usage_example":5,"gitignore_patterns":["*.log","a\\nb",3]}'
resp=iter([spec,"```markdown\n# R\n```"])
ai._session=MagicMock(post=lambda u,**k: R(200,{"choices":[{"message":{"content":next(resp)}}]}))
r=ai.generate_repo_suggestion("openai","k","gpt-6-luna","a telegram bot")
t("sugg", r["name"]=="123" and r["readme"]=="# R" and r["features"]==["single"] and "*.log" in r["gitignore"] and "a\nb" not in r["gitignore"])
t("commit", ai.generate_smart_commit_message.__name__)
print(ok,"passed",fail,"failed")
sys.exit(1 if fail else 0)
