"""A tiny web chatbot on Claude. It never holds the API key: under `pazz run` behind a pazz sidecar,
ANTHROPIC_API_KEY is a placeholder and ANTHROPIC_BASE_URL points at pazz, which adds the real key
on the way to api.anthropic.com."""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.environ["ANTHROPIC_BASE_URL"].rstrip("/")
KEY = os.environ["ANTHROPIC_API_KEY"]
MODEL = os.environ.get("MODEL", "claude-haiku-5-5")

PAGE = b"""<!doctype html><meta charset=utf-8><title>pazz chatbot</title>
<style>body{font:16px system-ui;max-width:640px;margin:2em auto;padding:0 1em}
#log div{margin:.5em 0;white-space:pre-wrap}.u{color:#555}.a{color:#0a4}</style>
<h1>Chatbot under pazz</h1><p>This bot holds only a placeholder, never the API key.</p>
<div id=log></div><form id=f><input id=q style="width:80%" autofocus><button>Send</button></form>
<script>
const h=[];const log=document.getElementById('log');
f.onsubmit=async e=>{e.preventDefault();const t=q.value;if(!t)return;q.value='';
h.push({role:'user',content:t});log.innerHTML+='<div class=u></div>';log.lastChild.textContent='You: '+t;
const r=await fetch('/chat',{method:'POST',body:JSON.stringify(h)});const a=await r.text();
h.push({role:'assistant',content:a});log.innerHTML+='<div class=a></div>';log.lastChild.textContent='Bot: '+a;}
</script>"""


def ask(messages):
    req = urllib.request.Request(
        f"{BASE}/v1/messages",
        data=json.dumps({"model": MODEL, "max_tokens": 512, "messages": messages}).encode(),
        headers={"x-api-key": KEY, "anthropic-version": "2023-06-01", "content-type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return "".join(b.get("text", "") for b in json.load(r)["content"])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply(200, PAGE, "text/html")

    def do_POST(self):
        try:
            text = ask(json.loads(self.rfile.read(int(self.headers["content-length"]))))
        except Exception as e:
            text = f"(error: {e})"
        self.reply(200, text.encode(), "text/plain; charset=utf-8")

    def reply(self, code, body, ctype):
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.end_headers()
        self.wfile.write(body)


print(f"chatbot on :8080, key held: {KEY[:10]}... (a placeholder)", flush=True)
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
