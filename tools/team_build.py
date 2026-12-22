"""팀 전용 사이트 빌드: 아티팩트 화면(index.html) + 저장된 편집 상태(DB 스냅샷) → 비밀번호로 암호화한 정적 페이지 1개.
- 지도·분양시장 현황·주간/월간/분기 브리프를 아티팩트와 똑같이 보여주고, 편집·갱신 버튼은 숨긴다(보기 전용).
- 내용 전체를 AES-256-GCM으로 암호화(PBKDF2-SHA256 60만 회)해 GitHub Pages(공개 저장소)에 올려도 비밀번호 없이는 읽을 수 없다.
사용: TEAM_PW=... python3 team_build.py <live폴더> <db폴더> <출력.html>
  live폴더: index.html, dash.html, data.json, curated/news_candidates.json, sites.json (아티팩트 파일)
  db폴더  : picks/*.json, text/*.json, layout/*.json (ArtifactData list out_dir 결과)"""
import base64, glob, json, os, sys, secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 600000


def snapshot(dbdir):
    out = {}
    for f in glob.glob(os.path.join(dbdir, "*", "*.json")):
        col = os.path.basename(os.path.dirname(f)); doc = os.path.splitext(os.path.basename(f))[0]
        out[f"{col}/{doc}"] = json.load(open(f, encoding="utf-8"))
    return out


def page(live, dbdir):
    rd = lambda p: open(os.path.join(live, p), encoding="utf-8").read()
    html = rd("index.html")
    files = {k: rd(k) for k in ("data.json", "curated/news_candidates.json", "sites.json") if os.path.exists(os.path.join(live, k))}
    js = lambda o: json.dumps(o, ensure_ascii=False).replace("</", "<\\/")
    stub = f"""<script>
(function(){{
  const D={js(snapshot(dbdir))}, F={js(files)};
  const doc=p=>({{get:async()=>({{exists:p in D,data:()=>D[p]}}),set:async()=>{{}},update:async()=>{{}},delete:async()=>{{}}}});
  window.claude={{use:async n=>{{ if(n==='db') return {{doc}}; throw Object.assign(new Error('unavailable'),{{code:'unavailable'}}); }}}};
  const of=window.fetch.bind(window);
  window.fetch=(u,o)=>{{ const k=String(typeof u==='string'?u:u.url).replace(/^\\.\\//,'').split('?')[0]; return k in F?Promise.resolve(new Response(F[k],{{status:200,headers:{{'Content-Type':'application/json'}}}})):of(u,o); }};
  window.__DASH={js(rd("dash.html"))};
}})();
</script>
<style>#pick,#bRefresh,#bEdit,#bReset,#hlbar,#bhint,#mEdit,#mhint,#qEdit,#qhint,#stRefresh{{display:none!important}}</style>"""
    html = html.replace("fr.src='dash.html#embed'", "fr.srcdoc=window.__DASH", 1)
    i = html.index("<script>")
    html = html[:i] + stub + html[i:]
    html = html.replace("<head>", '<head><meta name="robots" content="noindex,nofollow">', 1)
    return html


def encrypt(plain, pw):
    salt, iv = secrets.token_bytes(16), secrets.token_bytes(12)
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw.encode())
    ct = AESGCM(key).encrypt(iv, plain.encode("utf-8"), None)
    b = lambda x: base64.b64encode(x).decode()
    return b(salt), b(iv), b(ct)


SHELL = """<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>분양 지도 · 팀 전용</title>
<style>
:root{--ink:#1a1a1a;--mute:#5f6670;--sky:#00A3E0;--bg:#f2f5f8}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);font-family:"Noto Sans KR","Malgun Gothic",system-ui,sans-serif;color:var(--ink);padding:16px}
form{background:#fff;border-radius:10px;box-shadow:0 2px 12px rgba(0,0,0,.08);padding:28px 26px;width:100%;max-width:360px}
h1{font-size:20px;margin:0 0 4px}p{margin:0 0 18px;color:var(--mute);font-size:13px;line-height:1.5}
input[type=password]{width:100%;font-size:15px;padding:11px 12px;border:1px solid #cfd6dd;border-radius:6px}
input[type=password]:focus{outline:2px solid var(--sky);border-color:transparent}
label.rm{display:flex;gap:6px;align-items:center;font-size:12.5px;color:var(--mute);margin:10px 0 16px}
button{width:100%;font-size:15px;font-weight:600;padding:11px;border:0;border-radius:6px;background:var(--ink);color:#fff;cursor:pointer}
button:disabled{opacity:.6}.err{color:#d23c3c;font-size:12.5px;min-height:18px;margin-top:10px}
small{display:block;margin-top:14px;color:#8a929c;font-size:11.5px}
</style></head><body>
<form id="f" autocomplete="on"><h1>분양 지도</h1><p>HL디앤아이한라 분양기획팀 전용 페이지입니다.<br>팀에서 받은 비밀번호를 입력하세요.</p>
<input type="text" name="username" value="bunyang-team" autocomplete="username" hidden>
<input id="pw" type="password" autocomplete="current-password" placeholder="비밀번호" required autofocus>
<label class="rm"><input id="rm" type="checkbox"> 이 기기에서 기억하기</label>
<button id="go">열기</button><div class="err" id="err"></div><small>갱신 __UPDATED__</small></form>
<script>
const S="__SALT__",IV="__IV__",CT="__CT__",IT=__ITER__,K="bunyang-team-key";
const u8=b=>Uint8Array.from(atob(b),c=>c.charCodeAt(0));
async function derive(pw){const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:u8(S),iterations:IT,hash:'SHA-256'},base,{name:'AES-GCM',length:256},true,['decrypt']);}
async function open(key){const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(IV)},key,u8(CT));
  const html=new TextDecoder().decode(pt); document.open(); document.write(html); document.close();}
async function tryStored(){try{const r=localStorage.getItem(K+':'+S); if(!r) return;
  const key=await crypto.subtle.importKey('raw',u8(r),'AES-GCM',true,['decrypt']); await open(key);}catch(e){try{localStorage.removeItem(K+':'+S);}catch(_){}}}
document.getElementById('f').addEventListener('submit',async e=>{e.preventDefault(); const b=document.getElementById('go'),er=document.getElementById('err');
  b.disabled=true; b.textContent='여는 중…'; er.textContent='';
  const v=document.getElementById('pw').value.trim(); if(/[ㄱ-ㅎㅏ-ㅣ가-힣]/.test(v)){ er.textContent='한글이 입력됐습니다 · 한/영 키를 눌러 영문으로 바꿔 입력하세요'; b.disabled=false; b.textContent='열기'; return; }
  try{const key=await derive(v);
    if(document.getElementById('rm').checked){ try{ const raw=new Uint8Array(await crypto.subtle.exportKey('raw',key)); localStorage.setItem(K+':'+S,btoa(String.fromCharCode(...raw))); }catch(_){} }
    await open(key);}catch(x){er.textContent='비밀번호가 맞지 않습니다 · 한/영 키와 Caps Lock을 확인하세요'; b.disabled=false; b.textContent='열기';}});
tryStored();
document.getElementById('pw').addEventListener('keyup',e=>{ if(e.getModifierState&&e.getModifierState('CapsLock')) document.getElementById('err').textContent='Caps Lock이 켜져 있습니다'; });
</script></body></html>"""


if __name__ == "__main__":
    live, dbdir, out = sys.argv[1:4]
    pw = os.environ["TEAM_PW"]
    plain = page(live, dbdir)
    upd = json.load(open(os.path.join(live, "data.json"), encoding="utf-8")).get("updated", "")
    s, iv, ct = encrypt(plain, pw)
    html = SHELL.replace("__SALT__", s).replace("__IV__", iv).replace("__CT__", ct).replace("__ITER__", str(ITER)).replace("__UPDATED__", upd)
    open(out, "w", encoding="utf-8").write(html)
    open(out + ".plain.html", "w", encoding="utf-8").write(plain)  # 검증용(업로드 금지)
    print(out, round(len(html.encode()) / 1024), "KB · 평문", round(len(plain.encode()) / 1024), "KB")
