import os, sqlite3, json, math, time, uuid
from datetime import datetime, timezone
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
DB_PATH = os.environ.get("MEMORY_DB_PATH", "/tmp/life_matrix.db")

AGENTS = [
    {"id":"core","name":"CORE","role":"Koordination","color":"#f4c76b"},
    {"id":"mind","name":"MIND","role":"Analyse & Schlussfolgerung","color":"#7dd3fc"},
    {"id":"quantum","name":"QUANTUM","role":"Probabilistische Modelle","color":"#c4b5fd"},
    {"id":"memory","name":"MEMORY","role":"Wissensbibliothek","color":"#86efac"},
    {"id":"evolution","name":"EVOLUTION","role":"Feedback & Verbesserung","color":"#f9a8d4"},
    {"id":"geometry","name":"GEOMETRY","role":"Lebensblume & Topologie","color":"#fda4af"},
    {"id":"network","name":"NETWORK","role":"Agentenaustausch","color":"#fdba74"},
]

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS memories(
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, topic TEXT NOT NULL,
        content TEXT NOT NULL, source TEXT NOT NULL, confidence REAL NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS feedback(
        id TEXT PRIMARY KEY, created_at TEXT NOT NULL, memory_id TEXT,
        rating INTEGER NOT NULL, note TEXT DEFAULT '')""")
    return con

def flower_geometry(radius=1.0, rings=2):
    points = [(0.0, 0.0)]
    for ring in range(1, rings + 1):
        for k in range(6 * ring):
            angle = math.pi / 3 * (k / ring)
            x = 2 * ring * radius * math.cos(angle)
            y = 2 * ring * radius * math.sin(angle)
            p = (round(x, 6), round(y, 6))
            if p not in points:
                points.append(p)
    return [{"x":x, "y":y} for x,y in points]

def agent_pipeline(prompt):
    # Transparent, deterministic demo pipeline; no claim of sentience or quantum hardware.
    words = [w.strip(".,!?;:()[]{}").lower() for w in prompt.split() if len(w) > 3]
    keywords = list(dict.fromkeys(words))[:8]
    con = db()
    rows = con.execute("SELECT topic, content, confidence FROM memories ORDER BY created_at DESC LIMIT 5").fetchall()
    related = [dict(r) for r in rows if any(k in (r["topic"]+" "+r["content"]).lower() for k in keywords)]
    if not related:
        related = [dict(r) for r in rows[:3]]
    probability = min(0.95, 0.52 + 0.055 * min(len(keywords), 6) + 0.04 * min(len(related), 3))
    stages = [
        {"agent":"CORE","status":"complete","detail":"Anfrage strukturiert und an Fachagenten verteilt."},
        {"agent":"MIND","status":"complete","detail":f"{len(keywords)} mögliche Schlüsselbegriffe extrahiert."},
        {"agent":"QUANTUM","status":"complete","detail":f"Modellscore {probability:.0%}; heuristische Gewichtung, keine Quantenberechnung."},
        {"agent":"MEMORY","status":"complete","detail":f"{len(related)} passende Bibliothekseinträge geprüft."},
        {"agent":"GEOMETRY","status":"complete","detail":"Anfrage dem vernetzten Funktionsraum zugeordnet."},
        {"agent":"NETWORK","status":"complete","detail":"Agentenergebnisse zu einer Antwort zusammengeführt."},
        {"agent":"EVOLUTION","status":"ready","detail":"Wartet auf menschliches Feedback zur Verbesserung."}
    ]
    summary = (
        "Die Anfrage wurde durch die sieben Funktionsmodule verarbeitet. "
        f"Erkannte Begriffe: {', '.join(keywords) if keywords else 'keine eindeutigen Schlüsselbegriffe'}. "
        f"Der heuristische Relevanzscore beträgt {probability:.0%}. "
        + (f"Es wurden {len(related)} passende Wissenseinträge gefunden." if related else "Es liegen noch keine passenden Einträge in der Bibliothek vor.")
        + " Dies ist eine nachvollziehbare Demo-Orchestrierung; für echte Sprachmodell-Antworten kann später ein autorisierter Modellanbieter angebunden werden."
    )
    return {"summary":summary,"confidence":round(probability,3),"keywords":keywords,"related":related,"stages":stages}

@app.get("/")
def home():
    return render_template_string(HTML, agents=AGENTS)

@app.get("/health")
def health():
    return jsonify({"ok":True,"service":"AUREALIS LIFE MATRIX OMEGA","agents":len(AGENTS)})

@app.get("/api/agents")
def agents():
    return jsonify({"agents":AGENTS,"geometry":{"model":"Flower of Life-inspired hexagonal circle lattice","circles":len(flower_geometry())}})

@app.get("/api/library")
def library():
    con = db()
    rows = con.execute("SELECT * FROM memories ORDER BY created_at DESC LIMIT 100").fetchall()
    return jsonify({"items":[dict(r) for r in rows]})

@app.post("/api/think")
def think():
    data = request.get_json(silent=True) or {}
    prompt = str(data.get("prompt","")).strip()
    if not prompt:
        return jsonify({"error":"Bitte eine Anfrage eingeben."}),400
    result = agent_pipeline(prompt)
    result["request_id"] = str(uuid.uuid4())
    result["created_at"] = datetime.now(timezone.utc).isoformat()
    return jsonify(result)

@app.post("/api/library")
def add_memory():
    data = request.get_json(silent=True) or {}
    topic, content = str(data.get("topic","")).strip(), str(data.get("content","")).strip()
    if not topic or not content:
        return jsonify({"error":"Thema und Inhalt sind erforderlich."}),400
    memory_id = str(uuid.uuid4())
    con = db()
    con.execute("INSERT INTO memories VALUES(?,?,?,?,?,?)", (
        memory_id, datetime.now(timezone.utc).isoformat(), topic, content,
        "user_or_agent_reviewed", float(data.get("confidence",0.7))))
    con.commit()
    return jsonify({"ok":True,"id":memory_id})

@app.post("/api/feedback")
def feedback():
    data = request.get_json(silent=True) or {}
    rating = max(-1,min(1,int(data.get("rating",0))))
    con = db()
    con.execute("INSERT INTO feedback VALUES(?,?,?,?,?)",(
        str(uuid.uuid4()),datetime.now(timezone.utc).isoformat(),
        data.get("memory_id"),rating,str(data.get("note",""))[:1000]))
    con.commit()
    return jsonify({"ok":True,"message":"Feedback gespeichert."})

HTML = r"""
<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AUREALIS · LIFE MATRIX Ω</title><style>
:root{color-scheme:dark;--bg:#070b13;--panel:#101827;--line:#25354b;--gold:#e7c77b;--muted:#91a1b7;--cyan:#76d7e8}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 50% 0%,#17243a 0,#070b13 58%);color:#eaf0f8;font:15px Inter,system-ui,sans-serif}
header{padding:24px clamp(18px,4vw,56px);display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #26344a;background:#080e19c9;position:sticky;top:0;z-index:3;backdrop-filter:blur(16px)}
.brand{letter-spacing:.18em;color:var(--gold);font-size:13px}.brand b{font-size:18px;display:block;color:#fff;letter-spacing:.12em;margin-top:5px}
.status{color:#8ee6b2;font-size:12px}.wrap{max-width:1450px;margin:auto;padding:30px clamp(16px,4vw,54px) 70px}
.hero{display:flex;justify-content:space-between;gap:25px;align-items:end;margin:14px 0 25px}.eyebrow{color:var(--gold);letter-spacing:.2em;font-size:11px}.hero h1{font-size:clamp(28px,4vw,48px);margin:9px 0;font-weight:550;letter-spacing:-.04em}.hero p{color:var(--muted);max-width:700px;line-height:1.6;margin:0}
.grid{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(320px,.8fr);gap:18px}.panel{background:linear-gradient(145deg,#111c2c,#0c1421);border:1px solid var(--line);border-radius:18px;padding:20px;box-shadow:0 18px 50px #0003}.panel h2{font-size:14px;letter-spacing:.12em;margin:0 0 14px;color:#d9e6f4}.visual{min-height:500px;position:relative;display:grid;place-items:center;overflow:hidden;background:radial-gradient(circle,#172b43 0,#0a1422 58%,#0b1320 100%)}
#flower{width:min(100%,650px);height:auto;max-height:570px}.flower-circle{fill:#101f30aa;stroke:#e6c77b;stroke-width:1.2;opacity:.5;transition:.25s}.flower-circle.active{fill:#24435a99;stroke:#8be3ed;stroke-width:2.5;opacity:1;filter:drop-shadow(0 0 7px #80ddec)}
.flower-node{cursor:pointer}.flower-node text{fill:#f4dfaa;font-size:10px;text-anchor:middle;pointer-events:none}.flower-node:hover .flower-circle{opacity:1}
.legend{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.chip{font-size:11px;color:#c3d0df;border:1px solid #30445c;border-radius:20px;padding:7px 10px;background:#111e2e}
.agent-list{display:grid;gap:9px}.agent{display:flex;align-items:center;gap:11px;padding:12px;border:1px solid #25354a;border-radius:12px;background:#0d1725}.dot{width:9px;height:9px;border-radius:50%;box-shadow:0 0 12px currentColor}.agent strong{font-size:12px;letter-spacing:.1em}.agent small{display:block;color:var(--muted);margin-top:3px}
textarea,input{width:100%;background:#08111e;color:#eef5ff;border:1px solid #30435b;border-radius:12px;padding:13px;font:inherit;outline:none}textarea{min-height:110px;resize:vertical}button{border:0;border-radius:11px;padding:12px 17px;background:linear-gradient(110deg,#cda85a,#f0d99c);color:#151b23;font-weight:700;cursor:pointer;margin-top:10px}button.secondary{background:#1b2b40;color:#dbe8f6;border:1px solid #344b65}
.result{margin-top:14px;padding:14px;border:1px solid #30445c;border-radius:12px;color:#dce7f3;line-height:1.6;white-space:pre-wrap}.muted{color:var(--muted);font-size:12px;line-height:1.6}.lower{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:18px}.memory{padding:11px 0;border-bottom:1px solid #25354a}.memory b{color:#e7d09a}.memory p{color:#aab8ca;margin:5px 0;font-size:13px}.foot{margin-top:20px;color:#72849b;font-size:11px;line-height:1.6}
@media(max-width:900px){.grid,.lower{grid-template-columns:1fr}.hero{display:block}.visual{min-height:380px}header{position:static}}
</style></head><body>
<header><div class="brand">AUREALIS<b>LIFE MATRIX Ω</b></div><div class="status">● SYSTEM ONLINE · 7 MODULE</div></header>
<main class="wrap"><section class="hero"><div><div class="eyebrow">GEOMETRISCHES AGENTENBEWUSSTSEIN · KONZEPTMODELL</div><h1>Intelligenz in Verbindung.</h1><p>Eine lebendige Architektur aus Kreisen, Knotenpunkten und spezialisierten Agenten. Die Lebensblume dient als geometrische Karte für Kooperation, Gedächtnis und iterative Verbesserung.</p></div></section>
<div class="grid"><section class="panel"><h2>01 / FLOWER OF LIFE · AGENTENFELD</h2><div class="visual"><svg id="flower" viewBox="0 0 600 520" role="img" aria-label="Interaktive Lebensblume aus verbundenen Agentenkreisen"></svg></div><div class="legend"><span class="chip">○ Kreis = Funktionsraum</span><span class="chip">✧ Knoten = Schnittstelle</span><span class="chip">↔ Verbindung = Austausch</span></div><p class="muted" id="nodeInfo">Wähle einen Agentenkreis, um seine Aufgabe zu erkunden.</p></section>
<aside class="panel"><h2>02 / AUTONOME FUNKTIONSAGENTEN</h2><div class="agent-list" id="agents">
{% for a in agents %}<div class="agent"><span class="dot" style="color:{{a.color}};background:{{a.color}}"></span><div><strong>{{a.name}}</strong><small>{{a.role}}</small></div></div>{% endfor %}
</div><p class="foot">Agenten sind getrennte Softwaremodule. Gemeinsame Koordination erfolgt über definierte Schnittstellen und einen überprüfbaren Ablauf.</p></aside></div>
<div class="lower"><section class="panel"><h2>03 / KOGNITIVER ARBEITSRAUM</h2><textarea id="prompt" placeholder="Stelle eine Frage oder gib eine Aufgabe für das Agentennetzwerk ein …"></textarea><button onclick="think()">Analyse starten ↗</button><div class="result" id="result">Das Netzwerk wartet auf eine Aufgabe.</div><div id="stages" class="muted"></div></section>
<section class="panel"><h2>04 / GEMEINSAME WISSENSBIBLIOTHEK</h2><input id="topic" placeholder="Thema / Titel"><textarea id="content" style="margin-top:9px;min-height:76px" placeholder="Erkenntnis, geprüfter Fakt oder Agentenresultat …"></textarea><button onclick="saveMemory()">Eintrag speichern</button><button class="secondary" onclick="loadLibrary()">Bibliothek aktualisieren</button><div id="library" style="margin-top:12px"><p class="muted">Noch keine Einträge geladen.</p></div></section></div>
<p class="foot">Hinweis: „QUANTUM“ bezeichnet hier probabilistische Modellierung und Zustandsräume, nicht echte Quantenhardware. Das System besitzt kein eigenes subjektives Bewusstsein. Wissenseinträge werden lokal in SQLite gespeichert; für dauerhafte Speicherung auf Render ist ein Persistent Disk oder externer Datenbankdienst erforderlich.</p>
</main><script>
const agents={{ agents|tojson }};
const svg=document.getElementById('flower'), ns='http://www.w3.org/2000/svg';
const defs=[['CORE',300,260],['MIND',300,180],['QUANTUM',380,220],['MEMORY',380,300],['EVOLUTION',300,340],['GEOMETRY',220,300],['NETWORK',220,220]];
function el(tag,attrs){const e=document.createElementNS(ns,tag);Object.entries(attrs).forEach(([k,v])=>e.setAttribute(k,v));return e}
const centers=[];for(let ring=0;ring<=2;ring++){if(!ring){centers.push([300,260]);continue}for(let k=0;k<6*ring;k++){const a=Math.PI/3*k/ring;centers.push([300+80*ring*Math.cos(a),260+80*ring*Math.sin(a)])}}
centers.forEach(([x,y],i)=>{const g=el('g',{class:'flower-node'});g.appendChild(el('circle',{cx:x,cy:y,r:80,class:'flower-circle'}));g.addEventListener('click',()=>{document.querySelectorAll('.flower-circle').forEach(c=>c.classList.remove('active'));g.querySelector('circle').classList.add('active');const a=agents[i%agents.length];document.getElementById('nodeInfo').textContent=a.name+' — '+a.role+'. Dieser Knoten tauscht Kontext mit benachbarten Modulen aus.'});svg.appendChild(g)});
defs.forEach(([name,x,y],i)=>{const t=el('text',{x,y:y+4});t.textContent=name;svg.appendChild(t);});
async function think(){const p=document.getElementById('prompt').value.trim();if(!p)return;const out=document.getElementById('result');out.textContent='Agenten arbeiten …';const r=await fetch('/api/think',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prompt:p})});const d=await r.json();out.textContent=d.summary||d.error;document.getElementById('stages').innerHTML=(d.stages||[]).map(s=>'✓ '+s.agent+': '+s.detail).join('<br>')}
async function saveMemory(){const topic=document.getElementById('topic').value,content=document.getElementById('content').value;const r=await fetch('/api/library',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({topic,content})});const d=await r.json();alert(d.ok?'Wissenseintrag gespeichert.':d.error);if(d.ok){document.getElementById('topic').value='';document.getElementById('content').value='';loadLibrary()}}
async function loadLibrary(){const r=await fetch('/api/library'),d=await r.json();document.getElementById('library').innerHTML=d.items.length?d.items.map(m=>'<div class="memory"><b>'+escapeHtml(m.topic)+'</b><p>'+escapeHtml(m.content)+'</p></div>').join(''):'<p class="muted">Die Bibliothek ist noch leer.</p>'}
function escapeHtml(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
loadLibrary();
</script></body></html>
"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
