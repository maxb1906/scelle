package timeline

// htmlTemplate is a standalone page: inline CSS and JS, no network access.
const htmlTemplate = `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>Scellé — timeline</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2430;--mute:#5b6675;--line:#dde2e8;--accent:#1f4e79;
--sus:#b3261e;--sus-bg:#fdecea;--chk:#8a5a00;--chk-bg:#fff4d6;--info:#3d5a80;--info-bg:#eef3f9}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1a2029;--ink:#e4e8ee;--mute:#9aa6b5;--line:#2c3440;
--accent:#7fb0e0;--sus:#ff8a80;--sus-bg:#3a1d1b;--chk:#f0c060;--chk-bg:#33290f;--info:#9ab8dc;--info-bg:#1d2836}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{padding:20px 24px 12px;border-bottom:1px solid var(--line);background:var(--card)}
h1{margin:0 0 4px;font-size:20px}
.meta{color:var(--mute);display:flex;flex-wrap:wrap;gap:4px 18px}
.meta b{color:var(--ink);font-weight:600}
.warn{margin-top:10px;padding:8px 12px;border-left:4px solid var(--chk);background:var(--chk-bg);border-radius:4px}
main{padding:16px 24px}
.controls{display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px}
.controls input[type=search]{flex:1 1 260px;padding:7px 10px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
.controls input[type=datetime-local]{padding:5px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
button,.chip{font:inherit;cursor:pointer;border:1px solid var(--line);background:var(--bg);color:var(--ink);border-radius:999px;padding:4px 11px}
button:hover,.chip:hover{border-color:var(--accent)}
.chip[aria-pressed=false]{opacity:.45;text-decoration:line-through}
.group{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.group>span{color:var(--mute);margin-right:2px}
#hist{width:100%;height:70px;display:block;margin-top:12px;background:var(--card);border:1px solid var(--line);border-radius:8px;cursor:crosshair}
.hint{color:var(--mute);font-size:12px;margin:4px 0 12px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{position:sticky;top:0;background:var(--card);font-size:12px;color:var(--mute);text-transform:uppercase;letter-spacing:.03em}
td.t{white-space:nowrap;font-variant-numeric:tabular-nums}
td.p{word-break:break-all;max-width:360px;color:var(--mute);font-size:12px}
td.d{max-width:520px;word-break:break-word}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;white-space:nowrap}
.m-suspect{background:var(--sus-bg);color:var(--sus);font-weight:600}
.m-a_verifier{background:var(--chk-bg);color:var(--chk)}
.m-info{background:var(--info-bg);color:var(--info)}
tr.sus td:first-child{box-shadow:inset 3px 0 0 var(--sus)}
.reasons{color:var(--sus);font-size:12px}
.rel{color:var(--mute);font-size:12px}
a{color:var(--accent)}
details.legend{margin-top:12px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 12px}
details.legend dl{display:grid;grid-template-columns:200px 1fr;gap:4px 14px;margin:8px 0}
details.legend dt{font-weight:600}
.no{color:var(--sus)}
#count{color:var(--mute)}
@media print{.controls,#hist,.hint,#more{display:none}body{background:#fff}}
</style>
</head>
<body>
<header>
<h1 id="title">Timeline</h1>
<div class="meta" id="meta"></div>
<div id="notes"></div>
</header>
<main>
<div class="controls">
<input type="search" id="q" placeholder="Filtrer (texte, chemin, utilisateur, PID, empreinte)…" aria-label="Filtre texte">
<div class="group" id="marks"><span>Marquage</span></div>
<div class="group" id="presets"><span>Fenêtre</span></div>
<div class="group"><span>Du</span><input type="datetime-local" id="from" step="1"><span>au</span><input type="datetime-local" id="to" step="1"><span>(UTC)</span></div>
<div class="group" id="srcs"><span>Sources</span></div>
<div class="group"><button id="order" title="Inverser l'ordre chronologique">Plus anciens d'abord</button></div>
</div>
<canvas id="hist" aria-label="Histogramme, glisser pour zoomer"></canvas>
<div class="hint">Glisser sur l'histogramme pour zoomer sur une plage horaire. Toutes les heures sont en UTC. Un marquage est une aide au tri, jamais un verdict.</div>
<p id="count"></p>
<table>
<thead><tr><th>Horodatage UTC</th><th>Source</th><th>Type</th><th>Description</th><th>Utilisateur</th><th>PID</th><th>Chemin</th><th>Marquage</th><th>Artefact</th></tr></thead>
<tbody id="rows"></tbody>
</table>
<p><button id="more" hidden>Afficher plus</button></p>
<details class="legend"><summary>Ce que chaque artefact prouve / ne prouve pas</summary><dl id="legend"></dl></details>
</main>
<script id="data" type="application/json">/*DATA*/</script>
<script>
(function(){
"use strict";
var D=JSON.parse(document.getElementById("data").textContent);
var H=D.header, EV=D.events||[];
EV.forEach(function(e,i){e._t=Date.parse(e.horodatage_utc);e._i=i;
 e._s=[e.description,e.chemin,e.utilisateur,e.type,e.source,e.sha256,String(e.pid||""),(e.raisons||[]).join(" ")].join(" ").toLowerCase();});
function el(tag,attrs,text){var n=document.createElement(tag);if(attrs)for(var k in attrs)n.setAttribute(k,attrs[k]);if(text!=null)n.textContent=text;return n;}
document.getElementById("title").textContent=(H.title||"Timeline");
var meta=document.getElementById("meta");
[["Dossier",H.case],["Machine",H.host],["Opérateur",H.operator],["Collecte",(H.collectedAt||"").replace("T"," ").replace(/\..*Z$/,"Z")],["Événements",String(EV.length)]].forEach(function(p){
 if(!p[1])return;var s=el("span");s.appendChild(document.createTextNode(p[0]+" : "));s.appendChild(el("b",null,p[1]));meta.appendChild(s);});
var notes=document.getElementById("notes");
if(H.partial)notes.appendChild(el("div",{"class":"warn"},"Collecte partielle : certains artefacts n'ont pas pu être relevés (voir manifest.json)."));
(H.notes||[]).forEach(function(n){notes.appendChild(el("div",{"class":"warn"},n));});
var LABELS={suspect:"suspect",a_verifier:"à vérifier",info:"info"};
var markOn={suspect:true,a_verifier:true,info:true};
var marks=document.getElementById("marks");
["suspect","a_verifier","info"].forEach(function(m){var n=EV.filter(function(e){return e.marquage===m}).length;
 var b=el("button",{"class":"chip","aria-pressed":"true"},LABELS[m]+" ("+n+")");b.onclick=function(){markOn[m]=!markOn[m];b.setAttribute("aria-pressed",markOn[m]);apply();};marks.appendChild(b);});
var srcOn={},srcs=document.getElementById("srcs"),counts={};
EV.forEach(function(e){counts[e.source]=(counts[e.source]||0)+1;});
Object.keys(counts).sort().forEach(function(s){srcOn[s]=true;var lab=(D.sources[s]&&D.sources[s].label)||s;
 var b=el("button",{"class":"chip","aria-pressed":"true",title:lab},s+" ("+counts[s]+")");b.onclick=function(){srcOn[s]=!srcOn[s];b.setAttribute("aria-pressed",srcOn[s]);apply();};srcs.appendChild(b);});
var legend=document.getElementById("legend");
Object.keys(D.sources).sort().forEach(function(k){var s=D.sources[k];legend.appendChild(el("dt",null,s.label+" ("+k+")"));
 var dd=el("dd");dd.appendChild(el("div",null,"Prouve : "+s.proves));dd.appendChild(el("div",{"class":"no"},"Ne prouve pas : "+s.notProves));legend.appendChild(dd);});
var ref=Date.parse(H.collectedAt)||Date.now();
var tmin=Infinity,tmax=-Infinity;EV.forEach(function(e){if(!isNaN(e._t)){if(e._t<tmin)tmin=e._t;if(e._t>tmax)tmax=e._t;}});
if(tmin===Infinity){tmin=ref-864e5;tmax=ref;}
var range={from:null,to:null};
function toLocalInput(t){if(t==null)return"";return new Date(t).toISOString().slice(0,19);}
function fromInput(v){if(!v)return null;var t=Date.parse(v+"Z");return isNaN(t)?null:t;}
var fromI=document.getElementById("from"),toI=document.getElementById("to");
function setRange(f,t){range.from=f;range.to=t;fromI.value=toLocalInput(f);toI.value=toLocalInput(t);apply();}
fromI.onchange=function(){setRange(fromInput(fromI.value),range.to);};
toI.onchange=function(){setRange(range.from,fromInput(toI.value));};
var presets=document.getElementById("presets");
[["6 h",6],["24 h",24],["48 h",48],["7 j",168],["tout",0]].forEach(function(p){var b=el("button",null,p[0]);
 b.onclick=function(){if(p[1])setRange(ref-p[1]*36e5,ref+36e5);else setRange(null,null);};presets.appendChild(b);});
var q=document.getElementById("q"),timer;q.oninput=function(){clearTimeout(timer);timer=setTimeout(apply,120);};
var rows=document.getElementById("rows"),more=document.getElementById("more"),count=document.getElementById("count");
var LIMIT=1000,shown=LIMIT,current=[],desc=false;
var orderB=document.getElementById("order");orderB.onclick=function(){desc=!desc;orderB.textContent=desc?"Plus récents d'abord":"Plus anciens d'abord";apply();};
more.onclick=function(){shown+=LIMIT;draw();};
function apply(){var terms=q.value.toLowerCase().split(/\s+/).filter(Boolean);
 current=EV.filter(function(e){if(!markOn[e.marquage]||!srcOn[e.source])return false;
  if(range.from!=null&&!(e._t>=range.from))return false;if(range.to!=null&&!(e._t<=range.to))return false;
  for(var i=0;i<terms.length;i++)if(e._s.indexOf(terms[i])<0)return false;return true;});
 if(desc)current.reverse();
 shown=LIMIT;draw();hist();}
function fmt(t){return t.replace("T"," ").replace("Z","");}
function draw(){rows.textContent="";var frag=document.createDocumentFragment();
 current.slice(0,shown).forEach(function(e){var tr=el("tr",e.marquage==="suspect"?{"class":"sus"}:null);
  tr.appendChild(el("td",{"class":"t",title:e.fiabilite_horodatage||""},fmt(e.horodatage_utc||"")));
  tr.appendChild(el("td",{title:(D.sources[e.source]||{}).label||""},e.source));
  tr.appendChild(el("td",null,e.type));
  var d=el("td",{"class":"d"},e.description);
  if(e.raisons&&e.raisons.length)d.appendChild(el("div",{"class":"reasons"},"⚑ "+e.raisons.join(" · ")));
  if(e.fiabilite_horodatage)d.appendChild(el("div",{"class":"rel"},"Horodatage : "+e.fiabilite_horodatage));
  tr.appendChild(d);
  tr.appendChild(el("td",null,e.utilisateur||""));
  tr.appendChild(el("td",null,e.pid?String(e.pid):""));
  var p=el("td",{"class":"p"},e.chemin||"");if(e.sha256)p.appendChild(el("div",{title:"SHA-256"},"sha256 "+e.sha256));tr.appendChild(p);
  var m=el("td");m.appendChild(el("span",{"class":"badge m-"+e.marquage},LABELS[e.marquage]||e.marquage));tr.appendChild(m);
  var a=el("td");if(e.artefact){a.appendChild(el("a",{href:e.artefact},"brut"));}tr.appendChild(a);
  frag.appendChild(tr);});
 rows.appendChild(frag);more.hidden=current.length<=shown;
 count.textContent=current.length+" événement(s) affiché(s) sur "+EV.length+(current.length>shown?" — "+shown+" premières lignes":"");}
var cv=document.getElementById("hist"),drag=null;
function span(){var f=range.from!=null?range.from:tmin,t=range.to!=null?range.to:tmax;if(t<=f)t=f+36e5;return[f,t];}
function hist(){var r=cv.getBoundingClientRect(),dpr=window.devicePixelRatio||1;cv.width=r.width*dpr;cv.height=r.height*dpr;
 var c=cv.getContext("2d");c.scale(dpr,dpr);var W=r.width,Hh=r.height,N=Math.max(20,Math.floor(W/6)),s=span(),bins=new Array(N).fill(0),sus=new Array(N).fill(0);
 current.forEach(function(e){var i=Math.floor((e._t-s[0])/(s[1]-s[0])*N);if(i>=0&&i<N){bins[i]++;if(e.marquage==="suspect")sus[i]++;}});
 var mx=Math.max.apply(null,bins.concat([1])),cs=getComputedStyle(document.documentElement);
 var bw=W/N;for(var i=0;i<N;i++){var h=bins[i]?Math.max(2,bins[i]/mx*(Hh-18)):0;c.fillStyle=cs.getPropertyValue("--accent");c.globalAlpha=.55;c.fillRect(i*bw+1,Hh-14-h,bw-2,h);
  if(sus[i]){var hs=Math.max(2,sus[i]/mx*(Hh-18));c.globalAlpha=1;c.fillStyle=cs.getPropertyValue("--sus");c.fillRect(i*bw+1,Hh-14-hs,bw-2,hs);}}
 c.globalAlpha=1;c.fillStyle=cs.getPropertyValue("--mute");c.font="11px system-ui";c.fillText(fmt(new Date(s[0]).toISOString().slice(0,16)),4,Hh-2);
 var et=fmt(new Date(s[1]).toISOString().slice(0,16));c.fillText(et,W-c.measureText(et).width-4,Hh-2);
 if(drag){c.fillStyle=cs.getPropertyValue("--accent");c.globalAlpha=.2;c.fillRect(Math.min(drag.a,drag.b),0,Math.abs(drag.b-drag.a),Hh);c.globalAlpha=1;}}
function xt(x){var s=span(),r=cv.getBoundingClientRect();return s[0]+(x/r.width)*(s[1]-s[0]);}
cv.onmousedown=function(ev){var x=ev.offsetX;drag={a:x,b:x};};
cv.onmousemove=function(ev){if(drag){drag.b=ev.offsetX;hist();}};
window.addEventListener("mouseup",function(){if(!drag)return;var a=Math.min(drag.a,drag.b),b=Math.max(drag.a,drag.b);var d=drag;drag=null;
 if(b-a>4)setRange(Math.floor(xt(a)),Math.ceil(xt(b)));else hist();});
window.addEventListener("resize",hist);
if(H.windowHours>0)setRange(ref-H.windowHours*36e5,ref+36e5);else apply();
})();
</script>
</body>
</html>
`
