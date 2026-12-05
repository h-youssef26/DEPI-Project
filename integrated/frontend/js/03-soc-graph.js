/* ===== SOC graph layer =====
   Four tactical layouts on top of the existing engine (data, drag, incidents, sounds are untouched):
   Signal (key "blue") · Hex (key "min") · Radar (key "radar") · Funnel (key "zones")
   Every animation here is tied to state: sweep pings, lane/tier/cell heat, attack-path trace. Nothing random. */
(()=>{"use strict";
const NSV="http://www.w3.org/2000/svg",byId=i=>document.getElementById(i);
const svg=byId("svg"),G=byId("g"),calm=matchMedia("(prefers-reduced-motion:reduce)").matches;
if(!svg||!G)return;
const mk=(t,a,p)=>{const e=document.createElementNS(NSV,t);if(a)for(const k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e};
const f1=n=>+n.toFixed(1),rad=d=>d*Math.PI/180;

/* ---------- hex grid geometry (backdrop only; node positions come from 00-layout.js) ---------- */
const HX=c=>58+69*c,HY=(c,r)=>(c%2?80:40)+79.7*r;

Object.assign(SUBS,{
 zones:"Funnel: exposure narrows tier by tier, from the Internet down to the crown jewels",
 radar:"Radar: threats converge on the core. The sweep pings every asset it crosses",
 blue:"Signal: lanes carry telemetry left to right. A lane with a hostile asset turns red",
 min:"Hex: every asset is a cell of the attack surface. Hostile cells get red target brackets"});

/* ---------- node plates are created with each node (01-app.js createNode) ---------- */
const HEXP=r=>[0,60,120,180,240,300].map(a=>f1(r*Math.cos(rad(a)))+","+f1(r*Math.sin(rad(a)))).join(" ");


/* ---------- backdrops ---------- */
const LB=[6,135,277,425,568,694],LN=["EDGE","COMPUTE","IDENTITY","DATA","LOGS·CTRL"],CH=[172,297];
function bgSignal(){let s=`<defs><linearGradient id="sgScan" x1="0" x2="1"><stop offset="0" stop-color="#00ff9c" stop-opacity="0"/><stop offset=".85" stop-color="#00ff9c" stop-opacity=".09"/><stop offset="1" stop-color="#00ff9c" stop-opacity=".22"/></linearGradient>${LN.map((_,i)=>`<clipPath id="sgc${i}"><rect x="${LB[i]+2}" y="432" width="${LB[i+1]-LB[i]-4}" height="30"/></clipPath>`).join("")}</defs>`;
 LN.forEach((n,i)=>{const x=LB[i]+2,w=LB[i+1]-LB[i]-4,cx=x+w/2;
  let wv=`M${x-40} 447`;for(let k=0;k<Math.ceil(w/40)+3;k++)wv+=`l10 0 l3 -8 l4 14 l3 -10 l4 4 l16 0`;
  s+=`<rect class="sg-lane" data-l="${i}" x="${x}" y="8" width="${w}" height="454" rx="3"/><rect class="sg-head" data-l="${i}" x="${x}" y="8" width="${w}" height="22" rx="3"/><text class="bk-cap" x="${cx}" y="23" text-anchor="middle">L${i+1} · ${n}</text><g clip-path="url(#sgc${i})"><g class="sg-wv"><path class="sg-wave" data-l="${i}" d="${wv}"/></g></g>`});
 CH.forEach(y=>s+=`<line class="sg-rail" x1="6" x2="694" y1="${y}" y2="${y}"/>`);
 s+=`<rect class="sg-scan" x="0" y="30" width="90" height="400"/>`;
 return s}
function bgHex(){const cells=[];for(let c=-1;c<=10;c++)for(let r=-1;r<=6;r++){const x=HX(c),y=HY(c,r);if(x>-40&&x<740&&y>-40&&y<510)cells.push(HEXP(46).split(" ").map(p=>{const[a,b]=p.split(",");return f1(+a+x)+","+f1(+b+y)}).join(" "))}
 let s=`<defs><linearGradient id="hxSw" x1="0" x2="1"><stop offset="0" stop-color="#00ff9c" stop-opacity="0"/><stop offset=".8" stop-color="#00ff9c" stop-opacity=".8"/><stop offset="1" stop-color="#00ff9c" stop-opacity="0"/></linearGradient><mask id="hxMask" maskUnits="userSpaceOnUse" x="0" y="0" width="700" height="470"><g>${cells.map(p=>`<polygon class="hx-m" points="${p}"/>`).join("")}</g></mask></defs>`;
 s+=cells.map(p=>`<polygon class="hx-c" points="${p}"/>`).join("");
 s+=`<g mask="url(#hxMask)"><rect class="hx-sweep" x="0" y="0" width="160" height="470"/></g>`;
 for(let c=0;c<10;c++)s+=`<text class="hx-lbl" x="${HX(c)}" y="12">${"ABCDEFGHIJ"[c]}</text>`;
 for(let r=0;r<6;r++)s+=`<text class="hx-lbl" x="8" y="${Math.round(HY(0,r))+3}" style="text-anchor:start">${r+1}</text>`;
 s+=`<text class="bk-cap" x="12" y="462" id="hxStat">ASSETS 13 · HOSTILE 0</text>`;
 return s}
const RD_ANG=[-90,-60,-30,0,30,60,90];
function bgRadar(){const R=[220,170,128,80];let s=`<g transform="translate(350 235) scale(1.45 1)"><circle class="rd-core" r="80"/>`;
 R.forEach((r,i)=>s+=`<circle class="rd-ring${i?"":" o"}" r="${r}"/>`);
 s+=`<circle class="rd-tick" r="213"/><line class="rd-axis" x1="-220" x2="220"/><line class="rd-axis" y1="-220" y2="220"/><line class="rd-axis" x1="-156" y1="-156" x2="156" y2="156"/><line class="rd-axis" x1="156" y1="-156" x2="-156" y2="156"/>`;
 s+=`<g class="rd-sw" id="rdSw" transform="rotate(20)">`;
 for(let k=0;k<18;k++){const a2=rad(-k*4),a1=rad(-(k+1)*4),o=(.24*Math.pow(1-k/18,2)).toFixed(3);s+=`<path fill-opacity="${o}" d="M0 0L${f1(220*Math.cos(a1))} ${f1(220*Math.sin(a1))}A220 220 0 0 1 ${f1(220*Math.cos(a2))} ${f1(220*Math.sin(a2))}Z"/>`}
 s+=`<line class="ld" x1="0" y1="0" x2="220" y2="0"/></g></g>`;
 [["UNTRUSTED",430],["COMPUTE · VPC · LOGS",384],["IDENTITY · IAM",339],["CROWN JEWELS",304]].forEach(([n,y])=>s+=`<text class="rd-band" x="350" y="${y}" text-anchor="middle">${n}</text>`);
 s+=`<text class="bk-cap" x="12" y="20">THREAT SCOPE</text><text class="bk-sub" x="12" y="34">SWEEP 8 S · 4 RANGE RINGS</text><text class="bk-sub" x="12" y="458" id="rdC">CONTACTS 13</text><text class="bk-cap" x="688" y="20" text-anchor="end" id="rdH">HOSTILE 0</text>`;
 return s}
const FY=[28,111,194,277,360,444],FW=y=>285-(y-28)*170/416,FNAME=["EXPOSURE","COMPUTE","IDENTITY","DATA","CORE"];
function bgFunnel(){let s=`<defs><linearGradient id="fnScan" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#00ff9c" stop-opacity="0"/><stop offset=".85" stop-color="#00ff9c" stop-opacity=".1"/><stop offset="1" stop-color="#00ff9c" stop-opacity=".24"/></linearGradient><clipPath id="fnClip"><polygon points="${350-FW(28)},28 ${350+FW(28)},28 ${350+FW(444)},444 ${350-FW(444)},444"/></clipPath></defs>`;
 for(let i=0;i<5;i++){const a=FY[i],b=FY[i+1],m=(a+b)/2;
  s+=`<polygon class="fn-t" data-t="${i}" points="${f1(350-FW(a))},${a} ${f1(350+FW(a))},${a} ${f1(350+FW(b))},${b} ${f1(350-FW(b))},${b}"/>`;
  if(i)s+=`<line class="fn-div" x1="${f1(350-FW(a))}" x2="${f1(350+FW(a))}" y1="${a}" y2="${a}"/>`;
  s+=`<text class="fn-num" data-t="${i}" x="10" y="${m-3}">0${i+1}</text><text class="bk-sub" x="10" y="${m+11}">${FNAME[i]}</text><text class="fn-st" data-t="${i}" x="690" y="${m+4}">CLEAR</text>`}
 s+=`<polyline class="fn-edge" points="${f1(350-FW(28))},28 ${f1(350-FW(444))},444"/><polyline class="fn-edge" points="${f1(350+FW(28))},28 ${f1(350+FW(444))},444"/><line class="fn-edge" x1="${f1(350-FW(444))}" x2="${f1(350+FW(444))}" y1="444" y2="444"/>`;
 s+=`<g clip-path="url(#fnClip)"><rect class="fn-scan" x="0" y="28" width="700" height="70"/></g>`;
 return s}
const BG={blue:bgSignal,min:bgHex,radar:bgRadar,zones:bgFunnel};

/* ---------- link routing ---------- */
const vis=()=>POSK.filter(k=>NE[k]&&NE[k].style.display!=="none");
function bez(p,t){const u=1-t;if(p.length===2)return[p[0][0]+(p[1][0]-p[0][0])*t,p[0][1]+(p[1][1]-p[0][1])*t];
 if(p.length===3)return[u*u*p[0][0]+2*u*t*p[1][0]+t*t*p[2][0],u*u*p[0][1]+2*u*t*p[1][1]+t*t*p[2][1]];
 return[u*u*u*p[0][0]+3*u*u*t*p[1][0]+3*u*t*t*p[2][0]+t*t*t*p[3][0],u*u*u*p[0][1]+3*u*u*t*p[1][1]+3*u*t*t*p[2][1]+t*t*t*p[3][1]]}
function clear(p,ids,a,b){let m=1e9;for(let t=.1;t<=.9;t+=.05){const q=bez(p,t);for(const id of ids){if(id===a||id===b)continue;const c=POS[id],d=Math.hypot(q[0]-c[0],q[1]-c[1]);if(d<m)m=d}}return m}
let RK={};
function choose(key,cands,build,ids,a,b){const pv=RK[key];if(pv!==undefined&&clear(build(pv),ids,a,b)>=38)return pv;
 let best=cands[0],bc=-1;for(const o of cands){const c=clear(build(o),ids,a,b);if(c>=42){RK[key]=o;return o}if(c>bc){bc=c;best=o}}RK[key]=best;return best}
const pd=p=>p.length===2?`M${f1(p[0][0])} ${f1(p[0][1])}L${f1(p[1][0])} ${f1(p[1][1])}`:p.length===3?`M${f1(p[0][0])} ${f1(p[0][1])}Q${f1(p[1][0])} ${f1(p[1][1])} ${f1(p[2][0])} ${f1(p[2][1])}`:`M${f1(p[0][0])} ${f1(p[0][1])}C${f1(p[1][0])} ${f1(p[1][1])} ${f1(p[2][0])} ${f1(p[2][1])} ${f1(p[3][0])} ${f1(p[3][1])}`;
const QO=[0,44,-44,88,-88,140,-140,200,-200],CO=[0,40,-40,80,-80,130,-130,190,-190],AO=[-70,70,-110,110,-150,150];
function routeQuad(a,b){const A=POS[a],B=POS[b],mx=(A[0]+B[0])/2,my=(A[1]+B[1])/2,dx=B[0]-A[0],dy=B[1]-A[1],L=Math.hypot(dx,dy)||1,nx=-dy/L,ny=dx/L;
 const build=o=>o===0?[A,B]:[A,[mx+nx*o,my+ny*o],B],o=choose(GS+a+b,QO,build,vis(),a,b);return pd(build(o))}
function routeFunnel(a,b){const A=POS[a],B=POS[b],dy=B[1]-A[1],ids=vis();
 if(Math.abs(dy)<14){const build=o=>[A,[(A[0]+B[0])/2,A[1]+o],B],o=choose("f"+a+b,AO,build,ids,a,b);return pd(build(o))}
 const build=o=>[A,[A[0]+o,A[1]+dy*.5],[B[0]+o,B[1]-dy*.5],B],o=choose("f"+a+b,CO,build,ids,a,b);return pd(build(o))}
const lane=x=>{for(let i=0;i<4;i++)if(x<LB[i+1])return i;return 4};
function segHit(A,B,ids,a,b,r){for(const id of ids){if(id===a||id===b)continue;const c=POS[id],vx=B[0]-A[0],vy=B[1]-A[1],L2=vx*vx+vy*vy||1;let t=((c[0]-A[0])*vx+(c[1]-A[1])*vy)/L2;t=Math.max(0,Math.min(1,t));if(Math.hypot(A[0]+vx*t-c[0],A[1]+vy*t-c[1])<r)return true}return false}
function rpath(p0,r){const p=p0.filter((q,i)=>!i||Math.hypot(q[0]-p0[i-1][0],q[1]-p0[i-1][1])>.5);let d=`M${f1(p[0][0])} ${f1(p[0][1])}`;
 for(let i=1;i<p.length-1;i++){const a=p[i-1],b=p[i],c=p[i+1],l1=Math.hypot(b[0]-a[0],b[1]-a[1]),l2=Math.hypot(c[0]-b[0],c[1]-b[1]),rr=Math.min(r,l1/2,l2/2);
  d+=` L${f1(b[0]+(a[0]-b[0])/l1*rr)} ${f1(b[1]+(a[1]-b[1])/l1*rr)} Q${f1(b[0])} ${f1(b[1])} ${f1(b[0]+(c[0]-b[0])/l2*rr)} ${f1(b[1]+(c[1]-b[1])/l2*rr)}`}
 const e=p[p.length-1];return d+` L${f1(e[0])} ${f1(e[1])}`}
function routeSignal(a,b){const A=POS[a],B=POS[b],la=lane(A[0]),lb=lane(B[0]),ids=vis();
 if(la===lb){if(Math.abs(A[0]-B[0])<6&&!segHit(A,B,ids,a,b,32))return rpath([A,B],10);const x=Math.max(A[0],B[0])+66;return rpath([A,[x,A[1]],[x,B[1]],B],10)}
 if(Math.abs(la-lb)===1){const gx=LB[Math.max(la,lb)];return rpath([A,[gx,A[1]],[gx,B[1]],B],10)}
 const dir=lb>la?1:-1,ga=LB[la+(dir>0?1:0)],gb=LB[lb+(dir>0?0:1)];let yc=null,bs=1e9;
 for(const y of[...CH,44,444]){const s=Math.abs(A[1]-y)+Math.abs(B[1]-y);if(s<bs&&!segHit([ga,y],[gb,y],ids,a,b,34)){bs=s;yc=y}}
 if(yc===null)yc=CH[0];return rpath([A,[ga,A[1]],[ga,yc],[gb,yc],[gb,B[1]],B],10)}
window.resetRoutes=()=>{RK={}};
window.edgeD=function(a,b){switch(GS){case"blue":return routeSignal(a,b);case"zones":return routeFunnel(a,b);default:return routeQuad(a,b)}};

/* ---------- state-driven highlights (lanes, tiers, counters) ---------- */
const hostile=()=>vis().filter(k=>NE[k].classList.contains("on"));
function state(){const hs=hostile(),n=hs.length;G.classList.toggle("hostile",n>0);const bk=byId("bk");if(!bk)return;
 const q=(s,f)=>bk.querySelectorAll(s).forEach(f);
 if(GS==="blue"){const L=new Set(hs.map(k=>lane(POS[k][0])));q("[data-l]",e=>e.classList.toggle("hot",L.has(+e.dataset.l)))}
 else if(GS==="zones"){const T=hs.map(k=>Math.max(0,Math.min(4,Math.floor((POS[k][1]-28)/83.2)))),c=[0,0,0,0,0];T.forEach(t=>c[t]++);
  q(".fn-t",e=>e.classList.toggle("hot",c[+e.dataset.t]>0));q(".fn-num",e=>e.classList.toggle("hot",c[+e.dataset.t]>0));
  q(".fn-st",e=>{const k=c[+e.dataset.t];e.classList.toggle("hot",k>0);e.textContent=k?"● "+k+" HOSTILE":"CLEAR"})}
 else if(GS==="radar"){const h=byId("rdH");if(h){h.textContent="HOSTILE "+n;h.classList.toggle("bk-hot",n>0)}const sw=byId("rdSw");if(sw)sw.classList.toggle("hot",n>0);const rc=byId("rdC");if(rc)rc.textContent="CONTACTS "+vis().length}
 else if(GS==="min"){const h=byId("hxStat");if(h){h.textContent="ASSETS "+vis().length+" · HOSTILE "+n;h.classList.toggle("bk-hot",n>0)}}}
setInterval(()=>{if(!document.hidden)state()},350);

/* ---------- setStyle: same contract as the original, new backdrops ---------- */
window.setStyle=function(s,init){GS=s;try{localStorage.setItem("gs",s)}catch(e){}
 ["zones","radar","blue","min"].forEach(k=>G.classList.remove("sk-"+k));G.classList.add("sk-"+s);
 RK={};syncNodes();
 byId("bk").innerHTML=BG[s]();
 document.querySelectorAll("#gs button").forEach(b=>b.classList.toggle("p",b.dataset.s==s));
 const sub=document.querySelector(".gh .small");if(sub)sub.textContent=SUBS[s];
 if(!init)paint();state()};

/* ---------- paint hook: hostile links always drawn on top ---------- */
const _paint=window.paint;
window.paint=function(){_paint.apply(this,arguments);try{const eg=byId("eg");EP.filter(e=>e.h).forEach(e=>eg.appendChild(e.el));state()}catch(e){}};

/* ---------- frame loop: the engine's loop minus the random drift, plus the radar sweep ---------- */
let lastT=0,prevA=0;
function ping(n){n.classList.remove("ping");void n.getBoundingClientRect();n.classList.add("ping");setTimeout(()=>n.classList.remove("ping"),1200)}
window.frame=function(t){
 if(!document.hidden){const dt=Math.min(.1,(t-(lastT||t))/1000);lastT=t;bg(dt);
  POSK.forEach(id=>{const p=POS[id];NE[id].setAttribute("transform",`translate(${f1(p[0])} ${f1(p[1])})`)});
  EP.forEach(e=>e.el.setAttribute("d",edgeD(e.a,e.b,t)));
  GT.forEach(g=>{const e=EP[g.ei],L=e.el.getTotalLength()||300,q=e.el.getPointAtLength(L*(GS==="zones"?.6:.5));g.el.setAttribute("transform",`translate(${q.x} ${q.y})`)});
  EL.forEach(g=>{const e=EP[g.ei],L=e.el.getTotalLength()||300,q=e.el.getPointAtLength(L*(g.late?.82:.64));g.el.setAttribute("transform",`translate(${q.x} ${q.y-12})`)});
  BL.forEach(b=>{const p=POS[b.id];b.el.setAttribute("cx",p[0]);b.el.setAttribute("cy",p[1])});
  PT.forEach(p=>{const e=EP[p.ei],L=e.el.getTotalLength()||300;p.ph=(p.ph+(AMP?e.spd:0)/L)%1;const q=e.el.getPointAtLength(p.ph*L);p.c.setAttribute("cx",q.x);p.c.setAttribute("cy",q.y)});
  if(GS==="radar"){const sw=byId("rdSw");if(sw&&!calm){const a=(t/8000%1)*360;sw.setAttribute("transform","rotate("+f1(a)+")");
    vis().forEach(k=>{const p=POS[k];let na=Math.atan2(p[1]-235,(p[0]-350)/1.45)*180/Math.PI;if(na<0)na+=360;
     const hit=a>=prevA?(na>prevA&&na<=a):(na>prevA||na<=a);if(hit)ping(NE[k])});prevA=a}}}
 requestAnimationFrame(frame)};

/* ---------- Play attack: the marker rides the real link geometry and leaves a red trace ---------- */
let playing=false;const wait=ms=>new Promise(r=>setTimeout(r,ms));
byId("pl").onclick=async()=>{if(playing)return;const all=(ST.view&&ST.view.paths)||[];if(!all.length){toast("No attack path in the current snapshot");return}
 const p0=all.find(x=>x.id===ST.selPath)||all[0],p={nodes:p0.nodes.filter(n=>POS[n])};if(p.nodes.length<2){toast("This attack path has no drawable nodes");return}
 AX();playing=true;let L=byId("atk");if(!L){L=mk("g",{id:"atk","pointer-events":"none"});byId("pg").before(L)}L.innerHTML="";
 const pt=byId("pt");pt.style.display="";G.classList.add("atk");const dur=calm?250:780;
 pt.setAttribute("cx",POS[p.nodes[0]][0]);pt.setAttribute("cy",POS[p.nodes[0]][1]);NE[p.nodes[0]].classList.add("reach");
 for(let k=0;k<p.nodes.length-1;k++){const a=p.nodes[k],b=p.nodes[k+1],e=EP.find(x=>x.a===a&&x.b===b)||EP.find(x=>x.a===b&&x.b===a),rev=!EP.find(x=>x.a===a&&x.b===b)&&!!e;
  const d=e?e.el.getAttribute("d"):`M${POS[a][0]} ${POS[a][1]}L${POS[b][0]} ${POS[b][1]}`,tmp=mk("path",{d});const len=tmp.getTotalLength()||1;
  const tr=mk("path",{d,"stroke-dasharray":len+" "+len,"stroke-dashoffset":rev?0:len},L);
  await new Promise(res=>{const t0=performance.now();(function f(now){const u=Math.min(1,(now-t0)/dur),v=u<.5?2*u*u:1-Math.pow(-2*u+2,2)/2,q=tmp.getPointAtLength(len*(rev?1-v:v));
   tr.setAttribute("stroke-dashoffset",rev?-len*(1-v):len*(1-v));pt.setAttribute("cx",q.x);pt.setAttribute("cy",q.y);u<1?requestAnimationFrame(f):res()})(t0)});
  PACKS[PK].hop(k);pulse(b);NE[b].classList.add("reach")}
 await wait(calm?200:1000);pt.style.display="none";L.innerHTML="";G.classList.remove("atk");POSK.forEach(k=>NE[k]&&NE[k].classList.remove("reach"));playing=false};

})();
