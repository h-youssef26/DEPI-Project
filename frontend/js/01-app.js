const $=s=>document.querySelector(s),clone=o=>JSON.parse(JSON.stringify(o)),sleep=t=>new Promise(r=>setTimeout(r,t));
const rnd=x=>{const f=Math.floor(x);return x-f==.5?(f%2?f+1:f):Math.round(x)};
// ===== audio: layered synth, reverb, compressor =====
let AC,M,RV,snd=true,vol=.7,AMB=null;
function AX(){if(AC){AC.resume&&AC.resume();return}AC=new(window.AudioContext||window.webkitAudioContext)();M=AC.createGain();M.gain.value=snd?vol:0;const cp=AC.createDynamicsCompressor();M.connect(cp);cp.connect(AC.destination);RV=AC.createConvolver();const L=AC.sampleRate*2.4,b=AC.createBuffer(2,L,AC.sampleRate);for(let c=0;c<2;c++){const d=b.getChannelData(c);for(let i=0;i<L;i++)d[i]=(Math.random()*2-1)*Math.pow(1-i/L,3)}RV.buffer=b;const w=AC.createGain();w.gain.value=.4;RV.connect(w);w.connect(M)}
const au=AX;
function out(n,wet){n.connect(M);if(wet){const w=AC.createGain();w.gain.value=wet;n.connect(w);w.connect(RV)}}
function osc(ty,f0,f1,t,d,g,wet=.3){if(!snd||!AC)return;const o=AC.createOscillator(),v=AC.createGain(),n=AC.currentTime+t;o.type=ty;o.frequency.setValueAtTime(f0,n);o.frequency.exponentialRampToValueAtTime(Math.max(1,f1),n+d);v.gain.setValueAtTime(.0001,n);v.gain.exponentialRampToValueAtTime(g,n+.012);v.gain.exponentialRampToValueAtTime(.0001,n+d);o.connect(v);out(v,wet);o.start(n);o.stop(n+d+.05)}
function nz(t,d,g,f,q=1,ty="bandpass",wet=.4){if(!snd||!AC)return;const b=AC.createBuffer(1,Math.floor(AC.sampleRate*d),AC.sampleRate),a=b.getChannelData(0);for(let i=0;i<a.length;i++)a[i]=Math.random()*2-1;const s=AC.createBufferSource();s.buffer=b;const fl=AC.createBiquadFilter(),n=AC.currentTime+t;fl.type=ty;fl.frequency.setValueAtTime(f,n);fl.frequency.exponentialRampToValueAtTime(Math.max(60,f/4),n+d);fl.Q.value=q;const v=AC.createGain();v.gain.setValueAtTime(g,n);v.gain.exponentialRampToValueAtTime(.0001,n+d);s.connect(fl);fl.connect(v);out(v,wet);s.start(n)}
const glitch=()=>{for(let i=0;i<5;i++)nz(i*.045,.035,.3,6000-i*700,6,"highpass",.1)};
const PACKS={
cyber:{n:"Cyber Siren",d:"Layered siren, sub boom and glitch. The default.",
CRITICAL(){osc("sine",110,26,0,1.6,1,.1);nz(0,.9,.55,5000,.8);for(let i=0;i<4;i++){osc("sawtooth",i%2?560:880,i%2?880:560,.15+i*.34,.34,.13,.5);osc("square",i%2?562:884,i%2?884:562,.15+i*.34,.34,.05,.5)}osc("square",1900,1700,0,.12,.08,.4);glitch()},
HIGH(){osc("sine",100,32,0,1.1,.8,.1);nz(0,.6,.4,4000,.8);[0,.3,.6].forEach(t=>{osc("sawtooth",740,740,t+.1,.22,.12,.4);osc("sawtooth",555,555,t+.2,.14,.1,.4)})},
MEDIUM(){osc("sine",900,880,0,.7,.18,.7);osc("sine",1350,1330,.14,.7,.12,.7);osc("sine",70,40,0,.5,.4,.1)},
INFO(){osc("sine",1100,900,0,.09,.06,.2)},
OK(){osc("sine",80,40,0,.5,.45,.1);[523,659,784,1047,1319].forEach((f,i)=>{osc("triangle",f,f,i*.09,.5,.12,.6);osc("sine",f*2,f*2,i*.09,.4,.04,.7)});nz(0,.8,.18,9000,2,"highpass",.5)},
stage:i=>osc("sine",260+i*85,330+i*85,0,.09,.07,.2),click(){osc("square",1400,700,0,.035,.05,0)},hop:k=>{osc("sawtooth",180+k*110,420+k*110,0,.28,.1,.4);nz(0,.25,.2,3000,1)},cap(){glitch()}},
scifi:{n:"Sci-Fi Terminal",d:"Digital chirps, laser zaps and computer blips.",
CRITICAL(){for(let i=0;i<6;i++)osc("square",1800-i*200,300,i*.07,.18,.1,.3);osc("sawtooth",90,30,0,1,.6,.2);[880,1320,880,1320].forEach((f,i)=>osc("square",f,f,.5+i*.12,.1,.08,.4))},
HIGH(){for(let i=0;i<4;i++)osc("square",1400-i*200,400,i*.08,.15,.09,.3);osc("sawtooth",80,35,0,.7,.4,.2)},
MEDIUM(){osc("square",1000,1000,0,.08,.08,.3);osc("square",1500,1500,.1,.08,.08,.3)},
INFO(){osc("square",1800,1800,0,.03,.04,.1)},
OK(){[600,800,1000,1400,1900].forEach((f,i)=>osc("square",f,f,i*.07,.09,.07,.3))},
stage:i=>osc("square",500+i*120,500+i*120,0,.04,.05,.1),click(){osc("square",2200,1800,0,.02,.04,0)},hop:k=>osc("sawtooth",900+k*200,200,0,.2,.08,.3)},
sonar:{n:"Submarine Sonar",d:"Deep pings with long echoes. Tense but calm.",
CRITICAL(){osc("sine",520,515,0,2.2,.5,.9);osc("sine",520,515,.9,2.2,.4,.9);osc("sine",60,40,0,1.4,.8,.1);[0,.5,1,1.5].forEach(t=>osc("sawtooth",196,196,t+.2,.4,.08,.5))},
HIGH(){osc("sine",620,610,0,1.8,.45,.9);osc("sine",620,610,.8,1.8,.35,.9);osc("sine",70,45,0,1,.6,.1)},
MEDIUM(){osc("sine",720,700,0,1.4,.3,.9)},INFO(){osc("sine",900,880,0,.4,.1,.8)},
OK(){osc("sine",440,440,0,1.2,.25,.9);osc("sine",660,660,.3,1.4,.22,.9);osc("sine",880,880,.6,1.8,.18,.9)},
stage:i=>osc("sine",400+i*40,400+i*40,0,.5,.08,.9),click(){osc("sine",1200,1100,0,.12,.05,.5)},hop:k=>osc("sine",500+k*100,480+k*100,0,.8,.12,.9)},
alarm:{n:"Nuclear Klaxon",d:"Heavy horn and rumble. The loudest, most urgent pack.",
CRITICAL(){for(let i=0;i<5;i++){osc("sawtooth",440,440,i*.5,.42,.2,.3);osc("sawtooth",444,444,i*.5,.42,.15,.3);osc("square",220,220,i*.5,.42,.12,.2)}osc("sine",50,25,0,2.5,1,.1);nz(0,2,.3,200,.5,"lowpass",.2)},
HIGH(){for(let i=0;i<3;i++){osc("sawtooth",330,330,i*.45,.38,.18,.3);osc("square",165,165,i*.45,.38,.1,.2)}osc("sine",55,30,0,1.5,.8,.1)},
MEDIUM(){osc("sawtooth",400,400,0,.3,.15,.3);osc("sawtooth",400,400,.4,.3,.15,.3)},INFO(){osc("triangle",700,700,0,.08,.05,.1)},
OK(){osc("triangle",523,523,0,.2,.15,.3);osc("triangle",784,784,.2,.5,.15,.4)},
stage:i=>osc("triangle",200+i*40,200+i*40,0,.07,.07,.1),click(){osc("square",300,250,0,.04,.05,0)},hop:k=>osc("sawtooth",150+k*40,100,0,.3,.12,.2)},
glitch:{n:"Glitch / Hacker",d:"Digital static, stutters and bit-crush bursts.",
CRITICAL(){for(let i=0;i<14;i++)nz(i*.05,.04,.35,7000-i*350,4+i,"highpass",.1);osc("square",60,30,0,.8,.7,.1);for(let i=0;i<6;i++)osc("square",200+Math.random()*1800,100,i*.09,.06,.1,.1)},
HIGH(){for(let i=0;i<8;i++)nz(i*.05,.04,.3,6000,5,"highpass",.1);osc("square",70,35,0,.6,.5,.1)},
MEDIUM(){for(let i=0;i<4;i++)nz(i*.06,.03,.25,5000,6,"highpass",.1);osc("square",800,600,.2,.1,.08,.1)},
INFO(){nz(0,.03,.2,6000,6,"highpass",0)},
OK(){[1,2,3,4].forEach(i=>osc("square",400*i,400*i,i*.05,.05,.07,.1));nz(.2,.2,.15,8000,2,"highpass",.3)},
stage:i=>nz(0,.03,.2,4000+i*400,5,"highpass",0),click(){nz(0,.015,.2,7000,6,"highpass",0)},hop:k=>{nz(0,.06,.25,5000,4,"highpass",.1);osc("square",300+k*100,100,0,.1,.08,.1)}},
cinema:{n:"Cinematic Impact",d:"Big brass-like drops, risers and long reverb.",
CRITICAL(){[55,55.8,54.2].forEach(f=>osc("sawtooth",f,f*.6,0,2.2,.5,.6));[110,111.5,108.5].forEach(f=>osc("sawtooth",f,f*.7,0,1.8,.25,.6));osc("sine",70,22,0,2,1,.2);nz(0,1.4,.5,3000,.6,"bandpass",.7);osc("sawtooth",110,880,0,1,.04,.7)},
HIGH(){[65,65.9,64.1].forEach(f=>osc("sawtooth",f,f*.7,0,1.6,.4,.6));osc("sine",80,28,0,1.4,.9,.2);nz(0,.9,.4,2500,.7)},
MEDIUM(){[220,330].forEach((f,i)=>osc("triangle",f,f,i*.12,1.4,.15,.9));osc("sine",60,40,0,.8,.4,.2)},INFO(){osc("sine",880,880,0,.5,.07,.8)},
OK(){[261,329,392,523].forEach((f,i)=>{osc("triangle",f,f,i*.12,1.6,.12,.9);osc("sine",f*2,f*2,i*.12,1.4,.05,.9)});osc("sine",65,40,0,.8,.4,.2)},
stage:i=>osc("triangle",180+i*30,190+i*30,0,.25,.06,.7),click(){osc("sine",900,700,0,.05,.04,.3)},hop:k=>osc("sawtooth",100+k*40,300+k*80,0,.6,.1,.6)},
soft:{n:"Minimal Soft",d:"Gentle bells and ticks. Easy on the ears for long shifts.",
CRITICAL(){[784,988,784,988].forEach((f,i)=>{osc("sine",f,f,i*.25,.8,.14,.9);osc("sine",f*2,f*2,i*.25,.6,.05,.9)})},
HIGH(){[698,880].forEach((f,i)=>osc("sine",f,f,i*.3,.9,.14,.9))},MEDIUM(){osc("sine",660,660,0,.9,.12,.9)},INFO(){osc("sine",1000,1000,0,.15,.04,.5)},
OK(){[523,659,784].forEach((f,i)=>osc("sine",f,f,i*.12,1,.1,.9))},
stage:i=>osc("sine",600+i*50,600+i*50,0,.1,.04,.5),click(){osc("sine",1500,1400,0,.03,.03,.2)},hop:k=>osc("sine",500+k*80,500+k*80,0,.3,.07,.8)}};
let PK="cyber";try{const x=localStorage.getItem("pk");if(x&&PACKS[x])PK=x}catch(e){}
const sound=s=>{AX();const p=PACKS[PK];(p[s]||p.INFO)()};
const stageSnd=i=>PACKS[PK].stage(i);
function ambient(on){if(!on){if(AMB){AMB.o.forEach(o=>o.stop());clearInterval(AMB.iv)}AMB=null;return}AX();const lp=AC.createBiquadFilter();lp.type="lowpass";lp.frequency.value=220;const g=AC.createGain();g.gain.value=.05;lp.connect(g);out(g,.3);const o=[55,55.4,82.5].map(f=>{const x=AC.createOscillator();x.type="sawtooth";x.frequency.value=f;x.connect(lp);x.start();return x});const l=AC.createOscillator(),lg=AC.createGain();l.frequency.value=.13;lg.gain.value=120;l.connect(lg);lg.connect(lp.frequency);l.start();o.push(l);let k=0;const iv=setInterval(()=>{k++;osc("sine",70,35,0,.25,.35,.1);osc("sine",70,35,.28,.22,.25,.1);if(k%5==0)osc("sine",1500,1480,0,1.2,.05,.9)},1600);AMB={o,iv}}
document.addEventListener("click",e=>{if(e.target.closest("button")){AX();PACKS[PK].click()}});
function toast(m){const t=$("#toast");t.textContent=m;t.classList.add("on");clearTimeout(t._t);t._t=setTimeout(()=>t.classList.remove("on"),4200)}
// ===== icons (simplified drawings, not official AWS icons) =====
const GL={
actor:'<path d="M16 2.5c-6.3 0-10.5 4.7-10.5 10.8 0 3.3 1.1 5.8 3 7.8L7 29.5h18l-2-8.4c1.9-2 3-4.5 3-7.8C26 7.2 22.3 2.5 16 2.5z"/><ellipse class="k" cx="16" cy="14" rx="6.4" ry="7"/><circle cx="13.4" cy="13.4" r="1.5"/><circle cx="18.6" cy="13.4" r="1.5"/>',
crown:'<path d="M3 24.5L1.8 10l7.4 6.2L16 5l6.8 11.2L30.2 10 29 24.5z"/><rect x="4" y="26" width="24" height="3.4" rx="1.4"/><circle class="k" cx="16" cy="19.5" r="1.9"/>',
cloud:'<path d="M9.5 26a6.5 6.5 0 0 1-.8-12.9 8.6 8.6 0 0 1 16.2 1.9A5.5 5.5 0 0 1 24 26z"/><rect class="k" x="12.8" y="17.5" width="6.4" height="5.6" rx="1.1"/><path class="kk" d="M14.4 17.5v-1.7a1.6 1.6 0 0 1 3.2 0v1.7" stroke-width="1.5"/>',
chip:'<path d="M11 3v5M16 3v5M21 3v5M11 24v5M16 24v5M21 24v5M3 11h5M3 16h5M3 21h5M24 11h5M24 16h5M24 21h5" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"/><rect x="7.5" y="7.5" width="17" height="17" rx="2.6"/><rect class="k" x="11.8" y="11.8" width="8.4" height="8.4" rx="1.2"/><rect x="14" y="14" width="4" height="4" rx=".8"/>',
user:'<circle cx="16" cy="10.5" r="5.6"/><path d="M5 28.5c.4-6.2 5-9.8 11-9.8s10.6 3.6 11 9.8z"/><rect class="k" x="12.8" y="22.6" width="6.4" height="4.4" rx="1"/><path class="kk" d="M14.4 22.6v-1a1.6 1.6 0 0 1 3.2 0v1" stroke-width="1.4"/>',
bucket:'<path d="M4.5 9l2.3 16.6c.3 2.2 4.4 3.9 9.2 3.9s8.9-1.7 9.2-3.9L27.5 9z"/><ellipse cx="16" cy="9" rx="11.5" ry="4.2"/><ellipse class="k" cx="16" cy="9" rx="8.8" ry="2.5"/><path class="kk" d="M6 16.8c2.6 1.9 6.3 2.8 10 2.8s7.4-.9 10-2.8" stroke-width="1.5"/>',
db:'<path d="M4.5 8v16.5c0 2.8 5.2 5 11.5 5s11.5-2.2 11.5-5V8z"/><ellipse cx="16" cy="8" rx="11.5" ry="4.6"/><ellipse class="k" cx="16" cy="8" rx="8.6" ry="2.6"/><path class="kk" d="M4.8 14.4c0 2.5 5.1 4.5 11.2 4.5s11.2-2 11.2-4.5M4.8 20.6c0 2.5 5.1 4.5 11.2 4.5s11.2-2 11.2-4.5" stroke-width="1.6"/>',
doc:'<path d="M6.5 2.5h13.6l6.4 6.4v20.6h-20z"/><path class="k" d="M20.1 2.5v6.4h6.4z" fill-opacity=".55"/><rect class="k" x="10.5" y="13" width="12" height="2" rx="1"/><rect class="k" x="10.5" y="17.5" width="12" height="2" rx="1"/><rect class="k" x="10.5" y="22" width="7" height="2" rx="1"/>',
globe:'',skull:'',shield:''};
const KIND={internet:["#d17b84",GL.actor],root:["#d8b36a",GL.crown],account:["#8da2e0",GL.cloud],ec2:["#d19a5e",GL.chip],role:["#c08adb",GL.user],s3:["#6fb59c",GL.bucket],rds:["#6e9fe0",GL.db],trail:["#d889b4",GL.doc]};
const ZN=[["INTERNET",4,142,438],["COMPUTE · VPC",150,342,340],["IDENTITY · IAM",350,490,340],["DATA & LOGS",498,696,340]];
const ZONES=`<g pointer-events="none">${ZN.map(([n,a,b,hh])=>`<rect class="zr" x="${a}" y="26" width="${b-a}" height="${hh}" rx="14"/><text class="zl" x="${(a+b)/2}" y="17">${n}</text>`).join("")}<rect class="zr" x="150" y="374" width="546" height="90" rx="14"/><text class="zl" x="423" y="388">CONTROL PLANE · ACCOUNT</text></g>`;
const ILDEFS=`<defs><linearGradient id="m2" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#58657e"/><stop offset="1" stop-color="#262f42"/></linearGradient>
<linearGradient id="gS3" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#2e6e5a"/><stop offset=".45" stop-color="#7fc8ac"/><stop offset="1" stop-color="#2a5f4e"/></linearGradient>
<linearGradient id="gDB" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#2f4f99"/><stop offset=".45" stop-color="#7aa4e6"/><stop offset="1" stop-color="#2a438a"/></linearGradient>
<linearGradient id="gId" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#f3eefb"/><stop offset="1" stop-color="#c9b9e3"/></linearGradient>
<linearGradient id="gHood" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#4a3a42"/><stop offset="1" stop-color="#1c1519"/></linearGradient>
<linearGradient id="gGold" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#f8e08f"/><stop offset="1" stop-color="#c4912d"/></linearGradient>
<linearGradient id="gCloud" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#d6e0ff"/><stop offset="1" stop-color="#8da2e0"/></linearGradient>
<linearGradient id="gTrail" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#c0668f"/><stop offset="1" stop-color="#7c3a5f"/></linearGradient></defs>`;
const ILL={
internet:`<ellipse cx="0" cy="22" rx="19" ry="4.5" fill="#000" opacity=".4"/><path d="M0 -22C-12 -22 -17 -13 -16 -3C-15 5 -19 10 -20 17H20C19 10 15 5 16 -3C17 -13 12 -22 0 -22Z" fill="url(#gHood)" stroke="#7c5662" stroke-width=".6"/><ellipse cx="0" cy="-5" rx="8.5" ry="9.5" fill="#080b12"/><ellipse cx="-3.6" cy="-6" rx="1.9" ry="1.2" fill="#ff5a6a"/><ellipse cx="3.6" cy="-6" rx="1.9" ry="1.2" fill="#ff5a6a"/><path d="M-13 20L-10 9H10L13 20Z" fill="#1d2433"/><path d="M-8.5 10.5H8.5L10 17.5H-10Z" fill="#ff5a6a" opacity=".4"/><rect x="-15" y="20" width="30" height="3" rx="1.5" fill="#3a455c"/>`,
root:`<ellipse cx="0" cy="22" rx="20" ry="4.5" fill="#000" opacity=".35"/><path d="M-19 14L-21 -9L-10 2L0 -15L10 2L21 -9L19 14Z" fill="url(#gGold)" stroke="#8a6a24" stroke-width=".8"/><rect x="-19" y="14" width="38" height="7" rx="2" fill="#c79a3c" stroke="#8a6a24" stroke-width=".8"/><circle cx="-9" cy="9" r="2" fill="#ff6b7a"/><circle cx="0" cy="6" r="2.2" fill="#6aa8ff"/><circle cx="9" cy="9" r="2" fill="#ff6b7a"/>`,
account:`<ellipse cx="0" cy="22" rx="20" ry="4" fill="#000" opacity=".3"/><path d="M-17 14A9 9 0 0 1 -14 -4A12 12 0 0 1 10 -7A9.5 9.5 0 0 1 17 14Z" fill="url(#gCloud)"/><rect x="-6.5" y="0" width="13" height="12" rx="2.2" fill="#344475"/><path d="M-3.8 0V-3.5A3.8 3.8 0 0 1 3.8 -3.5V0" fill="none" stroke="#344475" stroke-width="2.4"/><circle cx="0" cy="5.5" r="1.8" fill="#d6e0ff"/><rect x="-.8" y="6" width="1.6" height="3.4" fill="#d6e0ff"/>`,
ec2:`<ellipse cx="2" cy="22" rx="20" ry="4.5" fill="#000" opacity=".35"/><path d="M-17 -14L-11 -20H17L11 -14Z" fill="#9aa6bf"/><rect x="-17" y="-14" width="28" height="34" rx="2" fill="url(#m2)" stroke="#6b7893" stroke-width=".6"/><path d="M11 -14L17 -20V14L11 20Z" fill="#232b3c"/><rect x="-17" y="-14" width="28" height="2.4" fill="#d19a5e"/>${[-10,0,10].map((y,i)=>`<rect x="-15" y="${y}" width="24" height="8" rx="1.2" fill="#161c2a" stroke="#4b5870" stroke-width=".6"/><circle cx="-11" cy="${y+4}" r="1.4" fill="${i==1?"#f0a45c":"#5fe3a1"}"/><path d="M-5 ${y+2}v4M-2 ${y+2}v4M1 ${y+2}v4M4 ${y+2}v4" stroke="#56627a" stroke-width="1"/>`).join("")}`,
role:`<ellipse cx="0" cy="22" rx="14" ry="3.5" fill="#000" opacity=".35"/><rect x="-14" y="-17" width="28" height="38" rx="4" fill="url(#gId)" stroke="#e5daf5" stroke-width=".8"/><rect x="-5" y="-20" width="10" height="6" rx="1.8" fill="#6d5f86"/><circle cx="0" cy="-4" r="5" fill="#7a5aa6"/><path d="M-10 10C-10 3 10 3 10 10Z" fill="#7a5aa6"/><rect x="-9" y="12" width="18" height="2.2" rx="1.1" fill="#9b8bb6"/><rect x="-9" y="16" width="11" height="2.2" rx="1.1" fill="#b9acd0"/>`,
s3:`<ellipse cx="0" cy="22" rx="20" ry="4.5" fill="#000" opacity=".35"/><path d="M-18 -11V14C-18 20 -9 23 0 23S18 20 18 14V-11Z" fill="url(#gS3)"/><ellipse cx="0" cy="-11" rx="18" ry="7" fill="#a6dcc3"/><ellipse cx="0" cy="-11" rx="14.5" ry="4.8" fill="#1f4a3b"/><path d="M-18 2C-13 7 -7 8.5 0 8.5S13 7 18 2" fill="none" stroke="#ffffff66" stroke-width="1.3"/><rect x="-7" y="9" width="14" height="8" rx="1.8" fill="#eef8f3" opacity=".92"/><text x="0" y="15.3" text-anchor="middle" font-size="6.5" font-weight="700" fill="#2c5f4d" font-family="Inter,sans-serif" stroke="none">S3</text>`,
rds:`<ellipse cx="0" cy="22" rx="19" ry="4.5" fill="#000" opacity=".35"/><path d="M-17 -15V14C-17 20 -9 23 0 23S17 20 17 14V-15Z" fill="url(#gDB)"/><ellipse cx="0" cy="-15" rx="17" ry="6.5" fill="#b4cdf7"/><ellipse cx="0" cy="-15" rx="13" ry="4" fill="#27407f"/><path d="M-17 -3C-13 2 -7 3.5 0 3.5S13 2 17 -3M-17 8C-13 13 -7 14.5 0 14.5S13 13 17 8" fill="none" stroke="#e1ebff88" stroke-width="1.2"/><circle cx="-10" cy="19" r="1.5" fill="#5fe3a1"/>`,
trail:`<ellipse cx="0" cy="22" rx="18" ry="4" fill="#000" opacity=".35"/><rect x="-15" y="-19" width="27" height="37" rx="2.6" fill="url(#gTrail)"/><rect x="-15" y="-19" width="4.5" height="37" rx="2" fill="#6a2f50"/><rect x="-6" y="-12" width="14" height="2" rx="1" fill="#f6d9e8" opacity=".85"/><rect x="-6" y="-7" width="11" height="2" rx="1" fill="#f6d9e8" opacity=".6"/><rect x="-6" y="-2" width="14" height="2" rx="1" fill="#f6d9e8" opacity=".85"/><circle cx="9" cy="11" r="8" fill="#9fd3ff" fill-opacity=".18" stroke="#e8eef8" stroke-width="2.4"/><path d="M15 17L22 24" stroke="#e8eef8" stroke-width="3.2" stroke-linecap="round"/>`};
const RINGS=`<g pointer-events="none">${[[330,225,"UNTRUSTED NETWORK","#6f7f9c"],[245,170,"COMPUTE · VPC · LOGS","#6f7f9c"],[160,115,"IDENTITY · IAM","#6f7f9c"],[90,65,"","#6f7f9c"]].map(([rx,ry,n,c],i)=>`<ellipse cx="350" cy="235" rx="${rx}" ry="${ry}" fill="${c}" fill-opacity="${i==0?.05:.04}" stroke="${c}" stroke-opacity=".45" stroke-dasharray="${i?"4 6":"0"}"/><text class="zl" style="text-anchor:${i==3?"middle":"start"}" x="${i==3?350:350+rx*.5}" y="${i==3?235+ry+16:235-ry*.866}" fill="${c}">${n}</text>`).join("")}<path class="sw" d="M350 235L350 8A228 228 0 0 1 547 121Z"/></g>`;
const SUBS={zones:"Layered stack, top to bottom: Internet → Compute → Identity → Data → Control plane",radar:"Attacks travel inward: untrusted → compute → identity → crown jewels",blue:"The cloud as a circuit board: links are copper traces, resources are chips",min:"Resources are stars; an attack is the red thread that crosses the sky"};
const TIERS=[["INTERNET",56,1],["COMPUTE · VPC",146,2],["IDENTITY · IAM",236,3],["DATA & LOGS",326,4],["CONTROL PLANE",414,5]];
const HBG=`<g pointer-events="none">${TIERS.map(([n,cy,i])=>{const y0=cy-34,y1=cy+34;return`<polygon class="hf hf${i}" points="12,${y1} 662,${y1} 662,${y1+9} 12,${y1+9}"/><polygon class="hp hp${i}" points="44,${y0} 690,${y0} 658,${y1} 12,${y1}"/><text class="hl hl${i}" x="26" y="${cy+4}">${n}</text>`}).join("")}</g>`;
const CBG=`<g pointer-events="none"><rect class="pb" x="5" y="5" width="690" height="460" rx="12"/>${[[24,24],[676,24],[24,446],[676,446]].map(([x,y])=>`<circle class="ph" cx="${x}" cy="${y}" r="8"/><path class="pc" d="M${x-4} ${y}h8M${x} ${y-4}v8"/>`).join("")}<g class="fing">${Array.from({length:9},(_,i)=>`<rect x="6" y="${196+i*10}" width="14" height="6" rx="1"/>`).join("")}</g><g class="rs">${[[120,420,"R1"],[300,445,"R2"],[560,445,"C3"],[670,230,"R4"]].map(([x,y,n])=>`<rect x="${x-14}" y="${y-5}" width="28" height="10" rx="2"/><text x="${x}" y="${y-9}">${n}</text>`).join("")}</g><rect class="soc" x="380" y="424" width="110" height="34" rx="4"/><text class="pt" x="435" y="445">CLOUD·SoC</text>${Array.from({length:8},(_,i)=>`<rect class="pin" x="${387+i*12}" y="419" width="5" height="5"/><rect class="pin" x="${387+i*12}" y="457" width="5" height="5"/>`).join("")}<path class="dt2" d="M120 40h70l16 16h80M430 440h90l14-14h60M590 60v60l14 14M300 36h120"/><text class="pt" x="66" y="19">J1·EDGE</text><text class="pt" x="210" y="19">U2·COMPUTE</text><text class="pt" x="355" y="19">U3·IAM</text><text class="pt" x="505" y="19">U4·DATA</text><text class="pt" x="640" y="19">U5·LOGS</text></g>`;
const SBG=(()=>{let r=7;const rnd=()=>(r=(r*9301+49297)%233280)/233280;const st=Array.from({length:70},(_,i)=>`<circle class="st st${i%4}" cx="${(12+rnd()*676).toFixed(0)}" cy="${(10+rnd()*450).toFixed(0)}" r="${(.7+rnd()*1.5).toFixed(1)}" style="animation-delay:${(rnd()*4).toFixed(1)}s"/>`).join("");return`<g pointer-events="none"><defs><radialGradient id="nb1"><stop offset="0" stop-color="#00ff9c" stop-opacity=".30"/><stop offset="1" stop-color="#00ff9c" stop-opacity="0"/></radialGradient><radialGradient id="nb2"><stop offset="0" stop-color="#ff2d55" stop-opacity=".30"/><stop offset="1" stop-color="#ff2d55" stop-opacity="0"/></radialGradient><radialGradient id="nb3"><stop offset="0" stop-color="#7a5cff" stop-opacity=".22"/><stop offset="1" stop-color="#7a5cff" stop-opacity="0"/></radialGradient></defs><ellipse cx="150" cy="130" rx="230" ry="150" fill="url(#nb1)"/><ellipse cx="560" cy="360" rx="240" ry="150" fill="url(#nb2)"/><ellipse cx="380" cy="230" rx="180" ry="110" fill="url(#nb3)"/>${st}${[[70,60],[270,330],[430,110],[560,260],[200,420]].map(([x,y])=>`<path class="bs" d="M${x-9} ${y}h18M${x} ${y-9}v18"/><circle class="bsc" cx="${x}" cy="${y}" r="2.6"/>`).join("")}<polyline class="cf" points="70,60 270,330 430,110 560,260 200,420"/></g>`})();
const ED_H=(A,B)=>{const dy=B[1]-A[1];if(Math.abs(dy)<12){const mx=(A[0]+B[0])/2;return`M${A[0]} ${A[1]} Q${mx} ${A[1]-46} ${B[0]} ${B[1]}`}const m=A[1]+dy/2;return`M${A[0]} ${A[1]} C${A[0]} ${m} ${B[0]} ${m} ${B[0]} ${B[1]}`};
const ED_C=(A,B)=>{const dx=B[0]-A[0],dy=B[1]-A[1];if(Math.abs(dy)<3||Math.abs(dx)<3)return`M${A[0]} ${A[1]} L${B[0]} ${B[1]}`;const mx=A[0]+dx/2,c=Math.min(12,Math.abs(dx)/2,Math.abs(dy)/2),sx=Math.sign(dx),sy=Math.sign(dy);return`M${A[0]} ${A[1]} L${mx-c*sx} ${A[1]} L${mx} ${A[1]+c*sy} L${mx} ${B[1]-c*sy} L${mx+c*sx} ${B[1]} L${B[0]} ${B[1]}`};
const ED_S=(A,B)=>{const dx=B[0]-A[0],dy=B[1]-A[1],mx=A[0]+dx/2-dy*.22,my=A[1]+dy/2+dx*.22;return`M${A[0]} ${A[1]} Q${mx} ${my} ${B[0]} ${B[1]}`};
const cv=$("#bg"),cx=cv.getContext("2d");let W,H,MX=true,cols=[];const fs=15,CH="01アイウエオカキクケコサシスセソ23456789ABCDEF<>/{}",rc=()=>CH[Math.floor(Math.random()*CH.length)];
try{if(localStorage.getItem("mx")=="0")MX=false}catch(e){}
function mxInit(){cols=Array.from({length:Math.ceil(W/fs)},()=>({y:Math.random()*H,v:22+Math.random()*30,ch:Array.from({length:16},rc)}))}
function rs(){W=cv.width=innerWidth;H=cv.height=innerHeight;mxInit()}addEventListener("resize",rs);rs();
function bg(dt){cx.clearRect(0,0,W,H);if(!MX)return;cx.font=fs+"px 'JetBrains Mono',monospace";cx.fillStyle="#5f7fa6";
cols.forEach((c,i)=>{if(AMP)c.y+=c.v*dt;if(c.y-16*fs>H){c.y=-Math.random()*H*.6;c.v=22+Math.random()*30}
for(let k=0;k<16;k++){const y=c.y-k*fs;if(y<0||y>H)continue;if(Math.random()<.003)c.ch[k]=rc();cx.globalAlpha=k==0?.07:.05*(1-k/16);cx.fillText(c.ch[k],i*fs,y)}});cx.globalAlpha=1}
/* ===== Change Intelligence Console: live data core =====
   Visual layer (audio, icons, node art, backdrops) is the provided design, unchanged.
   Everything drawn here comes from the Flask backend (/health /stats /graph /incidents ...). No mock engine. */
const SCol={CRITICAL:"#d9596b",HIGH:"#d9954a",MEDIUM:"#5aa9c4",LOW:"#7d93c9",INFO:"#7d93c9"};
const AD=window.CCIAdapter,LY=window.CCILayout,esc=AD.esc,NS="http://www.w3.org/2000/svg";
const ST={token:sessionStorage.getItem("cci_token")||"",user:sessionStorage.getItem("cci_user")||"",health:null,stats:null,view:null,noSnapshot:false,
  incs:[],det:{},sel:null,selPath:null,layoutSig:"",timer:null,busy:false,seen:null,error:null,loaded:false};
const POLL_MS=window.CCI_POLL_MS||8000;
let POSK=[],NE={},POS={},NODE={},BASEPOS={},GS="radar",EP=[],PT=[],GT=[],EL=[],BL=[],GH=470;
try{const x=localStorage.getItem("gs");if(["zones","radar","blue","min"].includes(x))GS=x}catch(e){}
const fmtT=t=>{if(!t)return"–";const d=new Date(t);return isNaN(d)?esc(t):d.toLocaleString()};

/* ---------- http ---------- */
async function api(path,o={}){
  const r=await fetch("http://127.0.0.1:8000"+path,{method:o.method||"GET",headers:{"Content-Type":"application/json",...(ST.token?{Authorization:"Bearer "+ST.token}:{})},body:o.body===undefined?undefined:JSON.stringify(o.body)});
  let d=null;try{d=await r.json()}catch(e){}
  if(r.status===401&&path!=="/auth/login"){logout(true);throw Object.assign(new Error("Session expired, please sign in again"),{status:401})}
  if(!r.ok)throw Object.assign(new Error((d&&(d.error||d.message))||("HTTP "+r.status)),{status:r.status,data:d});
  return d}
function logout(expired){ST.token="";ST.user="";sessionStorage.removeItem("cci_token");sessionStorage.removeItem("cci_user");clearInterval(ST.timer);ST.timer=null;ST.loaded=false;showLogin(expired?"Session expired. Sign in again.":"")}
function showLogin(msg){const d=$("#ldlg");$("#lerr").textContent=msg||"";if(!d.open)d.showModal();$("#lu").focus()}
$("#ldlg").addEventListener("cancel",e=>e.preventDefault());
$("#lform").addEventListener("submit",async e=>{e.preventDefault();const b=$("#lgo");b.disabled=true;$("#lerr").textContent="";
  try{const r=await api("/auth/login",{method:"POST",body:{username:$("#lu").value,password:$("#lp").value}});
    ST.token=r.access_token;ST.user=$("#lu").value;sessionStorage.setItem("cci_token",ST.token);sessionStorage.setItem("cci_user",ST.user);$("#lp").value="";$("#ldlg").close();start()}
  catch(err){$("#lerr").textContent=err.status===401?"Invalid username or password.":"Cannot reach the backend: "+err.message}finally{b.disabled=false}});
$("#lo").onclick=()=>logout(false);

/* ---------- data refresh ---------- */
async function refresh(first){
  if(!ST.token||ST.busy)return;ST.busy=true;
  try{
    const [h,s,g,i]=await Promise.allSettled([api("/health"),api("/stats"),api("/graph"),api("/incidents")]);
    if(h.status==="fulfilled")ST.health=h.value;
    if(s.status==="fulfilled")ST.stats=s.value;else if(s.reason.status===401)return;
    if(g.status==="fulfilled"){ST.view=AD.buildView(g.value);ST.noSnapshot=false}else if(g.reason&&g.reason.status===404){ST.view=null;ST.noSnapshot=true}
    else if(g.reason&&g.reason.status!==401)ST.error="graph: "+g.reason.message;
    if(i.status==="fulfilled"){ST.incs=i.value;await loadDetails()}
    ST.error=[h,s,i].filter(x=>x.status==="rejected").map(x=>x.reason.message)[0]||(g.status==="rejected"&&!ST.noSnapshot?g.reason.message:null);
    const fresh=ST.incs.filter(x=>ST.seen&&!ST.seen.has(x.incident_id)&&AD.isActive(x.status));
    if(!ST.seen)ST.seen=new Set();ST.incs.forEach(x=>ST.seen.add(x.incident_id));
    if(fresh.length&&!first){announce(fresh[0]);slog("new incident "+fresh[0].incident_id,"c")}
    ST.loaded=true;paint();document.dispatchEvent(new CustomEvent("cci:refresh"));
  }catch(e){ST.error=e.message;toast(e.message)}finally{ST.busy=false}}
async function loadDetails(){
  const want=ST.incs.filter(x=>AD.isActive(x.status)||(ST.sel&&ST.sel===x.incident_id));
  await Promise.all(want.map(async x=>{const c=ST.det[x.incident_id];if(c&&c.last===x.last_event_time&&c.status===x.status&&!c.stale)return;
    try{const d=await api("/incidents/"+encodeURIComponent(x.incident_id));ST.det[x.incident_id]=Object.assign(AD.mapIncident(d),{raw:d})}catch(e){}}));
}
function start(){$("#whoami").textContent=ST.user||"user";refresh(true);clearInterval(ST.timer);ST.timer=setInterval(()=>{if(!document.hidden)refresh()},POLL_MS)}

/* ---------- graph: nodes and layout follow the data ---------- */
function plate(n){const f1=x=>Math.round(x*10)/10,rad=d=>d*Math.PI/180;const HEXP=r=>[0,60,120,180,240,300].map(a=>f1(r*Math.cos(rad(a)))+","+f1(r*Math.sin(rad(a)))).join(" ");
  const g=document.createElementNS(NS,"g");g.setAttribute("class","plt");g.innerHTML=`<polygon class="pl pl-s" points="-26,-26 14,-26 26,-14 26,26 -26,26"/><polygon class="pl pl-h" points="${HEXP(31)}"/><circle class="pl pl-c" r="28"/><polygon class="pl pl-f" points="-28,-24 28,-24 28,12 14,26 -14,26 -28,12"/><path class="brk" d="M-36 -22V-36H-22M22 -36H36V-22M36 22V36H22M-22 36H-36V22"/><circle class="led" cx="19" cy="-19" r="2.6"/>`;
  n.insertBefore(g,n.querySelector(".gf"))}
function createNode(nd){const k=nd.kind,g=document.createElementNS(NS,"g");g.setAttribute("class","n");g.dataset.id=nd.id;g.id="n-"+nd.id.replace(":","_");g.setAttribute("style","--tc:"+KIND[k][0]);
  g.innerHTML=`<circle class="rip" r="34"/><g class="ill" transform="scale(1.2)">${ILL[k]}</g><rect class="tile" x="-26" y="-26" width="52" height="52" rx="12" fill="url(#g-${k})"/><rect class="gls" x="-26" y="-26" width="52" height="24" rx="12" fill="#fff" opacity=".12" pointer-events="none"/><g class="gf" style="--tc:${KIND[k][0]}" transform="translate(-16 -16)">${KIND[k][1]}</g><rect class="nc" x="-30" y="-30" width="60" height="60" rx="15"/><g class="tg"></g><text class="lbl" y="47"></text>`;
  $("#nl").appendChild(g);plate(g);NE[nd.id]=g;return g}
function relayout(){const r=LY.compute(GS,ST.view?ST.view.nodes:[]);Object.keys(POS).forEach(k=>delete POS[k]);Object.entries(r.pos).forEach(([k,p])=>POS[k]=p);BASEPOS=Object.fromEntries(Object.entries(POS).map(([k,p])=>[k,[...p]]));
  GH=r.height;$("#svg").setAttribute("viewBox","0 0 700 "+GH);if(window.resetRoutes)window.resetRoutes();ST.dense=!!r.dense}
function syncNodes(){const nodes=ST.view?ST.view.nodes:[],ids=new Set(nodes.map(n=>n.id));
  Object.keys(NE).forEach(id=>{if(!ids.has(id)){NE[id].remove();delete NE[id];delete POS[id]}});
  nodes.forEach(n=>{if(!NE[n.id])createNode(n);NE[n.id].querySelector(".lbl").textContent=n.label.length>22?n.label.slice(0,21)+"…":n.label});
  POSK=nodes.map(n=>n.id);NODE=Object.fromEntries(nodes.map(n=>[n.id,n]));
  const sig=POSK.slice().sort().join("|")+"@"+GS;if(sig!==ST.layoutSig){ST.layoutSig=sig;relayout();if(window.rebuildBackdrop)window.rebuildBackdrop()}}
$("#svg").innerHTML=`<defs><pattern id="hz" width="12" height="12" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="5" height="12" fill="#d9596b" opacity=".05"/></pattern><radialGradient id="blast"><stop offset="0" stop-color="#d9596b" stop-opacity=".12"/><stop offset="1" stop-color="#d9596b" stop-opacity="0"/></radialGradient>${Object.entries(KIND).map(([k,[c]])=>`<linearGradient id="g-${k}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${c}" stop-opacity=".7"/><stop offset="1" stop-color="${c}"/></linearGradient>`).join("")}</defs>${ILDEFS}<g id="bk"></g><g id="bl" pointer-events="none"></g><g id="eg"></g><g id="pg" pointer-events="none"></g><g id="nl"></g><g id="gt"></g><g id="el" pointer-events="none"></g><circle id="pt" r="7" fill="#fff" style="display:none;filter:drop-shadow(0 0 8px #fff)"/>`;
function setStyle(s,init){GS=s;try{localStorage.setItem("gs",s)}catch(e){}const g=$("#g");["zones","radar","blue","min"].forEach(k=>g.classList.remove("sk-"+k));g.classList.add("sk-"+s);
  document.querySelectorAll("#gs button").forEach(b=>b.classList.toggle("p",b.dataset.s==s));syncNodes();if(!init)paint()}
const pos=(id,t)=>{const p=POS[id]||[0,0],i=POSK.indexOf(id),A=AMP*({zones:1.8,radar:1.2,blue:0,min:3.4}[GS]??1);return[p[0]+Math.sin(t/900+i*1.3)*A,p[1]+Math.cos(t/1100+i*1.9)*A]};
const AMP=matchMedia("(prefers-reduced-motion:reduce)").matches?0:3;

/* ---------- security layer: tactics, gates, labels, blast radius, kill chain, threat level ---------- */
const TAC={"T1190":["Initial Access"],"T1133":["Initial Access"],"T1078":["Initial Access","Privilege Escalation"],"T1530":["Collection","Exfiltration"],"T1562":["Defense Evasion"],"T1098":["Persistence","Privilege Escalation"],"T1550":["Lateral Movement"]};
const TACS=["Initial Access","Persistence","Privilege Escalation","Defense Evasion","Lateral Movement","Collection","Exfiltration"];
const tacOf=i=>(i.mitre||[]).flatMap(m=>TAC[String(m.id).split(".")[0]]||[]);
const OPEN=AD.isActive;
const statusLabel={open:"Open",under_review:"Under review",in_progress:"In progress",resolved:"Resolved",false_positive:"False positive"};
function secPaint(E_){
  GT=[];const gg=$("#gt");gg.innerHTML="";
  E_.forEach((e,i)=>{if(e.type!=="exposed")return;const c="#d9596b",el=document.createElementNS(NS,"g");
    el.innerHTML=`<g transform="scale(1.05)"><rect x="-14" y="-10" width="28" height="20" rx="2.5" fill="#8b4a3c" stroke="#2a1812" stroke-width="1"/><path d="M-14 -3.3H14M-14 3.3H14M-5 -10V-3.3M5 -10V-3.3M-10 -3.3V3.3M0 -3.3V3.3M10 -3.3V3.3M-5 3.3V10M5 3.3V10" stroke="#5e2f26" stroke-width="1" fill="none"/><rect x="-5" y="-3.3" width="10" height="6.6" fill="#101722"/><path d="M-5 -3.3H5V3.3H-5Z" fill="none" stroke="${c}" stroke-width="1.4" stroke-dasharray="2 1.5"/><circle cx="12" cy="-10" r="5.2" fill="${c}"/><path d="M9.8 -12.2l4.4 4.4M14.2 -12.2l-4.4 4.4" stroke="#fff" stroke-width="1.3"/></g><text class="lbl" y="24">${esc((e.gates||[]).map(x=>x.id).join(", ").slice(0,24))}</text>`;
    gg.appendChild(el);GT.push({el,ei:i})});
  EL=[];const ee=$("#el");ee.innerHTML="";
  E_.forEach((e,i)=>{const tx=e.hot&&AD.edgeLabel(e);if(!tx)return;const g=document.createElementNS(NS,"g"),w=tx.length*5.7+12,col=SCol[e.sev];
    g.innerHTML=`<rect x="${-w/2}" y="-8" width="${w}" height="16" rx="8" fill="#0e131d" stroke="${col}"/><text class="el" fill="${col}" y="3.5">${esc(tx)}</text>`;ee.appendChild(g);EL.push({el:g,ei:i,late:e.type==="public_access"})});
  BL=[];const bl=$("#bl");bl.innerHTML="";POSK.filter(id=>NODE[id].onPath).forEach(id=>{const c=document.createElementNS(NS,"circle");c.setAttribute("r",ST.sel&&(ST.det[ST.sel]||{nodes:[]}).nodes.includes(id)?70:54);c.setAttribute("fill","url(#blast)");bl.appendChild(c);BL.push({id,el:c})});
  POSK.forEach(id=>{const n=NODE[id],T=n.tags||[],ws=T.map(t=>t[0].length*5.4+10),tot=ws.reduce((a,b)=>a+b+3,-3);let cur=-tot/2;
    NE[id].querySelector(".tg").innerHTML=T.map((t,k)=>{const w=ws[k],s=`<g transform="translate(${cur} -46)"><rect width="${w}" height="13" rx="3" fill="${t[1]}22" stroke="${t[1]}"/><text x="${w/2}" y="9.5" class="tgt" fill="${t[1]}">${esc(t[0])}</text></g>`;cur+=w+3;return s}).join("")+((n.raw&&n.raw.sensitivity==="high"&&n.kind==="s3")?'<path class="jw" d="M27-30l5 5-5 7-5-7z"/>':"")});
  const act={},selI=ST.det[ST.sel],selT=new Set(selI?tacOf(selI):[]);
  ST.incs.filter(i=>OPEN(i.status)).forEach(i=>{const d=ST.det[i.incident_id];if(d)tacOf(d).forEach(t=>act[t]=(act[t]||0)+1)});
  $("#kc").innerHTML=TACS.map(t=>`<div class="kt ${act[t]?"on":""} ${selT.has(t)&&act[t]?"sel":""}">${t}${act[t]?` <b>${act[t]}</b>`:""}</div>`).join("<i>›</i>")}
function threat(sc){const lv=sc==0?["SECURE","#4cae8e"]:sc<35?["GUARDED","#5aa9c4"]:sc<60?["ELEVATED","#d8b36a"]:sc<85?["HIGH","#d9954a"]:["SEVERE","#d9596b"],th=$("#thr");
  th.textContent="THREAT LEVEL · "+lv[0];th.style.color=lv[1];th.style.borderColor=lv[1];th.style.background=lv[1]+"22";th.classList.toggle("blink",lv[0]=="SEVERE");$("#banner").classList.toggle("sev",lv[0]=="SEVERE")}

/* ---------- paint ---------- */
function paint(){
  const s=ST.stats,v=ST.view,paths=v?v.paths:[],anyHot=paths.length>0,sc=s?Math.max(0,100-s.posture_score):0;
  $("#k0").textContent=s?sc:"–";$("#rg").style.strokeDashoffset=113.1*(1-sc/100);
  $("#k1").textContent=s?s.open_incidents:"–";$("#k2").textContent=v?paths.length:(s?s.attack_paths:"–");$("#k3").textContent=s?s.total_changes:"–";
  $("#k4").textContent=s?s.changes_requiring_review:"–";$("#k5").textContent=s?s.false_positive_incidents:"–";
  const h=ST.health;
$("#mode").textContent=h?("SOURCE: "+String(h.snapshot_source).toUpperCase()):"CONNECTING…";
  syncNodes();
  const E_=(v?v.edges:[]).filter(e=>POS[e.a]&&POS[e.b]);
  $("#eg").innerHTML=E_.map(e=>{const st=e.hot?`stroke:${SCol[e.sev]};stroke-width:${(1.6+(e.score||0)/70).toFixed(1)};--d:2.4s`:anyHot?"opacity:.45":"";return`<path class="ed ${e.hot?"hot":""}" style="${st}"/>`}).join("");
  $("#pg").innerHTML="";EP=[...document.querySelectorAll("#eg path")].map((el,i)=>{const e=E_[i];return{el,a:e.a,b:e.b,h:e.hot?{c:SCol[e.sev],r:e.score||0}:null,spd:e.hot?1.2+(e.score||0)/60:.55,e}});
  PT=[];EP.forEach((e,i)=>{const n=e.h?2:0;for(let k=0;k<n;k++){const c=document.createElementNS(NS,"circle");c.setAttribute("r",3);c.setAttribute("fill",e.h.c);c.setAttribute("opacity",1);$("#pg").appendChild(c);PT.push({c,ei:i,ph:k/n})}});
  POSK.forEach(id=>{const g=NE[id],n=NODE[id],c=g.querySelector(".nc");g.classList.toggle("on",!!n.onPath);g.style.opacity=anyHot&&!n.onPath?".4":"";c.setAttribute("style",n.onPath?`stroke:${SCol[n.sev]||SCol.HIGH}`:"")});
  secPaint(E_);threat(sc);
  const ge=$("#gempty");
  if(ST.noSnapshot){ge.hidden=false;ge.innerHTML="<b>No snapshot yet</b><span>Press “Collect Changes” to read the AWS account (read-only). The graph is built from the latest snapshot.</span>"}
  else if(v&&!v.nodes.length){ge.hidden=false;ge.innerHTML="<b>No resources in the latest snapshot</b><span>Nothing to draw. Collect a new snapshot after resources exist.</span>"}
  else if(!ST.loaded){ge.hidden=false;ge.innerHTML="<b>Loading…</b>"}
  else ge.hidden=true;
  const snap=v?v.snapshotId:null;$("#ps").textContent=snap?`Snapshot ${snap.slice(0,8)} · ${v.nodes.length} nodes · ${paths.length} attack path${paths.length==1?"":"s"}${ST.dense?" · dense view":""}`:(ST.error?"Error: "+ST.error:"No snapshot");
  if(v&&v.warnings.length)$("#ps").title=v.warnings.join("\n");
  paintFeed();paintIncidents();show();
}
function paintFeed(){const rows=(ST.stats&&ST.stats.recent_changes)||[],el=$("#S");
  el.innerHTML='<div class="k">Latest detected changes</div>'+(rows.length?rows.map(c=>{const sv=AD.sev(c.assessment&&c.assessment.severity||c.severity);return`<div class="sc" data-ch="${esc(c.change_id)}" style="cursor:pointer" title="${esc(c.summary)}"><i class="dot" style="background:${SCol[sv]}"></i><div class="tx"><span class="mono mut">${esc(c.resource_type)} · ${esc(fmtT(c.event_time))}</span><b>${esc(c.summary)}</b></div></div>`}).join(""):'<div class="mut small" style="margin-top:8px">No changes recorded yet. Changes appear when the collector or a snapshot diff detects them.</div>')}
$("#S").addEventListener("click",e=>{const r=e.target.closest("[data-ch]");if(r&&window.CCI&&CCI.openChange)CCI.openChange(r.dataset.ch)});
function paintIncidents(){const L=$("#L");
  if(!ST.incs.length){L.className="mut";L.textContent=ST.loaded?"No incidents. Nothing needs attention right now.":"Loading…";return}
  L.className="";const list=[...ST.incs].sort((a,b)=>(OPEN(b.status)-OPEN(a.status))||AD.rank(AD.sev(b.severity))-AD.rank(AD.sev(a.severity)));
  if(!ST.sel||!ST.incs.some(i=>i.incident_id===ST.sel)){const f=list.find(i=>OPEN(i.status));ST.sel=f?f.incident_id:null}
  L.innerHTML=list.slice(0,40).map(i=>{const sv=AD.sev(i.severity);return`<button class="inc ${i.incident_id===ST.sel?"sel":""}" style="border-left:3px solid ${SCol[sv]}" data-id="${esc(i.incident_id)}"><i class="dot" style="background:${SCol[sv]}"></i><span style="flex:1">${esc(i.title)}</span><span class="mono mut">${esc(statusLabel[i.status]||i.status)}</span></button>`}).join("")+(list.length>40?`<div class="mut small">+${list.length-40} more in the Incidents page</div>`:"")}
$("#L").addEventListener("click",e=>{const b=e.target.closest("[data-id]");if(b)pick(b.dataset.id)});
async function pick(id){ST.sel=id;if(!ST.det[id]||ST.det[id].stale){try{const d=await api("/incidents/"+encodeURIComponent(id));ST.det[id]=Object.assign(AD.mapIncident(d),{raw:d,last:d.last_event_time,status:d.status})}catch(e){toast(e.message)}}paint()}
const SN=["open","under_review","in_progress","resolved"];
function show(){const el=$("#R"),i=ST.det[ST.sel];
  if(!ST.sel){el.innerHTML="";return}
  if(!i){el.innerHTML='<div class="mut small" style="margin-top:8px">Loading incident…</div>';return}
  const c=SCol[i.sev]||SCol.MEDIUM,active=OPEN(i.status),hasFix=(i.fix||[]).some(f=>f.automatic);
  const dl=i.delta||{},np=(dl.new_paths||[]).slice(0,4),cp=(dl.closed_paths||[]).slice(0,3);
  const rem=(i.remediation||[]).map(a=>`<div class="mono small" style="margin:3px 0">#${a.id} ${esc(a.action)} · <b>${esc(a.status)}</b>${a.status==="done"?` <button data-rb="${a.id}" style="padding:2px 7px;font-size:11px">Rollback</button>`:""}${a.error?` <span class="rm">${esc(a.error)}</span>`:""}</div>`).join("");
  el.innerHTML=`<div class="row" style="margin-top:8px"><span class="badge" style="color:${c};border-color:${c}">${esc(i.sev)}</span><span class="mono mut small">${esc(i.id)} · ${esc(statusLabel[i.status]||i.status)}</span></div>
  <div style="font-weight:650;margin:6px 0 2px">${esc(i.title)}</div>
  ${i.status==="false_positive"?'<div class="mut small">Marked as false positive.</div>':`<div class="steps">${SN.map((s,x)=>`<span class="${x<=SN.indexOf(i.status)?"d":""}">${esc(statusLabel[s])}</span>`).join("")}</div>`}
  <div class="big" style="color:${i.status==="resolved"?"#4cae8e":c}">${i.status==="resolved"?0:i.score}<small>/100 risk · ${esc(i.level||"")}</small></div>
  <div class="k">What happened</div><div style="font-size:12.5px">${esc(i.explanation)}</div>
  ${i.impact?`<div class="k">Impact</div><div style="font-size:12.5px">${esc(i.impact)}</div>`:""}
  ${i.mitre.length?`<div class="k">MITRE ATT&amp;CK</div><div class="mono small">${i.mitre.map(m=>esc(m.id+" "+m.name)).join(" · ")}</div>`:""}
  <div class="k">Affected resources</div><div class="mono small">${i.affected.map(a=>esc(a.type+": "+a.id)).join("<br>")||"–"}</div>
  ${i.diff.length?`<div class="k">Change diff (${i.diff.length})</div><pre>${i.diff.slice(0,8).map(x=>`<span class="${x[0]=="-"?"rm":x[0]=="+"?"ad":""}">${esc(x)}</span>`).join("\n")}</pre>`:""}
  <div class="k">Attack paths opened by this incident</div>${np.length?np.map(p=>`<div class="mono" style="font-size:11.5px;margin:3px 0"><span class="badge" style="color:${SCol[AD.sev(p.path_severity)]};border-color:${SCol[AD.sev(p.path_severity)]}">${esc(p.path_severity)} ${p.path_score}</span> ${esc(p.description)}</div>`).join(""):'<div class="mut small">None</div>'}
  ${cp.length?`<div class="k">Paths closed</div>${cp.map(p=>`<div class="mono small ad">✓ ${esc(p.description)}</div>`).join("")}`:""}
  ${i.verification?`<div class="k">Verification</div><div class="mono small">${i.verification.ok?"✓ attack path closed, configuration clean":"✗ residual: "+esc((i.verification.residual||[]).join("; "))}</div>`:""}
  ${(i.fix||[]).length?`<div class="k">Recommended fix</div>${i.fix.map(f=>`<div class="mono small" style="margin:3px 0">${f.automatic?"⚙":"✋"} ${esc(f.action)} · ${esc(JSON.stringify(f.params))}</div>`).join("")}`:""}
  ${rem?`<div class="k">Remediation history</div>${rem}`:""}
  <div class="btns"><button id="b-prev" ${(i.fix||[]).length?"":"disabled"}>Preview fix</button><button class="p" id="b-appr" ${active&&hasFix?"":"disabled"} title="${hasFix?"":"No automatic fix: follow the recommended actions"}">Approve fix…</button><button id="b-re" ${active?"":"disabled"}>Re-analyze</button>
  <select id="b-st" aria-label="Set status">${["open","under_review","in_progress","resolved","false_positive"].map(s=>`<option value="${s}" ${s===i.status?"selected":""}>${esc(statusLabel[s])}</option>`).join("")}</select><button id="b-set">Set status</button></div>
  ${i.actions.length?`<div class="k">Recommended actions</div><div style="font-size:12px">${i.actions.slice(0,6).map(a=>"• "+esc(a)).join("<br>")}</div>`:""}
  <div class="k">Timeline</div><div class="tl">${i.timeline.slice(-8).map(t=>`<div class="ti"><i></i>${esc(t.text)}<span class="mut">${esc(fmtT(t.time))} · ${esc(t.source)}</span></div>`).join("")}</div>`;
  $("#b-prev").onclick=()=>previewFix(i.id);$("#b-appr").onclick=()=>approveFlow(i.id);$("#b-re").onclick=()=>doOp("Re-analyze "+i.id,()=>api("/incidents/"+encodeURIComponent(i.id)+"/reanalyze",{method:"POST"}),r=>"re-analysis: "+r.status);
  $("#b-set").onclick=()=>doOp("Set status",()=>api("/incidents/"+encodeURIComponent(i.id)+"/status",{method:"PATCH",body:{status:$("#b-st").value}}),r=>"status: "+r.status);
  el.querySelectorAll("[data-rb]").forEach(b=>b.onclick=()=>{if(confirm("Roll back remediation action #"+b.dataset.rb+"? This re-applies the stored previous state."))doOp("Rollback",()=>api("/remediations/"+b.dataset.rb+"/rollback",{method:"POST"}),r=>"rollback: "+r.status)})}

/* ---------- actions (all go through the backend) ---------- */
function stagesRun(on){const ch=[...$("#pipe").children];clearInterval(stagesRun.t);ch.forEach(c=>c.classList.remove("on","done"));
  if(on){let k=0;stagesRun.t=setInterval(()=>{ch.forEach((c,x)=>{c.classList.toggle("on",x===k);if(x<k)c.classList.add("done")});stageSnd(k%8);k=(k+1)%8},450)}}
async function doOp(label,fn,msg){if(ST.busy)return;ST.busy=true;$("#ps").textContent=label+"…";stagesRun(true);let ok=false;
  try{const r=await fn();ok=true;toast(msg?msg(r):label+" done");slog(label+" ok","c");if(r&&r.status==="failed")ok=false}catch(e){toast(e.message);slog(label+" failed: "+e.message,"m")}
  finally{stagesRun(false);[...$("#pipe").children].forEach(c=>c.classList.toggle("done",ok));ST.busy=false;Object.values(ST.det).forEach(d=>d.stale=true);await refresh(true);if(ok)sound("OK")}}
async function previewFix(id){try{const p=await api("/incidents/"+encodeURIComponent(id)+"/fix-preview");CCI.modal(fixHtml(p,false))}catch(e){toast(e.message)}}
function fixHtml(p,confirmMode){
  return `<div class="row">
    <h2 style="margin:0">Fix preview</h2>
    <button data-close>✕</button>
  </div>

  ${p.fixes.map(f=>`
    <div class="opt">
      <b>${esc(f.action)}</b>
      <span class="mono small">${esc(f.exact_resource)}</span>

      <span class="small">
        <b>Expected:</b> ${esc(f.expected_result)}
      </span>

      ${f.automatic?"":`
        <span class="small rm">
          Manual only: ${esc(f.manual_reason||"")}
        </span>
      `}
    </div>
  `).join("")||'<div class="mut">No fix available.</div>'}

  ${confirmMode?`
    <div class="btns">
      <button class="p" id="fx-go">
        ${p.remediation_mode==="boto3"?"Apply to AWS":"Record approval (dry-run)"}
      </button>
      <button data-close>Cancel</button>
    </div>
  `:""}
  `;
}

async function approveFlow(id){
  try{
    const p=await api("/incidents/"+encodeURIComponent(id)+"/fix-preview");
    CCI.modal(fixHtml(p,true));

    $("#fx-go").onclick=()=>{
      CCI.closeModal();
      doOp(
        "Approve fix "+id,
        ()=>api("/incidents/"+encodeURIComponent(id)+"/approve-fix",{
          method:"POST",
          body:{confirm:true}
        }),
        r=>r.message||("fix: "+r.status)
      );
    };
  }catch(e){
    toast(e.message);
  }
}function announce(i){const sv=AD.sev(i.severity);sound(sv);if(sv==="CRITICAL"||sv==="HIGH"){const g=$("#g");g.classList.add("shake");setTimeout(()=>g.classList.remove("shake"),900)}toast("New incident: "+i.title)}
function pulse(id,ok){const g=NE[id];if(!g)return;const r=g.querySelector(".rip");r.classList.toggle("ok",!!ok);r.classList.remove("go");void r.getBoundingClientRect();r.classList.add("go")}
function slog(){}
$("#pipe").innerHTML=["CloudTrail","EventBridge","SQS","Config snapshot","Detection","Attack paths","Change intel","Incident"].map((s,i)=>`<div>${i+1}<br>${s}</div>`).join("");

/* ---------- controls ---------- */
$("#aws").onclick=()=>{if(!confirm("Collect changes now? This ingests events already collected, reads the AWS account (read-only profile) and compares it with the previous snapshot."))return;
  doOp("Collect changes",async()=>{const out={};
    out.part1=await api("/ingest/part1",{method:"POST"});                                           // events the Part 1 collector stored
    const w=await api("/worker/status").catch(()=>null),q=w&&w.sqs_consumer;
    if(q&&!q.running&&(q.configured||q.queue_url))out.sqs=await api("/ingest/sqs?wait=5",{method:"POST"});   // only when a queue is configured and no background consumer is already polling it
    out.scan=await api("/scan",{method:"POST"});return out},                                         // new snapshot + diff against the previous one
    r=>{const n=(r.scan.changes||[]).length,ev=((r.part1&&r.part1.results)||[]).length+((r.sqs&&r.sqs.results)||[]).length;
      return r.scan.status==="baseline_created"?"First snapshot stored: nothing to compare yet. Collect again after a change.":n+" change(s) from snapshot diff"+(ev?", "+ev+" event(s) ingested":"")})};
$("#only").onclick=()=>{const on=$("#g").classList.toggle("only");$("#only").style.borderColor=on?"var(--ac)":""};
$("#snd").onclick=e=>{AX();snd=!snd;M.gain.value=snd?vol:0;e.target.textContent="Sound: "+(snd?"on":"off")};
$("#vol").oninput=e=>{vol=e.target.value/100;if(M&&snd)M.gain.value=vol};
$("#amb").onclick=()=>{AX();const on=!AMB;ambient(on);$("#amb").textContent="Ambient: "+(on?"on":"off")};
$("#th").onclick=()=>{const T=["ops","matrix","ice"],h=document.documentElement;h.dataset.theme=T[(T.indexOf(h.dataset.theme)+1)%3];try{localStorage.setItem("th",h.dataset.theme)}catch(e){}};
try{const t=localStorage.getItem("th");if(t)document.documentElement.dataset.theme=t}catch(e){}
$("#rl").onclick=()=>{relayout();ST.layoutSig=POSK.slice().sort().join("|")+"@"+GS};
$("#gs").onclick=e=>{const b=e.target.closest("button");if(b)setStyle(b.dataset.s)};
function sList(){$("#sl").innerHTML=Object.entries(PACKS).map(([k,p])=>`<div class="opt ${k==PK?"cur":""}"><div class="row"><b>${p.n}</b><button class="${k==PK?"p":""}" onclick="usePack('${k}')">${k==PK?"✓ Selected":"Use"}</button></div><span class="mut">${p.d}</span><div class="btns" style="margin:0"><button onclick="prevPack('${k}','CRITICAL')">▶ Critical</button><button onclick="prevPack('${k}','HIGH')">▶ High</button><button onclick="prevPack('${k}','MEDIUM')">▶ Medium</button><button onclick="prevPack('${k}','OK')">▶ Success</button><button onclick="prevPack('${k}','stage')">▶ Pipeline</button></div></div>`).join("")}
function prevPack(k,s){AX();if(!snd){toast("Sound is off: press the Sound button first");return}const p=PACKS[k];s=="stage"?[0,2,4,6].forEach((i,j)=>setTimeout(()=>p.stage(i),j*150)):p[s]()}
function usePack(k){PK=k;try{localStorage.setItem("pk",k)}catch(e){}$("#spk").textContent="🔊 "+PACKS[k].n;sList();prevPack(k,"HIGH")}
$("#spk").onclick=()=>{sList();$("#sdlg").showModal()};$("#sx").onclick=()=>$("#sdlg").close();$("#spk").textContent="🔊 "+PACKS[PK].n;
$("#mx").onclick=()=>{MX=!MX;try{localStorage.setItem("mx",MX?"1":"0")}catch(e){}$("#mx").textContent="Matrix: "+(MX?"on":"off")};$("#mx").textContent="Matrix: "+(MX?"on":"off");
setInterval(()=>{$("#utc").textContent=new Date().toISOString().slice(0,19).replace("T"," ")+" UTC"},1000);

/* ---------- drag, hover, node details ---------- */
let drag=null,mv=0;const sv=$("#svg"),tip=$("#tip");
const nodeAt=t=>{const g=t.closest&&t.closest(".n");return g?g.dataset.id:null};
const svgPt=e=>{const p=sv.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(sv.getScreenCTM().inverse())};
sv.addEventListener("pointerdown",e=>{const id=nodeAt(e.target);if(!id)return;drag=id;mv=0;sv.setPointerCapture(e.pointerId)});
sv.addEventListener("pointermove",e=>{if(drag){const q=svgPt(e);POS[drag]=[Math.max(20,Math.min(680,q.x)),Math.max(20,Math.min(GH-20,q.y))];mv++;return}
  const id=nodeAt(e.target);if(!id){tip.style.display="none";return}tip.style.display="block";tip.style.left=e.clientX+14+"px";tip.style.top=e.clientY+14+"px";tip.innerHTML=info(id)});
sv.addEventListener("pointerup",()=>{if(drag&&mv<4)openNode(drag);drag=null});
sv.addEventListener("mouseleave",()=>tip.style.display="none");
function info(id){const n=NODE[id];if(!n)return"";const r=n.raw||{};let d="";
  if(n.kind==="internet")d="untrusted network";
  else if(n.kind==="ec2")d=`state: ${esc(r.state)} · public IP: ${esc(r.public_ip||"none")}<br>internet-routable: ${r.internet_routable?"yes":"no"}${r.environment?"<br>env: "+esc(r.environment):""}`;
  else if(n.kind==="s3")d=`public: ${r.is_public?"yes":"no"}${r.public_but_blocked?" (blocked by Block Public Access)":""}<br>sensitivity: ${esc(r.sensitivity||"unknown")}`;
  else if(n.kind==="role")d="IAM role";
  const ps=ST.view.paths.filter(p=>p.nodes.includes(id));return`<b>${esc(n.label)}</b><br>${d}${ps.length?`<br><span style="color:#d9596b">on ${ps.length} attack path${ps.length>1?"s":""}</span>`:""}`}
const RT={ec2:"ec2_instance",role:"iam_role",s3:"s3_bucket"};
function openNode(id){const n=NODE[id];if(!n||!RT[n.kind]||!window.CCI)return;CCI.openResource(RT[n.kind],id.slice(id.indexOf(":")+1))}
$("#svg").addEventListener("dblclick",()=>{});

/* ---------- boot (after every script has loaded) ---------- */
window.CCI=Object.assign(window.CCI||{},{api,toast,esc,ST,fmtT,refresh,doOp,paint,statusLabel,pick,select:id=>{ST.sel=id;paint()},sev:AD.sev,SCol});
document.addEventListener("DOMContentLoaded",()=>{setStyle(GS,true);paint();requestAnimationFrame(window.frame);
  if(ST.token)start();else showLogin("")});

