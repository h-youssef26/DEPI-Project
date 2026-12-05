/* ===== dynamic layer for every graph view: energy flow, hover focus, parallax, live ambience. Read-only on engine data. ===== */
(()=>{"use strict";
const svg=document.getElementById("svg"),g=document.getElementById("g");if(!svg||!g)return;
const NSV="http://www.w3.org/2000/svg",mk=(t,c)=>{const e=document.createElementNS(NSV,t);if(c)e.setAttribute("class",c);return e};
const calm=matchMedia("(prefers-reduced-motion:reduce)").matches;
const ovg=mk("g");ovg.id="gx-ov";ovg.setAttribute("pointer-events","none");const pg=svg.querySelector("#pg");pg?pg.before(ovg):svg.appendChild(ovg);
const OV=new Map();
function sync(){let ep;try{ep=EP}catch(e){return}if(!ep)return;const live=new Set();
  ep.forEach((e,i)=>{if(!e||!e.el)return;live.add(e.el);let o=OV.get(e.el);
    if(!o){o=mk("path","ov");o.style.animationDelay=(-((i*.83)%4)).toFixed(2)+"s";o.style.animationDuration=(2.4+(i%4)*.8).toFixed(1)+"s";ovg.appendChild(o);OV.set(e.el,o)}
    o.style.display=e.h?"none":"";const d=e.el.getAttribute("d");if(d&&o._d!==d){o.setAttribute("d",d);o._d=d}});
  OV.forEach((o,el)=>{if(!live.has(el)){o.remove();OV.delete(el)}})}
(function loop(){sync();requestAnimationFrame(loop)})();
/* hover a node: its links light up, everything else steps back */
function focusOn(id){g.classList.add("gx-focus");const nb=new Set([id]);EP.forEach(e=>{const on=e.a===id||e.b===id;e.el.classList.toggle("gx-hl",on);if(on){nb.add(e.a);nb.add(e.b)}});POSK.forEach(k=>NE[k]&&NE[k].classList.toggle("gx-dim",!nb.has(k)))}
function focusOff(){g.classList.remove("gx-focus");try{EP.forEach(e=>e.el.classList.remove("gx-hl"));POSK.forEach(k=>NE[k]&&NE[k].classList.remove("gx-dim"))}catch(e){}}
svg.addEventListener("pointerover",e=>{const n=e.target.closest&&e.target.closest(".n");if(!n)return;const id=POSK.find(k=>NE[k]===n);if(id)focusOn(id)});
svg.addEventListener("pointerout",e=>{if(e.target.closest&&e.target.closest(".n")&&!(e.relatedTarget&&e.relatedTarget.closest&&e.relatedTarget.closest(".n")))focusOff()});
/* mouse parallax on the backdrop */
g.addEventListener("pointermove",e=>{const r=g.getBoundingClientRect();g.style.setProperty("--px",((e.clientX-r.left)/r.width*2-1).toFixed(3));g.style.setProperty("--py",((e.clientY-r.top)/r.height*2-1).toFixed(3))});
g.addEventListener("pointerleave",()=>{g.style.setProperty("--px",0);g.style.setProperty("--py",0)});
/* chip LEDs (circuit view) */
function leds(){if(GS!=="blue")return;POSK.forEach((k,i)=>{const n=NE[k];if(!n)return;const t=n.querySelector(".tile");if(!t)return;let c=n.querySelector(".led");if(!c){c=mk("circle","led");c.setAttribute("r","2.6");c.style.animationDelay=(-((i*.37)%2)).toFixed(2)+"s";n.appendChild(c)}
  if(!c._set){try{const b=t.getBBox();if(b.width>0){c.setAttribute("cx",(b.x+b.width-7).toFixed(1));c.setAttribute("cy",(b.y+7).toFixed(1));c._set=1}}catch(e){}}})}
if(!calm){setInterval(leds,600);
 setInterval(()=>{const bk=document.getElementById("bk");if(!bk||document.hidden)return;
  if(GS==="radar"){const a=Math.random()*6.283,r=70+Math.random()*230,c=mk("circle","blip"+(Math.random()<.25?" bad":""));c.setAttribute("cx",(350+Math.cos(a)*r).toFixed(0));c.setAttribute("cy",(235+Math.sin(a)*r*.69).toFixed(0));c.setAttribute("r","3");bk.appendChild(c);setTimeout(()=>c.remove(),2600)}
  else if(GS==="min"&&Math.random()<.6){const x=300+Math.random()*380,y=Math.random()*220,l=mk("line","shoot");l.setAttribute("x1",x.toFixed(0));l.setAttribute("y1",y.toFixed(0));l.setAttribute("x2",(x-70).toFixed(0));l.setAttribute("y2",(y+40).toFixed(0));bk.appendChild(l);setTimeout(()=>l.remove(),1400)}
  else if(GS==="zones"&&Math.random()<.5){const cy=[56,146,236,326,414][Math.floor(Math.random()*5)],l=mk("rect","zbeam");l.setAttribute("x","12");l.setAttribute("y",String(cy-34));l.setAttribute("width","5");l.setAttribute("height","68");bk.appendChild(l);setTimeout(()=>l.remove(),1800)}},650)}
})();
