/* ===== Pages for backend features: Incidents, Changes, Attack paths, Resources, Remediation.
   Every table is filled from the backend; empty results show an empty state, failures show the error. ===== */
(()=>{"use strict";
const C=window.CCI,api=C.api,esc=C.esc,SC=C.SCol,AD=window.CCIAdapter,fmt=C.fmtT,ST=C.ST,$=s=>document.querySelector(s);
const sevB=s=>{const k=AD.sev(s);return`<span class="badge" style="color:${SC[k]};border-color:${SC[k]}">${esc(s||"–")}</span>`};
const empty=m=>`<div class="empty">${esc(m)}</div>`,errB=e=>`<div class="err">${esc(e.message||e)}</div>`;
const SEVS=["CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL"];
const RTYPES={security_group:"Security groups",ec2_instance:"EC2 instances",iam_role:"IAM roles",iam_policy:"IAM policies",s3_bucket:"S3 buckets",vpc:"VPCs",subnet:"Subnets",route_table:"Route tables",network_interface:"Network interfaces"};
const REVIEW={expected:"Expected",requires_review:"Requires review",suspicious:"Suspicious",confirmed_high_risk:"Confirmed high risk"};
const opts=(o,sel,all)=>(all?`<option value="">${all}</option>`:"")+Object.entries(o).map(([k,v])=>`<option value="${esc(k)}" ${k===sel?"selected":""}>${esc(v)}</option>`).join("");
const arr=a=>Object.fromEntries(a.map(x=>[x,x]));

/* ---------- modal ---------- */
const md=$("#mdlg");C.modal=h=>{$("#mbody").innerHTML=h;if(!md.open)md.showModal()};C.closeModal=()=>md.open&&md.close();
md.addEventListener("click",e=>{if(e.target.closest("[data-close]")||e.target===md)md.close()});
const pretty=o=>{const so=x=>Array.isArray(x)?x.map(so):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,so(x[k])])):x;return JSON.stringify(so(o),null,2)};
function sbs(prev,next){const a=prev==null?[]:pretty(prev).split("\n"),b=next==null?[]:pretty(next).split("\n"),A=new Set(a),B=new Set(b);
  const col=(ls,o,c,e)=>ls.length?ls.map(l=>`<span class="dl ${o.has(l)?"":c}">${esc(l)}</span>`).join(""):`<span class="mut">${e}</span>`;
  return`<div class="cols"><div><div class="mut small">Previous configuration</div><pre>${col(a,B,"del","(did not exist / not captured)")}</pre></div><div><div class="mut small">New configuration</div><pre>${col(b,A,"add","(deleted / not captured)")}</pre></div></div>`}

/* ---------- change & resource details ---------- */
C.openChange=async id=>{try{const c=await api("/changes/"+encodeURIComponent(id)),a=c.assessment||{};
  C.modal(`<div class="row"><h2 style="margin:0">Change</h2><button data-close>✕</button></div>
  <div class="row" style="margin-top:6px">${sevB(c.severity||a.severity)}<span class="mono mut small">${esc(c.change_id)}</span></div>
  <div style="font-weight:650;margin:6px 0">${esc(c.summary)}</div>
  <div class="mono small mut">${esc(c.resource_type)} · ${esc(c.resource_id)} · ${esc(c.action||"")} · ${esc(fmt(c.event_time))} · via ${esc((c.detection_sources||[]).join(" + "))}${c.actor_name?" · actor "+esc(c.actor_name):""}</div>
  ${(a.reasons||[]).length?`<div class="k">Why it matters (risk ${esc(a.risk_score)})</div><div style="font-size:12.5px">${a.reasons.map(r=>"• "+esc(r)).join("<br>")}</div>`:""}
  ${a.impact?`<div class="k">Impact</div><div style="font-size:12.5px">${esc(a.impact)}</div>`:""}
  ${(a.recommended_actions||[]).length?`<div class="k">Recommended actions</div><div style="font-size:12.5px">${a.recommended_actions.map(r=>"• "+esc(r)).join("<br>")}</div>`:""}
  <div class="k">Configuration</div>${sbs(c.previous,c.new)}
  <div class="k">Analyst review</div><div class="flt"><select id="cr-s">${opts(REVIEW,c.review_status)}</select><input id="cr-n" placeholder="Note (optional)"><button class="p" id="cr-go">Save review</button>${c.incident_id?`<button id="cr-inc">Open incident ${esc(c.incident_id)}</button>`:`<button id="cr-esc">Escalate to incident</button>`}</div>`);
  $("#cr-go").onclick=()=>C.doOp("Review change",()=>api("/changes/"+encodeURIComponent(id),{method:"PATCH",body:{review_status:$("#cr-s").value,note:$("#cr-n").value||undefined}}),r=>"review: "+(r.review_status||"saved")).then(()=>{C.closeModal();render("changes")});
  const e=$("#cr-esc");if(e)e.onclick=()=>C.doOp("Escalate",()=>api("/changes/"+encodeURIComponent(id)+"/escalate",{method:"POST"}),r=>"incident "+(r.incident_id||"opened")).then(()=>C.closeModal());
  const i=$("#cr-inc");if(i)i.onclick=()=>{C.closeModal();go("overview");C.pick(c.incident_id)}}catch(e){C.toast(e.message)}};
C.openResource=async(type,id)=>{try{const r=await api("/resources/"+encodeURIComponent(type)+"/"+encodeURI(id));
  C.modal(`<div class="row"><h2 style="margin:0">${esc(RTYPES[type]||type)}</h2><button data-close>✕</button></div><div class="mono small mut">${esc(id)}</div>
  <div class="k">Attack paths through this resource (${r.attack_paths.length})</div>${r.attack_paths.map(p=>`<div class="mono small" style="margin:3px 0">${sevB(p.path_severity)} ${p.path_score} ${esc(p.description)}</div>`).join("")||'<div class="mut small">None in the current snapshot</div>'}
  <div class="k">Relationships</div>${r.relationships.map(x=>`<div class="mono small">${x.direction==="out"?"→ "+esc(x.to):"← "+esc(x.from)} <span class="mut">(${esc(x.type)})</span></div>`).join("")||'<div class="mut small">None</div>'}
  <div class="k">Open / recent incidents</div>${r.incidents.map(i=>`<div class="mono small">${sevB(i.severity)} ${esc(i.title)} · ${esc(i.status)}</div>`).join("")||'<div class="mut small">None</div>'}
  <div class="k">Recent changes</div>${r.changes.map(c=>`<div class="mono small">${sevB(c.severity)} ${esc(fmt(c.event_time))} ${esc(c.summary)}</div>`).join("")||'<div class="mut small">None</div>'}
  <div class="k">Current configuration</div><pre>${esc(pretty(r.configuration))}</pre>`)}catch(e){C.toast(e.message)}};

/* ---------- pages ---------- */
const PG={},PS={changes:{f:{},off:0},incidents:{f:{}},resources:{t:"",q:""}};
const sec=(id,title,sub)=>{let s=$("#pg-"+id);if(!s){s=document.createElement("section");s.id="pg-"+id;s.className="card pg";s.hidden=true;s.dataset.page=id;s.innerHTML=`<h2>${title}</h2><div class="mut small">${sub}</div><div class="body"></div>`;$("#pages").appendChild(s)}return s.querySelector(".body")};
const typing=()=>{const a=document.activeElement;return a&&/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)&&a.closest("#pages")};

PG.incidents=async()=>{const b=sec("incidents","Incidents","Correlated changes that need attention. Select one to open it in the console."),f=PS.incidents.f;
  try{const q=new URLSearchParams(Object.entries(f).filter(([,v])=>v)).toString(),rows=await api("/incidents"+(q?"?"+q:""));
  b.innerHTML=`<div class="flt"><select id="i-st">${opts({open:"Open",under_review:"Under review",in_progress:"In progress",resolved:"Resolved",false_positive:"False positive"},f.status,"All statuses")}</select><select id="i-lv">${opts(arr(SEVS),f.level,"All levels")}</select></div>`+
  (rows.length?`<div class="tblw"><table class="tbl"><tr><th>Severity</th><th>Title</th><th>Status</th><th>Risk</th><th>Changes</th><th>Last event</th></tr>${rows.map(i=>`<tr data-id="${esc(i.incident_id)}"><td>${sevB(i.severity)}</td><td>${esc(i.title)}<div class="mono small mut">${esc(i.incident_id)}</div></td><td>${esc(C.statusLabel[i.status]||i.status)}</td><td>${i.risk.score}</td><td>${i.changes}</td><td>${esc(fmt(i.last_event_time))}</td></tr>`).join("")}</table></div>`:empty(Object.values(f).some(Boolean)?"No incidents match the filters.":"No incidents. Incidents are opened when a detected change creates risk."));
  $("#i-st").onchange=e=>{f.status=e.target.value;render("incidents")};$("#i-lv").onchange=e=>{f.level=e.target.value;render("incidents")};
  b.querySelectorAll("tr[data-id]").forEach(r=>r.onclick=()=>{go("overview");C.pick(r.dataset.id)})}catch(e){b.innerHTML=errB(e)}};

PG.changes=async()=>{const b=sec("changes","Changes","Every detected change: from the collector (CloudTrail → SQS) and from snapshot diff."),s=PS.changes,f=s.f;
  try{const q=new URLSearchParams({...Object.fromEntries(Object.entries(f).filter(([,v])=>v)),limit:50,offset:s.off}),d=await api("/changes?"+q);
  b.innerHTML=`<div class="flt"><select id="c-sv">${opts(arr(SEVS),f.severity,"All severities")}</select><select id="c-rt">${opts(RTYPES,f.resource_type,"All resource types")}</select><select id="c-sr">${opts({sqs:"SQS",snapshot_diff:"Snapshot diff"},f.source,"All sources")}</select><select id="c-rv">${opts(REVIEW,f.review_status,"All review states")}</select><input id="c-q" placeholder="Search summary, resource, actor, event" value="${esc(f.q||"")}"><button id="c-clr">Clear</button></div>`+
  (d.items.length?`<div class="tblw"><table class="tbl"><tr><th>Severity</th><th>Time</th><th>Resource</th><th>Summary</th><th>Source</th><th>Review</th></tr>${d.items.map(c=>`<tr data-ch="${esc(c.change_id)}"><td>${sevB(c.severity)}</td><td class="mono small">${esc(fmt(c.event_time))}</td><td class="mono small">${esc(c.resource_type)}<br>${esc(c.resource_id)}</td><td>${esc(c.summary)}</td><td>${(c.detection_sources||[]).map(x=>`<span class="tagc">${esc(x)}</span>`).join("")}</td><td>${esc(REVIEW[c.review_status]||c.review_status||"–")}</td></tr>`).join("")}</table></div>
  <div class="flt"><button id="c-pv" ${s.off?"":"disabled"}>‹ Previous</button><span class="mut small">${s.off+1}–${s.off+d.items.length} of ${d.total}</span><button id="c-nx" ${s.off+50<d.total?"":"disabled"}>Next ›</button></div>`:empty(Object.values(f).some(Boolean)?"No changes match the filters.":"No changes recorded yet. Press “Collect Changes” after something changed in AWS, or wait for events from the collector."));
  const bind=(id,k)=>{$(id).onchange=e=>{f[k]=e.target.value;s.off=0;render("changes")}};bind("#c-sv","severity");bind("#c-rt","resource_type");bind("#c-sr","source");bind("#c-rv","review_status");
  $("#c-q").onkeydown=e=>{if(e.key==="Enter"){f.q=e.target.value;s.off=0;render("changes")}};$("#c-clr").onclick=()=>{s.f={};s.off=0;render("changes")};
  const pv=$("#c-pv"),nx=$("#c-nx");if(pv)pv.onclick=()=>{s.off=Math.max(0,s.off-50);render("changes")};if(nx)nx.onclick=()=>{s.off+=50;render("changes")};
  b.querySelectorAll("tr[data-ch]").forEach(r=>r.onclick=()=>C.openChange(r.dataset.ch))}catch(e){b.innerHTML=errB(e)}};

PG.paths=async()=>{const b=sec("paths","Attack paths","Computed from the latest snapshot only: Internet → EC2 → IAM role → S3, and Internet → public S3. Fixed paths disappear on the next snapshot."),v=ST.view;
  if(ST.noSnapshot){b.innerHTML=empty("No snapshot yet. Use “Collect Changes”.");return}
  if(!v){b.innerHTML=empty("Loading…");return}
  b.innerHTML=(v.warnings.length?`<div class="err">${v.warnings.map(esc).join("<br>")}</div>`:"")+`<div class="mut small">Snapshot ${esc(v.snapshotId)} · ${v.paths.length} path${v.paths.length==1?"":"s"}</div>`+
  (v.paths.length?v.paths.map(p=>`<div class="sub-card" style="margin-top:10px"><div class="row">${sevB(p.severity)}<span class="mono">score ${p.score}</span></div><div class="mono small" style="margin:6px 0">${esc(p.description)}</div><div class="small mut">Exposure: ${esc(p.exposure)}</div>
  ${Object.entries(p.breakdown||{}).map(([k,x])=>{const m={exposure:40,privilege:30,data_sensitivity:20,environment:10}[k]||40;return`<div class="bar2"><span class="l">${esc(k)}</span><span class="t"><span class="f" style="display:block;width:${Math.min(100,x/m*100)}%"></span></span><span>${x}/${m}</span></div>`}).join("")}
  <div class="k">Smallest fixes (cut this path)</div>${p.fixes.slice(0,4).map(f=>`<div class="mono small">⚙ ${esc(f.action)} ${esc(JSON.stringify(Object.fromEntries(Object.entries(f).filter(([k])=>k!=="action"))))}</div>`).join("")||'<div class="mut small">–</div>'}
  <div class="btns"><button data-sp="${esc(p.id)}">Show on graph</button></div></div>`).join(""):empty("No attack path exists in the current snapshot."));
  b.querySelectorAll("[data-sp]").forEach(x=>x.onclick=()=>{ST.selPath=x.dataset.sp;go("overview");C.toast("Path selected: use ▶ Play attack on the graph")})};

PG.resources=async()=>{const b=sec("resources","Resource inventory","Resources of the latest snapshot with their incident and change status."),s=PS.resources;
  try{const d=await api("/resources"+(s.t?"?type="+s.t:""));
  if(!d.snapshot_id){b.innerHTML=empty("No snapshot yet. Use “Collect Changes”.");return}
  const items=d.items.filter(i=>!s.q||(i.id+" "+(i.name||"")).toLowerCase().includes(s.q.toLowerCase()));
  b.innerHTML=`<div class="mut small">Snapshot ${esc(d.snapshot_id)} · ${esc(fmt(d.taken_at))}${(d.data_gaps||[]).length?` · <span class="rm">${d.data_gaps.length} data gap(s): ${esc(d.data_gaps.join("; "))}</span>`:""}</div>
  <div class="flt"><select id="r-t">${opts(RTYPES,s.t,"All types")}</select><input id="r-q" placeholder="Filter by id or name" value="${esc(s.q)}">${Object.entries(d.counts||{}).map(([k,v])=>`<span class="tagc">${esc(RTYPES[k]||k)} ${v}</span>`).join("")}</div>`+
  (items.length?`<div class="tblw"><table class="tbl"><tr><th>Type</th><th>ID</th><th>Name</th><th>Open incidents</th><th>Highest change severity</th></tr>${items.map(i=>`<tr data-id="${esc(i.type+"|"+i.id)}"><td>${esc(RTYPES[i.type]||i.type)}</td><td class="mono small">${esc(i.id)}</td><td>${esc(i.name||"–")}</td><td>${i.open_incidents}</td><td>${i.highest_change_severity?sevB(i.highest_change_severity):"–"}</td></tr>`).join("")}</table></div>`:empty("No resources match."));
  $("#r-t").onchange=e=>{s.t=e.target.value;render("resources")};$("#r-q").oninput=e=>{s.q=e.target.value;clearTimeout(PG._t);PG._t=setTimeout(()=>render("resources"),300)};
  b.querySelectorAll("tr[data-id]").forEach(r=>r.onclick=()=>{const[t,...i]=r.dataset.id.split("|");C.openResource(t,i.join("|"))})}catch(e){b.innerHTML=errB(e)}};

PG.remediation=async()=>{const b=sec("remediation","Remediation","");
  try{const acts=await api("/remediations"),need=ST.incs.filter(i=>AD.isActive(i.status)&&(ST.det[i.incident_id]?(ST.det[i.incident_id].fix||[]).some(f=>f.automatic):false));
  b.innerHTML=`<div class="k">Incidents with an automatic fix</div>${need.length?`<div class="tblw"><table class="tbl"><tr><th>Severity</th><th>Incident</th><th></th></tr>${need.map(i=>`<tr><td>${sevB(i.severity)}</td><td>${esc(i.title)}<div class="mono small mut">${esc(i.incident_id)}</div></td><td><button data-pv="${esc(i.incident_id)}">Preview</button> <button class="p" data-ap="${esc(i.incident_id)}">Approve…</button></td></tr>`).join("")}</table></div>`:empty("No active incident has an automatic fix.")}
  <div class="k">History</div>${acts.length?`<div class="tblw"><table class="tbl"><tr><th>#</th><th>Incident</th><th>Action</th><th>Status</th><th>By</th><th>Created</th><th></th></tr>${acts.map(a=>`<tr><td>${a.id}</td><td class="mono small">${esc(a.incident_id)}</td><td class="mono small">${esc(a.action)}</td><td>${esc(a.status)}${a.error?`<div class="rm small">${esc(a.error)}</div>`:""}</td><td>${esc(a.requested_by)}</td><td class="mono small">${esc(fmt(a.created_at))}</td><td>${a.status==="done"?`<button data-rb="${a.id}">Rollback</button>`:""}</td></tr>`).join("")}</table></div>`:empty("No remediation actions yet.")}`;
  b.querySelectorAll("[data-pv]").forEach(x=>x.onclick=()=>window.previewFix(x.dataset.pv));b.querySelectorAll("[data-ap]").forEach(x=>x.onclick=()=>window.approveFlow(x.dataset.ap));
  b.querySelectorAll("[data-rb]").forEach(x=>x.onclick=()=>{if(confirm("Roll back action #"+x.dataset.rb+"? This re-applies the stored previous state."))C.doOp("Rollback",()=>api("/remediations/"+x.dataset.rb+"/rollback",{method:"POST"}),r=>"rollback: "+r.status)})}catch(e){b.innerHTML=errB(e)}};

/* ---------- router ---------- */
let cur="overview";const NAMES=["overview","incidents","changes","paths","resources","remediation"];
function render(n){if(PG[n])return PG[n]()}
function vis(n){$("#pg-overview").hidden=n!=="overview";document.querySelectorAll("#pages>section").forEach(s=>s.hidden=s.dataset.page!==n)}
function go(n){if(!NAMES.includes(n))n="overview";cur=n;vis(n);
  document.querySelectorAll("#nav button").forEach(b=>b.classList.toggle("p",b.dataset.pg===n));
  if(location.hash!=="#/"+n)history.replaceState(null,"","#/"+n);
  if(n!=="overview"){const r=render(n);vis(n);if(r&&r.then)r.then(()=>vis(cur))}}
$("#nav").addEventListener("click",e=>{const b=e.target.closest("button");if(b)go(b.dataset.pg)});
window.addEventListener("hashchange",()=>go(location.hash.replace(/^#\//,"")));
document.addEventListener("cci:refresh",()=>{if(cur!=="overview"&&!typing()&&!md.open&&!["changes","resources"].includes(cur))render(cur)});
window.go=go;C.go=go;document.addEventListener("DOMContentLoaded",()=>go(location.hash.replace(/^#\//,"")||"overview"));
})();
