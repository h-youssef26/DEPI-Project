/* ===== Guide cloud: explains the platform on first open, explains the pipeline while a real operation runs, and explains anything you hover or click.
   Read-only: it never changes the engine, the data or the results. It only reads the page and what the engine already shows. ===== */
(()=>{"use strict";
const $=s=>document.querySelector(s),LS={get:k=>{try{return localStorage.getItem(k)}catch(e){return null}},set:(k,v)=>{try{localStorage.setItem(k,v)}catch(e){}}};
let lang="ar",on=LS.get("gd_on")!=="0",pin=0,tour=-1,hoverT=0,lastEl=null,nar=null,narHide=0;
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const L=o=>o.ar||o.en;

/* ---------- texts: [title, what it is, optional example/tip] ---------- */
const T={
 thr:{ar:["مستوى التهديد","ده ملخص حالة الحساب كله: SECURE يعني مفيش incident مفتوح، وكل ما الخطورة تزيد بيتحرك لـ GUARDED ثم ELEVATED ثم HIGH ثم SEVERE. بيتحسب من الـ incidents المفتوحة بس."],
  en:["Threat level","A one-word summary of the whole account. SECURE means nothing is open; it rises through GUARDED, ELEVATED, HIGH and SEVERE as open incidents add risk."]},
 mode:{ar:["مصدر البيانات ووضع الإصلاح","SOURCE بيقولك الـ snapshots جاية منين (aws = الحساب الحقيقي). FIX هو وضع الإصلاح: dry_run يعني الموافقة بتتسجل بس ومفيش حاجة بتتغيّر في AWS، و boto3 يعني الإصلاح بيتطبّق فعلاً على الموارد الحقيقية."],en:["Data source and fix mode","SOURCE says where snapshots come from (aws = the real account). FIX is the remediation mode: dry_run records the approval only and changes nothing in AWS; boto3 applies the fix to real resources."]},
 aws:{ar:["Collect Changes","بيجمّع التغييرات: بياخد الأحداث اللي اتجمعت، وبيقرأ حساب AWS (قراءة فقط) ويقارنه بآخر snapshot، وأي تغيير بيتحلّل وبيظهر في الصفحات. مفيش أي تعديل على AWS."],en:["Collect Changes","Collects changes: ingests events already collected, reads the AWS account (read-only) and compares it with the previous snapshot; every change is analysed and shown in the pages. Nothing in AWS is modified."]},
 set:{ar:["الإعدادات","الصوت، الـ Ambient، الـ Matrix، والثيم."],en:["Settings","Sound, ambient, matrix background and theme."]},
 snd:{ar:["الصوت","يفتح أو يقفل كل الأصوات."],en:["Sound","Turns every sound on or off."]},
 spk:{ar:["حزمة الأصوات","بتختار شكل أصوات التنبيهات والـ pipeline وتسمع معاينة لكل واحدة."],en:["Sound pack","Choose the sound style for alerts and pipeline stages, with a preview."]},
 amb:{ar:["Ambient","صوت خلفية هادي (مراقبة). اختياري."],en:["Ambient","A quiet background hum. Optional."]},
 mx:{ar:["Matrix","خلفية حروف متحركة للزينة بس. اقفلها لو بتتعبك."],en:["Matrix","A decorative falling-characters background. Turn it off if it distracts you."]},
 th:{ar:["الثيم","بيبدّل لون التمييز بين 3 ثيمات."],en:["Theme","Cycles the accent colour between 3 themes."]},
 vol:{ar:["مستوى الصوت","بيتحكم في صوت المنصة كلها."],en:["Volume","Controls the loudness of everything."]},
 k0:{ar:["Current risk","درجة الخطورة الإجمالية من 0 لـ 100، محسوبة من الـ incidents المفتوحة. كل incident بيزوّد الدرجة حسب خطورته، ولما تتصلّح بترجع تنزل."],en:["Current risk","Overall risk 0–100 built from open incidents. Each one adds risk by severity, and the score drops when they are fixed."]},
 k1:{ar:["Open incidents","عدد الـ incidents اللي لسه ما اتصلّحتش. Incident = تغيير في الحساب المنصة شافته خطر."],en:["Open incidents","How many incidents are still unresolved. An incident is a change in the account the platform judged risky."]},
 k2:{ar:["Attack paths","عدد الطرق اللي مهاجم يقدر يمشيها من الإنترنت لحد بيانات مهمة، بناءً على الإعدادات الحالية. لما تقفل ثغرة، المسار بيختفي."],en:["Attack paths","How many routes an attacker could take from the Internet to something valuable, given the current settings. Fix a hole and the path disappears."]},
 k3:{ar:["Changes analysed","عدد التغييرات اللي المنصة حلّلتها (كل Run = تغيير واحد)."],en:["Changes analysed","How many changes the platform has examined (each Run is one change)."]},
 k4:{ar:["Open findings","عدد المشاكل اللي لسه موجودة في الإعدادات نفسها (مش عدد الأحداث)."],en:["Open findings","How many problems still exist in the configuration itself (not the number of events)."]},
 k5:{ar:["False positives","عدد الـ incidents اللي اتعلّمت إنها إنذار كاذب بعد المراجعة."],en:["False positives","Incidents that were reviewed and marked as false positives."]},
 stage:[
  {ar:["1 · CloudTrail","سجل AWS لكل عملية: مين عمل إيه ومتى. ده مصدر كل حاجة."],en:["1 · CloudTrail","AWS's log of every action: who did what and when. The source of everything."]},
  {ar:["2 · EventBridge","بيلقط الأحداث الخطرة بس من السجل ويمرّرها، فمنغرقش في ضوضاء."],en:["2 · EventBridge","Picks only the risky events out of the log so we are not buried in noise."]},
  {ar:["3 · SQS","طابور بيحفظ الأحداث لحد ما نعالجها، فمفيش حدث بيضيع."],en:["3 · SQS","A queue that holds events until they are processed, so none is lost."]},
  {ar:["4 · Config snapshot","صورة لحالة الحساب قبل وبعد التغيير، عشان نقارن."],en:["4 · Config snapshot","A picture of the account before and after the change, so we can compare."]},
  {ar:["5 · Detection","قواعد ثابتة بتقرر: هل التغيير ده خطر؟ ومن أي نوع؟ (نفس الدخل = نفس النتيجة دايماً)."],en:["5 · Detection","Fixed rules decide whether the change is dangerous and of what kind. Same input, same answer, always."]},
  {ar:["6 · Attack paths","بيرسم الطرق من الإنترنت للبيانات الحساسة بعد التغيير."],en:["6 · Attack paths","Draws the routes from the Internet to sensitive data after the change."]},
  {ar:["7 · Change intel","بيقارن المسارات قبل وبعد: إيه اللي اتفتح جديد، وإيه اللي زادت خطورته، ويحسب الدرجة."],en:["7 · Change intel","Compares paths before and after: what is new, what got worse, and the score."]},
  {ar:["8 · Incident","بيحفظ الحالة كـ incident (أو يسيبها INFO لو التغيير بريء) وتظهر على اليمين."],en:["8 · Incident","Saves the result as an incident (or INFO if harmless) and shows it on the right."]}],
 only:{ar:["Attack paths only","بيخفّي كل حاجة ما عدا المسارات الخطرة، عشان تركّز."],en:["Attack paths only","Fades everything except the dangerous routes so you can focus."]},
 pl:{ar:["Play attack","بيحرّك الهجوم خطوة بخطوة على الجراف: من نقطة البداية، عبر كل مورد، لحد الهدف النهائي. الحركة تمثيل للمسار المحسوب فعلاً، مش بيانات مختلقة."],en:["Play attack","Animates the attack step by step: origin, each resource, then the final target. The motion replays the path the platform actually computed."]},
 rl:{ar:["Reset layout","بيرجّع أماكن العقد لوضعها الأصلي بعد ما تسحبها."],en:["Reset layout","Puts the nodes back where they started after you dragged them."]},
 gs:{blue:{ar:["Signal","حارات تيليمتري من الشمال لليمين. أي حارة فيها أصل مهاجَم بتنوّر أحمر."],en:["Signal","Telemetry lanes run left to right. A lane holding a hostile asset turns red."]},min:{ar:["Hex","خريطة أسطح الهجوم: كل أصل خلية سداسية، والمهاجَم بياخد أقواس استهداف حمرا."],en:["Hex","Attack-surface map: every asset is a hex cell, hostile ones get red target brackets."]},radar:{ar:["Radar","الرادار بيلف ويعمل ping لكل أصل بيعدّي عليه، والتهديدات بتتجمّع ناحية قلب الشبكة."],en:["Radar","The sweep pings every asset it crosses; threats converge on the core."]},zones:{ar:["Funnel","قمع بيضيق من الـ Internet لحد الأصول الحساسة. كل طبقة بتعرض عدد المهاجَم فيها."],en:["Funnel","A funnel from the Internet down to the crown jewels; each tier shows how many assets are hostile."]}},
 imp:{ar:["Send to pipeline","بياخد الـ CloudTrail JSON اللي لصقته ويمرّره على نفس الـ 8 مراحل. لو الحدث مش من اللاب هيقولك."],en:["Send to pipeline","Runs the pasted CloudTrail JSON through the same 8 stages. If the event does not match the lab it tells you."]},
 ct:{ar:["مربع الحدث","الصق هنا حدث CloudTrail/EventBridge خام (JSON) وبعدين Send to pipeline. الحدث بيعدّي على نفس الـ pipeline الحقيقي في الـ backend."],en:["Event box","Paste a raw CloudTrail/EventBridge event (JSON), then Send to pipeline. It goes through the same real backend pipeline."]},
 dt:{ar:["قسم قابل للفتح","اضغط على العنوان لفتحه أو قفله."],en:["Collapsible section","Click the title to open or close it."]},
 kt:{ar:["مرحلة في MITRE ATT&CK","ده تصنيف عالمي لمراحل الهجوم. المرحلة بتتلوّن لما الـ incident الحالي يستخدمها، والرقم هو عدد الحالات."],en:["MITRE ATT&CK stage","A standard classification of attack stages. It lights up when open incidents use it; the number counts them."]},
 inc:{ar:["Incident","اضغط عليه عشان تشوف التفاصيل على اليمين: إيه اللي اتغيّر، ليه خطر، والمسار على الجراف. اللون على الحافة هو الخطورة."],en:["Incident","Click to see details on the right: what changed, why it is risky, and its path on the graph. The edge colour is the severity."]},
 resp:{Preview:{ar:["Preview fix","بيعرض بالظبط إيه الـ resource والتغيير والصلاحيات والتكلفة وإزاي ترجّعه، من غير ما يغيّر حاجة."],en:["Preview fix","Shows the exact resource, change, permissions, cost and how to revert, without changing anything."]},Approve:{ar:["Approve fix","بتطلب موافقتك صريحة. في dry_run بتتسجل بس. في boto3 بيتطبّق الإصلاح على AWS وبعدين بيتعمل re-scan للتأكد."],en:["Approve fix","Asks for your explicit approval. In dry_run it is only recorded. In boto3 mode the fix is applied to AWS and then re-verified."]},Reanalyze:{ar:["Re-analyze","بياخد snapshot جديد ويتأكد لو المسار اتقفل والإعدادات نضيفة."],en:["Re-analyze","Takes a fresh snapshot and checks whether the path is closed and the configuration is clean."]},Status:{ar:["Set status","بتغيّر حالة الـ incident (مثلاً under review أو false positive) وبتتسجل في الـ timeline."],en:["Set status","Changes the incident status (for example under review or false positive); it is recorded in the timeline."]}},
 state:{OPEN:{ar:["Open","اتكشف وبينتظر مراجعة."],en:["Open","Detected, waiting for review."]},"UNDER REVIEW":{ar:["Under review","حد بيراجعه دلوقتي."],en:["Under review","Someone is reviewing it."]},"IN PROGRESS":{ar:["In progress","الإصلاح شغال."],en:["In progress","The fix is being worked on."]},RESOLVED:{ar:["Resolved","الفحص الجديد أثبت إن المسار اتقفل والإعدادات نضيفة."],en:["Resolved","A re-scan proved the path is closed and the configuration is clean."]}},
 node:{internet:{ar:"مصدر غير موثوق: أي حد على الإنترنت. المهاجم بيبدأ من هنا.",en:"Untrusted source: anyone on the Internet. Attacks start here."},root:{ar:"حساب الـ root: أقوى هوية في AWS. دخوله من غير MFA خطر كبير.",en:"The root user: AWS's most powerful identity. Logging in without MFA is a major risk."},account:{ar:"إعدادات الحساب نفسه (مثل CloudTrail وMFA). هدف مهم لأنه بيتحكم في كل حاجة.",en:"The account-level controls (CloudTrail, MFA…). A valuable target because it controls everything."},ec2:{ar:"سيرفر (EC2). بيتحكم فيه Security Group في الشبكة وبياخد صلاحياته من Role.",en:"A server (EC2). A security group guards its network and a role gives it permissions."},role:{ar:"IAM Role: صلاحيات بياخدها السيرفر. لو صلاحياتها واسعة، أي حد يسيطر على السيرفر يورثها.",en:"An IAM role: permissions a server assumes. If it is too broad, whoever controls the server inherits it."},rds:{ar:"قاعدة بيانات (RDS). مورد حساس لأنه بيخزّن بيانات.",en:"A database (RDS). Sensitive because it stores data."},s3:{ar:"S3 bucket: تخزين ملفات. لو بقى عام أو من غير تشفير، البيانات ممكن تتسرّب.",en:"An S3 bucket: file storage. If public or unencrypted, data can leak."},trail:{ar:"CloudTrail: السجل اللي المنصة بتقرأ منه. لو اتقفل، بنفقد الرؤية.",en:"CloudTrail: the log this platform reads. If it is switched off we lose visibility."}},
  _:0
};
T.tourT=[
 {a:null,t:"أهلاً! أنا Cloudy ☁",p:["أنا السحابة اللي هتمشي معاك هنا. المنصة دي بتراقب أي تغيير في حساب AWS، وتكشف لو التغيير فتح لمهاجم طريق من الـ Internet لحد الـ data بتاعتك، وتقترح الـ fix، وبعدين تعمل re-scan تتأكد إنه اتنفّذ فعلاً.","هلف بيك جولة قصيرة (دقيقة)، أو تخطّى وأنا هشرحلك أي حاجة تدوس عليها."]},
 {a:"#S",t:"1 · آخر التغييرات",p:["دي آخر التغييرات اللي اكتشفها الـ collector أو الـ snapshot diff في حسابك الحقيقي. دوس على أي تغيير تشوف تفاصيله والتقييم بتاعه."]},
 {a:".strip",t:"2 · الـ Pipeline",p:["التغيير بيعدّي على 8 مراحل من الـ CloudTrail لحد الـ Incident. المرحلة اللي شغالة بتنوّر."]},
 {a:"#svg",t:"3 · الـ Security Graph",p:["دي الخريطة: الـ Internet على الشمال والـ data على اليمين. الخط الأحمر هو الـ attack path. تقدر تسحب أي node، وحط الماوس عليه وأنا أقولك ده إيه."]},
 {a:"section[style*='grid-area:r']",t:"4 · الـ Incidents",p:["هنا النتيجة: الـ severity والسبب وإيه اللي اتغيّر والمسار. بعدها Approve ← Remediate & verify."]},
 {a:".kpis",t:"5 · الأرقام",p:["الـ Risk الكلي، عدد الـ incidents، الـ attack paths، والتغييرات. بتتحدّث تلقائياً من الـ backend."]},
 {a:"#aws",t:"6 · تجميع التغييرات",p:["Collect Changes بيقارن حساب AWS (قراءة فقط) بآخر snapshot ويحدّث التغييرات والـ Graph والـ attack paths."]},
 {a:null,t:"خلصنا 👌",p:["دلوقتي دوس على أي حاجة أو وقّف الماوس عليها وأنا أشرحها. دوس عليا أنا في أي وقت للجولة، أو دوس مرتين عشان أنام."]}
];
/* ---------- the cloud character ---------- */
const reduce=matchMedia("(prefers-reduced-motion: reduce)").matches,mobile=()=>innerWidth<=600;
const ring=document.createElement("div");ring.id="gd-ring";
const cloud=document.createElement("div");cloud.id="cloud";
cloud.innerHTML=`<div class="wrap" role="button" aria-label="Cloudy – cloud guide"><svg viewBox="0 0 120 84" aria-hidden="true"><defs><linearGradient id="cg" gradientUnits="userSpaceOnUse" x1="0" y1="12" x2="0" y2="78"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#a9cdee"/></linearGradient><linearGradient id="cw" gradientUnits="userSpaceOnUse" x1="0" y1="12" x2="0" y2="78"><stop offset="0" stop-color="#dfe3ec"/><stop offset="1" stop-color="#8d99b1"/></linearGradient></defs>
<g class="body"><circle cx="34" cy="54" r="20"/><circle cx="58" cy="38" r="26"/><circle cx="86" cy="52" r="22"/><rect x="24" y="52" width="74" height="24" rx="12"/></g>
<ellipse class="blush" cx="40" cy="64" rx="5" ry="3"/><ellipse class="blush" cx="80" cy="64" rx="5" ry="3"/>
<g class="pup"><ellipse class="eye" cx="49" cy="54" rx="5.5" ry="7"/><circle class="hl" cx="51" cy="51" r="2"/></g><g class="pup"><ellipse class="eye" cx="71" cy="54" rx="5.5" ry="7"/><circle class="hl" cx="73" cy="51" r="2"/></g>
<path class="brow" d="M41 43 L54 47 M79 43 L66 47" stroke="#1b2740" stroke-width="2.4" stroke-linecap="round" fill="none"/>
<path class="mouth smile" d="M54 64 Q60 70 66 64"/><path class="mouth frown" d="M54 69 Q60 63 66 69"/><ellipse class="mo" cx="60" cy="66" rx="5" ry="4.5"/>
<path class="spark" d="M104 12l2.5 6 6 2.5-6 2.5-2.5 6-2.5-6-6-2.5 6-2.5z"/><path class="spark" d="M16 24l1.6 4 4 1.6-4 1.6-1.6 4-1.6-4-4-1.6 4-1.6z"/>
<text class="zz" x="92" y="22">z</text><text class="zz" x="102" y="12">Z</text></svg></div>`;
const box=document.createElement("div");box.id="gd";box.setAttribute("role","status");box.setAttribute("aria-live","polite");
cloud.appendChild(box);document.body.append(ring,cloud);
let hov=0,homeT=0,showT=0,typeT=0,talkT=0,moveT=0;
const setMood=m=>{["worry","happy","sleep"].forEach(c=>cloud.classList.remove(c));if(m)cloud.classList.add(m)};
const paint=()=>{document.documentElement.classList.toggle("gd-on",on);cloud.classList.toggle("sleep",!on)};
function moveTo(x,y,quick){
  if(mobile()){cloud.classList.add("m");cloud.style.transform="";return 0}
  cloud.classList.remove("m");
  x=Math.min(Math.max(8,x),innerWidth-104);y=Math.min(Math.max(8,y),innerHeight-80);
  const p=cloud._p;cloud._p={x,y};if(p&&Math.abs(p.x-x)<3&&Math.abs(p.y-y)<3)return 0;
  cloud.classList.remove("land");cloud.classList.add("fly");cloud.style.transform=`translate(${x}px,${y}px)`;
  clearTimeout(moveT);moveT=setTimeout(()=>{cloud.classList.remove("fly");cloud.classList.add("land")},reduce?0:(quick?450:900));return reduce?0:(quick?400:850);
}
function home(){moveTo(14,innerHeight-88)}
function spot(el){
  const r=el.getBoundingClientRect(),vw=innerWidth,vh=innerHeight;
  if(r.height>vh*.55&&r.width<vw*.5){const right=r.right+10+96<=vw-8;return{x:right?r.right+10:r.left-106,y:Math.max(70,r.top+Math.min(40,r.height/3))}}
  if(r.height>vh*.55||(r.width>vw*.7&&r.height>vh*.3))return{x:r.left+24,y:Math.min(r.bottom,vh)-96};
  let y=r.bottom+10;if(y+72>vh-8)y=r.top-82;if(y<8)y=vh-92;
  return{x:r.left+Math.min(r.width,200)/2-48,y};
}
function sideBubble(){
  if(mobile())return;const p=cloud._p||{x:14,y:innerHeight-88},h=box.offsetHeight,w=Math.min(310,innerWidth-150);
  const right=p.x+104+w<=innerWidth-8,down=p.y-6+h<=innerHeight-8;
  box.classList.toggle("r",right);box.classList.toggle("l",!right);box.classList.toggle("t",down);box.classList.toggle("b",!down);
}
function hide(){
  box.classList.remove("on");ring.classList.remove("on");pin=0;clearInterval(typeT);clearTimeout(showT);stopSay();setMood(on?"":"sleep");
  clearTimeout(homeT);homeT=setTimeout(()=>{if(tour<0&&(!nar||nar.done)&&!box.classList.contains("on"))home()},3500);
}
function ringOn(el,soft){if(!el){ring.classList.remove("on");return}const r=el.getBoundingClientRect(),p=6;ring.style.left=r.left-p+"px";ring.style.top=r.top-p+"px";ring.style.width=r.width+2*p+"px";ring.style.height=r.height+2*p+"px";ring.classList.add("on")}
function render(o){
  box.innerHTML=`<button class="x" type="button" aria-label="close">✕</button><h4>${esc(o.t)}${o.tag?`<i>${esc(o.tag)}</i>`:""}</h4>${(o.p||[]).map(x=>`<p>${x}</p>`).join("")}${o.html||""}${o.ex?`<p class="tip">${o.ex}</p>`:""}${o.bt||""}`;
  box.querySelector(".x").onclick=()=>{if(tour>=0)endTour();else{nar=null;hide()}};
}
const KEEP=[];let arV=null,enV=null,blocked=false,sayTk=0,netOK=true,NETA=[],keepT=null,sayN=0;
/* voice choice: any Egyptian Arabic voice first (male preferred, e.g. Microsoft Shakir), then any male Arabic voice, then any Arabic voice */
const FEM=/salma|hoda|huda|laila|layla|leila|zariyah|maryam|mariam|amira|amina|noura|nora|sana|hala|fatima|aisha|zira|female|woman/i,MALEV=/shakir|hamed|naayf|naif|majed|maged|tarik|tariq|ahmed|mohamed|mohammed|youssef|omar|khalid|fahad|hassan|\bmale\b/i;
const isMale=v=>!FEM.test(v.name)&&MALEV.test(v.name);
const vScore=v=>(/^ar[-_]EG/i.test(v.lang)?200:/^ar/i.test(v.lang)?10:0)+(isMale(v)?50:0)-(FEM.test(v.name)?40:0)+(/natural|neural|online/i.test(v.name)?8:0)+(v.localService?1:0);
const isEG=v=>/^ar[-_]EG/i.test(v.lang);
const pickV=()=>{const vs=speechSynthesis.getVoices(),sv=LS.get("gd_voice"),ar=vs.filter(v=>/^ar/i.test(v.lang)).sort((x,y)=>vScore(y)-vScore(x));const pick=sv&&sv!=="__net"&&vs.find(v=>v.name===sv),eg=ar.find(isEG);arV=eg?(pick&&isEG(pick)?pick:eg):(pick||ar[0]||null);enV=vs.find(v=>/^en-US/i.test(v.lang))||vs.find(v=>/^en/i.test(v.lang))||null};
if(window.speechSynthesis){try{pickV();speechSynthesis.onvoiceschanged=pickV}catch(e){}}
const capOn=()=>LS.get("gd_cc")==="1";
const useNet=()=>netOK&&!(arV&&isEG(arV))&&(LS.get("gd_voice")==="__net"||((!LS.get("gd_voice")||LS.get("gd_voice")==="__piper")&&!arV));
const canSpeak=()=>!!((PIPER.st==="ready"&&usePiper())||netOK&&useNet()||(window.speechSynthesis&&arV&&!blocked));
function stopSay(){sayTk++;clearInterval(keepT);try{window.speechSynthesis&&speechSynthesis.cancel()}catch(e){}NETA.forEach(a=>{try{a.onended=a.onerror=a.onplaying=null;a.pause()}catch(e){}});NETA=[];cloud.classList.remove("talk")}
function capShow(){blocked=true;netOK=false;cloud.classList.remove("talk");box.classList.remove("ctl");sideBubble();box.classList.add("on")}
function plain(o){const d=document.createElement("div");d.innerHTML=`<h4>${esc(o.t||"")}</h4>${(o.p||[]).map(x=>`<p>${x}</p>`).join("")}${(o.html||"").replace(/<ul class="st">[\s\S]*?<\/ul>/,"")}${o.ex?`<p>${o.ex}</p>`:""}`;return[...d.children].map(c=>c.textContent.replace(/\s+/g," ").trim()).filter(Boolean).join(". ")}
const LAT=/([A-Za-z][A-Za-z0-9\-_.\/&+]*(?:\s+[A-Za-z][A-Za-z0-9\-_.\/&+]*)*)/;
/* spoken layer only (the popup text is untouched): Latin terms become Arabic-sounding words so the voice never switches language mid-sentence,
   and a light Egyptian touch is added every few lines */
const TR=[[/MITRE ATT&CK/gi,"ميتر أتاك"],[/Security Graph/gi,"سيكيورتي جراف"],[/Security Group/gi,"سيكيورتي جروب"],[/CloudTrail/gi,"كلاود تريل"],[/Cloudy/gi,"كلاودي"],[/re-?scan/gi,"ري سكان"],[/dry-?run/gi,"دراي ران"],[/Internet/gi,"إنترنت"],[/\bAWS\b/g,"إيه دبليو إس"],[/\bIAM\b/g,"آي إيه إم"],[/\bS3\b/g,"إس ثري"],[/\bEC2\b/g,"إي سي تو"],[/\bRDS\b/g,"آر دي إس"],[/\bMFA\b/g,"إم إف إيه"],[/\bSSH\b/g,"إس إس إتش"],[/\bbucket\b/gi,"باكت"],[/\bpublic\b/gi,"بابلك"],[/\bfix\b/gi,"فيكس"],[/\bscan\b/gi,"سكان"],[/\bdata\b/gi,"داتا"],[/\broot\b/gi,"روت"],[/\brole\b/gi,"رول"],[/\bRun\b/g,"ران"],[/\bPlay\b/gi,"بلاي"],[/\bgraph\b/gi,"جراف"],[/\battack\b/gi,"أتاك"],[/\bpath\b/gi,"باث"],[/\brisk\b/gi,"ريسك"],[/\bincident\b/gi,"إنسيدنت"],[/\bapprove\b/gi,"أبروف"],[/\bremediate\b/gi,"ريميديات"],[/\bverified\b/gi,"فيريفايد"],[/\bCRITICAL\b/g,"كريتيكال"],[/\bHIGH\b/g,"هاي"],[/\bMEDIUM\b/g,"ميديم"],[/\bRadar\b/g,"رادار"],[/\bHex\b/g,"هيكس"],[/\bSignal\b/g,"سيجنال"],[/\bFunnel\b/g,"فانل"]];
const OPEN=["بص يا باشا، ","طيب اسمع، ","ماشي يا معلّم، ","يلا بينا، ","أهو، "],CLOSE=[" وبسيطة كده!"," ولا يهمك!"," سهلة يا صاحبي!"];
function lite(t){let s=String(t);TR.forEach(([r,w])=>{s=s.replace(r,w)});sayN++;
  if(s.length>60&&sayN%3===1)s=OPEN[((sayN-1)/3|0)%OPEN.length]+s;else if(s.length>110&&sayN%3===0)s+=CLOSE[(sayN/3|0)%CLOSE.length];return s}
/* ---------- Piper neural TTS (runs in the browser, free, no API key) ----------
   Library: @diffusionstudio/vits-web (ONNX Runtime + Piper voices). Models download once (~60MB each) and are cached by the browser (OPFS).
   While they download, the older voices speak. Any failure falls back to the older voices automatically. */
const PIPER={url:"https://cdn.jsdelivr.net/npm/@diffusionstudio/vits-web@1.0.3/dist/vits-web.js",ar:"ar_JO-kareem-medium",en:"en_US-ryan-medium",rate:1.04,lib:null,st:"idle",tk:0};
const usePiper=()=>PIPER.st!=="failed"&&["","__piper"].includes(LS.get("gd_voice")||"");
async function piperLoad(){
  if(PIPER.st!=="idle")return;PIPER.st="loading";
  try{
    try{toast("بحمّل الصوت الطبيعي (مرة واحدة بس)...")}catch(e){}
    PIPER.lib=await import(PIPER.url);
    for(const v of [PIPER.ar,PIPER.en])await PIPER.lib.download(v,()=>{});
    PIPER.st="ready";try{toast("الصوت الطبيعي جاهز ✔")}catch(e){}
  }catch(e){PIPER.st="failed";console.warn("Piper unavailable, using fallback voices:",e)}
}
function piperParts(txt){
  const out=[];String(txt).replace(/[\u{1F000}-\u{1FFFF}☀-➿←-⇿]/gu," ").split(LAT).forEach(p=>{
    if(!p||!/[A-Za-z؀-ۿ0-9]/.test(p))return;const l=/^[A-Za-z]/.test(p.trim())?"en":"ar",last=out[out.length-1];
    if(last&&last.l===l)last.t+=" "+p.trim();else out.push({l,t:p.trim()})});
  return out.flatMap(o=>{const r=[];let t=o.t;while(t){let c=t.slice(0,220);if(t.length>220){const k=Math.max(c.lastIndexOf(". "),c.lastIndexOf("، "),c.lastIndexOf(" "));if(k>60)c=c.slice(0,k+1)}r.push({l:o.l,t:c.trim()});t=t.slice(c.length).trim()}return r});
}
function sayPiper(txt,tk,fail){
  const ps=piperParts(txt);if(!ps.length)return;
  const gen=p=>PIPER.lib.predict({text:p.t,voiceId:p.l==="ar"?PIPER.ar:PIPER.en});
  let i=0,next=gen(ps[0]),cur=null;
  const step=async()=>{
    if(tk!==sayTk)return;if(i>=ps.length){cloud.classList.remove("talk");return}
    try{
      const wav=await next;if(tk!==sayTk)return;const n=++i;if(n<ps.length)next=gen(ps[n]);
      const a=new Audio(URL.createObjectURL(wav));cur=a;NETA=[a];
      try{a.preservesPitch=true;a.mozPreservesPitch=true;a.webkitPreservesPitch=true;a.playbackRate=PIPER.rate}catch(e){}
      a.onplaying=()=>{if(tk===sayTk)cloud.classList.add("talk")};
      a.onended=()=>{URL.revokeObjectURL(a.src);step()};a.onerror=()=>{if(i===1)fail();else step()};
      await a.play();
    }catch(e){if(tk===sayTk){if(i<=1){PIPER.st="failed";fail()}else step()}}
  };
  step();
}
function say(txt){
  stopSay();if(!txt)return;const tk=sayTk;try{window.speechSynthesis&&pickV()}catch(e){}const sp=lite(txt);
  const old=()=>{if(useNet())sayNet(sp,tk,()=>{if(window.speechSynthesis&&arV)sayLocal(sp,tk);else capShow()});else if(window.speechSynthesis&&arV)sayLocal(sp,tk);else capShow()};
  if(usePiper()){if(PIPER.st==="ready")return sayPiper(txt,tk,old);piperLoad()}
  if(useNet())sayNet(sp,tk,()=>{if(window.speechSynthesis&&arV)sayLocal(sp,tk);else capShow()});else if(window.speechSynthesis&&arV)sayLocal(sp,tk);else capShow();
}
function chunks(txt){const out=[];txt.split(LAT).filter(x=>x&&/[A-Za-z\u0600-\u06FF0-9]/.test(x)).forEach(p=>{const l=/^[A-Za-z]/.test(p)?"en":"ar";let r=p.trim();while(r){let c=r.slice(0,160);if(r.length>160){const k=c.lastIndexOf(" ");if(k>50)c=c.slice(0,k)}out.push({t:c,l});r=r.slice(c.length).trim()}});return out}
function sayNet(txt,tk,fail){
  const cs=chunks(txt);if(!cs.length)return;
  const as=cs.map(c=>{const a=new Audio("https://translate.google.com/translate_tts?ie=UTF-8&client=tw-ob&tl="+c.l+"&q="+encodeURIComponent(c.t));a.preload="auto";try{a.preservesPitch=true;a.mozPreservesPitch=true;a.webkitPreservesPitch=true;a.defaultPlaybackRate=1.2;a.playbackRate=1.2}catch(e){}return a});
  NETA=as;let i=0,ok=false;
  const bad=()=>{if(tk!==sayTk)return;if(!ok&&i<=1){netOK=false;NETA.forEach(a=>{try{a.onended=a.onerror=a.onplaying=null;a.pause()}catch(e){}});fail()}else next()};
  const next=()=>{if(tk!==sayTk)return;if(i>=as.length){cloud.classList.remove("talk");return}
    const a=as[i++];a.onplaying=()=>{ok=true;if(tk===sayTk)cloud.classList.add("talk")};a.onended=next;a.onerror=bad;const p=a.play();if(p&&p.catch)p.catch(bad)};
  next();
}
function sayLocal(txt,tk){
  const ss=txt.replace(/\s+/g," ").match(/[^.!؟?\n]+[.!؟?]*/g)||[txt],parts=[];let cur="";
  ss.forEach(x=>{x=x.trim();if(!x)return;if(cur&&(cur+" "+x).length>180){parts.push(cur);cur=x}else cur=cur?cur+" "+x:x});if(cur)parts.push(cur);
  let left=parts.length,heard=false;
  const fallback=setTimeout(()=>{if(tk===sayTk&&!heard)capShow()},3500);
  setTimeout(()=>{if(tk!==sayTk)return;
    parts.forEach(t=>{const u=new SpeechSynthesisUtterance(t);u.lang=arV.lang;u.voice=arV;u.rate=1.12;u.pitch=1;u.volume=1;
      u.onstart=()=>{if(tk===sayTk){heard=true;clearTimeout(fallback);cloud.classList.add("talk")}};
      u.onend=()=>{if(tk===sayTk&&--left<=0){cloud.classList.remove("talk");clearInterval(keepT)}};
      u.onerror=e=>{if(tk!==sayTk)return;if(e&&e.error==="not-allowed")capShow();else if(--left<=0)cloud.classList.remove("talk")};
      KEEP.push(u);if(KEEP.length>40)KEEP.shift();speechSynthesis.speak(u)});
    try{speechSynthesis.resume()}catch(e){}
    clearInterval(keepT);if(/google/i.test(arV.name))keepT=setInterval(()=>{if(tk!==sayTk||!speechSynthesis.speaking){clearInterval(keepT);return}speechSynthesis.pause();speechSynthesis.resume()},10000)},120);
}
function talkFor(ms){cloud.classList.add("talk");clearTimeout(talkT);talkT=setTimeout(()=>cloud.classList.remove("talk"),ms)}
function typeIn(o){
  clearInterval(typeT);cloud.classList.remove("talk");
  if(o.type===false||reduce){if(o.type===false)talkFor(1100);return}
  const w=document.createTreeWalker(box,NodeFilter.SHOW_TEXT,{acceptNode:n=>(n.parentElement.closest(".bt,.x")||!n.nodeValue.trim())?NodeFilter.FILTER_REJECT:NodeFilter.FILTER_ACCEPT});
  const ns=[];let n;while(n=w.nextNode())ns.push([n,n.nodeValue]);if(!ns.length)return;
  ns.forEach(([t])=>t.nodeValue="");
  const cur=document.createElement("span");cur.className="cur";let i=0,j=0;cloud.classList.add("talk");
  box._finish=()=>{clearInterval(typeT);ns.forEach(([t,s])=>t.nodeValue=s);cur.remove();cloud.classList.remove("talk");box._finish=null};
  typeT=setInterval(()=>{if(i>=ns.length){box._finish();return}const[t,s]=ns[i];j=Math.min(s.length,j+3);t.nodeValue=s.slice(0,j);t.after(cur);if(j>=s.length){i++;j=0}},22);
}
function show(o){
  hov=0;clearTimeout(homeT);clearTimeout(showT);clearInterval(typeT);
  const target=o.at||o.el;let wait=0;
  setMood(on?(o.mood||""):"sleep");
  if(mobile()){moveTo(0,0)}
  else if(target)wait=moveTo(...Object.values(spot(target)),o.quick);
  else if(!o.stay)wait=moveTo(14,innerHeight-88);
  if(wait)box.classList.remove("on");
  if(o.ring&&o.el)ringOn(o.el,o.soft);else ring.classList.remove("on");
  const go=()=>{const sp=on&&canSpeak(),ctl=sp&&!capOn()&&!o.cap;render(o);box.classList.toggle("ctl",ctl);
    if(ctl&&!o.bt)box.classList.remove("on");else{sideBubble();box.classList.add("on")}
    if(sp)say(o.say!==undefined?o.say:plain(o));else typeIn(o)};
  if(wait){render(o);showT=setTimeout(go,wait)}else go();
}

/* ---------- tour ---------- */
function tourStep(i){
  tour=i;const s=T.tourT[i],el=s.a?$(s.a):null,last=i==T.tourT.length-1;
  if(el&&el.scrollIntoView)el.scrollIntoView({block:"center",behavior:"smooth"});
  setTimeout(()=>{if(tour!==i)return;const dots=`<div class="dots">${T.tourT.map((_,k)=>`<span class="${k==i?"on":""}"></span>`).join("")}</div>`;
   const bt=`<div class="bt">${dots}<span class="sp"></span>${i>0?`<button type="button" data-g="prev">السابق</button>`:""}<button type="button" class="p" data-g="next">${last?"تمام":"التالي"}</button>${last?"":`<button type="button" data-g="skip">تخطّي</button>`}</div>`;
   show({t:s.t,p:s.p,el,at:el,ring:!!el,bt,mood:last?"happy":""});},el?320:0);
}
function endTour(){tour=-1;LS.set("gd_seen","1");hide()}
box.addEventListener("click",e=>{
  const b=e.target.closest("[data-g]");
  if(!b){if(box._finish&&!e.target.closest("button"))box._finish();return}
  const g=b.dataset.g;
  if(g=="next"){tour>=T.tourT.length-1?endTour():tourStep(tour+1)}else if(g=="prev")tourStep(tour-1);else if(g=="skip")endTour();
  else if(g=="tour")tourStep(0);else if(g=="sleep")sleep();else if(g=="close")hide();else if(g=="vtest"){const sel=document.getElementById("gd-v");if(sel){LS.set("gd_voice",sel.value);blocked=false;netOK=true;pickV();say("أهلاً يا باشا، أنا Cloudy. لو سامعني يبقى الصوت تمام والدنيا زي الفل!")}}else if(g=="cc"){LS.set("gd_cc",capOn()?"0":"1");b.textContent=capOn()?"النص: شغّال":"النص: مقفول"}
});
/* ---------- explain ---------- */
const idxOf=(el,sel)=>[...document.querySelectorAll(sel)].indexOf(el);
const strip=h=>String(h).replace(/<br\s*\/?>/g," · ").replace(/<[^>]+>/g,"");
function describe(t,click){
  let x;
  if(t.closest(".sc")){
    const row=t.closest(".sc"),name=row.querySelector("b")?.textContent||"",code=row.querySelector(".mono")?.textContent||"";
    return{el:row,t:name,tag:"CHANGE",p:lang=="ar"?["تغيير سجّله النظام فعلاً ("+esc(code)+").","اضغط عليه عشان تشوف التفاصيل والتقييم وإيه اللي اتغيّر بالظبط."]:["A change the platform actually recorded ("+esc(code)+").","Click it to see the details, the assessment and exactly what changed."]};
  }
  const pick=(sel,get)=>{const el=t.closest(sel);return el?get(el):null};
  const mk=(el,v)=>({el,t:v[lang][0],p:[v[lang][1]],ex:v[lang][2]});
  const m=[["#thr","thr"],["#mode","mode"],["#aws","aws"],[".set summary","set"],["#snd","snd"],["#spk","spk"],["#amb","amb"],["#mx","mx"],["#th","th"],[".vol","vol"],["#only","only"],["#pl","pl"],["#rl","rl"],["#imp","imp"],["#ct","ct"],[".dt summary","dt"],[".kt","kt"]];
  for(const[s,k]of m){const el=t.closest(s);if(el){x=mk(el,T[k]);if(k=="kt")x.t=(lang=="ar"?"مرحلة: ":"Stage: ")+(el.textContent||"").replace(/\d+$/,"").trim();return x}}
  let e;
  if(e=t.closest(".kpi")){const i=idxOf(e,".kpi");return mk(e,T["k"+i])}
  if(e=t.closest("#pipe div")){const i=idxOf(e,"#pipe div");return mk(e,T.stage[i])}
  if(e=t.closest("#gs button"))return mk(e,T.gs[e.dataset.s]);
  if(e=t.closest("#R .steps span")){const k=(e.textContent||"").trim().toUpperCase();return T.state[k]?mk(e,T.state[k]):null}
  if(e=t.closest("#R .btns button")){const k=/Preview/.test(e.textContent)?"Preview":/Approve/.test(e.textContent)?"Approve":/Re-analyze/.test(e.textContent)?"Reanalyze":"Status";const v=mk(e,T.resp[k]);if(e.disabled)v.ex=lang=="ar"?"الزرار ده مقفول دلوقتي: بيفتح بعد الخطوة اللي قبله، أو محتاج دور approver.":"This button is locked now: it unlocks after the previous step, or needs the approver role.";return v}
  if(e=t.closest(".inc"))return mk(e,T.inc);
  if(e=t.closest(".n")){
    const raw=e.id.replace(/^n-/,""),k=raw.split("_")[0],name=raw.slice(k.length+1),id=name?k+":"+name:k,desc=T.node[k];
    let st="";try{if(typeof info=="function")st=strip(info(id)).replace(id,"").replace(/^[\s·]+/,"").trim()}catch(_){}
    return{el:e,t:name||k,tag:k.toUpperCase(),p:[desc?desc[lang]:""],ex:st?(lang=="ar"?"الحالة الحالية: ":"Current state: ")+esc(st):""};
  }
  return null;
}
function explain(t,click){
  if(!on||tour>=0)return;
  const d=describe(t,click);if(!d)return;
  if(nar&&!nar.done&&!click)return;                                    // don't interrupt a narration with hover
  if(lastEl===d.el&&box.classList.contains("on")&&!click)return;
  lastEl=d.el;nar=null;clearTimeout(narHide);show({...d,ring:true,soft:true});hov=click?0:1;
  if(click){pin=Date.now();clearTimeout(explain.h);explain.h=setTimeout(()=>{if(!nar&&tour<0)hide()},14000)}
}
document.addEventListener("mouseover",e=>{if(!on||tour>=0||innerWidth<=600)return;clearTimeout(hoverT);const t=e.target;hoverT=setTimeout(()=>explain(t,false),520)},true);
document.addEventListener("mouseout",e=>{clearTimeout(hoverT);if(!pin||Date.now()-pin>1500){const r=e.relatedTarget;if(hov&&(!nar||nar.done)&&tour<0&&!(r&&(r.closest&&r.closest("#gd")))){clearTimeout(mouseout.h);mouseout.h=setTimeout(()=>{if(!pin||Date.now()-pin>1500){if(tour<0&&(!nar||nar.done)){box.classList.remove("on");ring.classList.remove("on");stopSay();lastEl=null}}},260)}}},true);
function mouseout(){}
document.addEventListener("click",e=>{
  if(e.target.closest("#gd,#cloud"))return;const t=e.target;
  setTimeout(()=>explain(t,true),30);
},true);
addEventListener("keydown",e=>{if(e.key=="Escape"&&box.classList.contains("on")){tour>=0?endTour():hide();nar=null}});
addEventListener("scroll",()=>{if(ring.classList.contains("on")&&lastEl&&tour<0)ringOn(lastEl,true)},{passive:true});

/* ---------- narration of a run: follows the real pipeline, then explains the real result ---------- */
function startNarration(row,custom){
  clearTimeout(narHide);clearTimeout(explain.h);ring.classList.remove("on");lastEl=null;
  const name=custom||row.querySelector("b")?.textContent||"",d=row?row.dataset.d||"":"";
  nar={name,d,idx:0,done:false};drawNar();
}
function drawNar(){
  if(!nar||!on)return;const n=nar,names=T.stage;
  const items=names.map((s,i)=>{const c=n.done||i<n.idx-1?"d":i==n.idx-1?"on":"";return`<li class="${c}"><b>${c=="d"?"✓":i+1}</b><span>${esc(L(s)[0].replace(/^\d · /,""))}${c=="on"?`<small dir="${lang=="ar"?"rtl":"ltr"}">${esc(L(s)[1])}</small>`:""}</span></li>`}).join("");
  let res="";
  if(n.done){let s=null;try{s=typeof sel!="undefined"?sel:null}catch(_){}const ps=($("#ps")||{}).textContent||"";
    if(s&&s.det){const bad=s.status!="CLOSED",why=esc(s.det.why||"");n.mood=bad?"worry":"happy";
      res=bad?`<div class="res bad">${lang=="ar"?`المنصة صنّفته <b>${esc(s.det.sev)}</b> (درجة ${s.score}/100). السبب: ${why}. الـ incident #${s.id} ظهر على اليمين، والمسار الأحمر على الجراف.`:`Classified <b>${esc(s.det.sev)}</b> (score ${s.score}/100). Reason: ${why}. Incident #${s.id} is on the right and the route is red on the graph.`}</div><p class="ex">${lang=="ar"?"الخطوة الجاية: افتح الـ incident ← Approve ← Remediate & verify.":"Next: open the incident, Approve, then Remediate & verify."}</p>`
      :`<div class="res">${lang=="ar"?`تغيير بريء: ما اتفتحش إنذار. (${why}). ده المطلوب.`:`Harmless change: no alarm raised (${why}). That is the correct result.`}</div>`}
    else res=`<div class="res">${esc(ps)}</div>`}
  if(!n.done){n.said=n.said||0}
  show({say:n.done?undefined:(n.said++?"":`${n.name}. ${n.d||""}. هعدّيه على 8 مراحل، وأقولك النتيجة.`),at:n.done?($("#R")||$(".strip")):$(".strip"),mood:n.done?n.mood:"",type:n.done,t:n.name,tag:n.done?"خلص":"LIVE",p:n.d&&!n.done?[lang=="ar"?`ده بيحاكي: ${esc(n.d)}`:`Simulates: ${esc(n.d)}`]:[],html:(n.done?`<p class="ex">✓ ${lang=="ar"?"عدّى على المراحل الـ 8":"passed all 8 stages"}</p>`:`<ul class="st">${items}</ul>`)+res,el:null});
}
const pipe=$("#pipe");
if(pipe)new MutationObserver(()=>{if(!nar||nar.done)return;const n=[...pipe.children].filter(c=>c.classList.contains("on")||c.classList.contains("done")).length;if(n!=nar.idx){nar.idx=n;drawNar()}}).observe(pipe,{attributes:true,subtree:true,attributeFilter:["class"]});
const ps=$("#ps");
if(ps)new MutationObserver(()=>{if(!nar||nar.done)return;if(/incident #|INFO/.test(ps.textContent)){nar.done=true;nar.idx=8;setTimeout(()=>{drawNar();narHide=setTimeout(()=>{if(nar&&nar.done){nar=null;hide()}},16000)},250)}}).observe(ps,{childList:true,characterData:true,subtree:true});

/* ---------- the cloud itself: eyes follow the mouse, click = help, double-click = sleep/wake ---------- */
let pr=0;
addEventListener("mousemove",e=>{if(pr||reduce)return;pr=requestAnimationFrame(()=>{pr=0;const r=cloud.getBoundingClientRect(),dx=e.clientX-(r.left+48),dy=e.clientY-(r.top+37),d=Math.hypot(dx,dy)||1,k=Math.min(2.4,d/50);cloud.querySelectorAll(".pup").forEach(p=>p.style.transform=`translate(${dx/d*k}px,${dy/d*k}px)`)})},{passive:true});
function sleep(){on=false;LS.set("gd_on","0");tour=-1;nar=null;hide();paint();setMood("sleep");home()}
function wake(){on=true;LS.set("gd_on","1");paint();setMood("");show({t:"صحيت 😄",p:["تمام، رجعت أشرحلك. دوس على أي حاجة أو اعمل Run لأي سيناريو."],mood:"happy",stay:true,type:true});clearTimeout(homeT);homeT=setTimeout(()=>{if(tour<0&&(!nar||nar.done))hide()},5000)}
function voiceOpts(){try{const cur=LS.get("gd_voice")||"";const vs=speechSynthesis.getVoices().slice().sort((a,b)=>(/^ar/i.test(b.lang)-/^ar/i.test(a.lang))||(vScore(b)-vScore(a)));return `<option value=""${cur===""?" selected":""}>تلقائي: أحسن صوت ذكر مصري</option><option value="__piper"${cur==="__piper"?" selected":""}>Piper (طبيعي، عربي + إنجليزي، أوفلاين بعد أول تحميل)</option><option value="__net"${cur==="__net"?" selected":""}>Google (أونلاين – صوت أنثوي)</option>`+vs.map(v=>`<option value="${esc(v.name)}"${cur===v.name?" selected":""}>${isMale(v)?"♂ ":""}${esc(v.name)} (${esc(v.lang)})</option>`).join("")}catch(e){return`<option value="">تلقائي</option>`}}
function help(){const vo=voiceOpts();show({stay:true,cap:true,mood:"happy",say:"",t:"أنا Cloudy ☁",p:["دوس على أي حاجة أو وقّف الماوس عليها وأنا أشرحها. ولما تعمل Run هحكيلك اللي بيحصل وأقولك النتيجة."],html:vo?`<p class="tip">صوتي: الأصل صوت راجل مصري. لو ما سمعتنيش كويس اختار من القايمة ودوس «جرّب» (أحسن صوت في Edge: Microsoft Shakir Online، وعليه علامة ♂).</p><select id="gd-v" style="width:100%;margin:4px 0;font-size:12px;direction:ltr">${vo}</select>`:`<p class="tip">المتصفح ده مفيهوش أصوات عربي، فهشرح بالنص المكتوب.</p>`,bt:`<div class="bt"><span class="sp"></span><button type="button" class="p" data-g="tour">ابدأ الجولة</button>${vo?`<button type="button" data-g="vtest">🔊 جرّب</button>`:""}<button type="button" data-g="cc">${capOn()?"النص: شغّال":"النص: مقفول"}</button><button type="button" data-g="sleep">نوّمني 💤</button><button type="button" data-g="close">تمام</button></div>`});clearTimeout(homeT);homeT=setTimeout(()=>{if(tour<0&&(!nar||nar.done)&&!(document.activeElement&&document.activeElement.id=="gd-v"))hide()},30000)}
const wrap=cloud.querySelector(".wrap");let clickT=0;
wrap.addEventListener("click",()=>{clearTimeout(clickT);clickT=setTimeout(()=>{if(tour>=0)return;if(!on)wake();else help()},230)});
wrap.addEventListener("dblclick",()=>{clearTimeout(clickT);if(on)sleep();else wake()});
wrap.addEventListener("contextmenu",e=>{e.preventDefault();if(on)sleep();else wake()});
addEventListener("resize",()=>{if(tour<0&&(!nar||nar.done)&&!box.classList.contains("on"))home();else if(mobile())moveTo(0,0)});
document.querySelectorAll("#gs button").forEach(b=>{const n={zones:"Hologram",blue:"Circuit",min:"Constellation"}[b.dataset.s];if(n)b.textContent=n});
// entrance: fly in from the top-right corner
paint();
if(mobile()){cloud.classList.add("m")}else{cloud._p={x:innerWidth,y:-90};cloud.style.transform=`translate(${innerWidth}px,-90px)`;requestAnimationFrame(()=>requestAnimationFrame(()=>home()))}
if(!on)setMood("sleep");
if(!LS.get("gd_seen")&&on){setTimeout(()=>{if(tour<0&&!nar)show({stay:true,mood:"happy",say:"",t:"أهلاً، أنا Cloudy",p:["دوس عشان أتكلم معاك"],bt:`<div class="bt"><button type="button" class="p" data-g="tour">🔊 اسمعني</button><button type="button" data-g="close">بعدين</button></div>`})},1500)}
// move native tooltips into the cloud so there is a single explanation system
const mv=()=>document.querySelectorAll(".sc[title]").forEach(r=>{r.dataset.d=r.getAttribute("title");r.removeAttribute("title")});
mv();new MutationObserver(mv).observe($("#S")||document.body,{childList:true,subtree:true});
})();
