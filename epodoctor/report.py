"""Render a local, self-contained report. Treat all imported fields as text."""

import json


def render(data: dict) -> str:
    # Escape HTML delimiters even inside non-executable script blocks.
    payload = (
        json.dumps(data, ensure_ascii=True, allow_nan=False)
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
    )
    return _PAGE.replace("{{DATA}}", payload)


_PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>ePO Doctor · Investigation report</title>
<style>
:root{
  color-scheme:light;
  --ink:#172533;--sub:#536375;--line:#d5dde3;--wash:#f4f6f8;
  --blue:#1456b4;--tint:#ebf3ff;--red:#b42927;--gold:#8e5300;--green:#136544;
  --mono:"Cascadia Mono",Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
body{margin:0;font:14px/1.48 "Segoe UI",Inter,Arial,sans-serif;color:var(--ink);background:#fff;font-variant-numeric:tabular-nums}
header{border-bottom:1px solid var(--line)}
.mast,main,footer{width:min(1310px,94%);margin:auto}
.mast,nav,.row,.controls,.legend,.scope{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.push{margin-left:auto}
.mast{padding:14px 0}
h1,h2,h3,p{margin:0}
h1{font-size:22px;letter-spacing:-.85px}
h2{font-size:17px;letter-spacing:-.35px}
small,.muted,footer{color:var(--sub);font-size:13px}
.tag,.eyebrow,th{font:600 11px/1.4 var(--mono);text-transform:uppercase;letter-spacing:.55px;color:var(--sub)}
.tag,.eyebrow{display:inline-block}
#kind{padding-left:14px;border-left:1px solid var(--line)}
.scope{gap:18px;padding:19px 0 13px}
#scope{font:13px/1.5 var(--mono);text-wrap:balance}
#state:before,.dot{content:'';display:inline-block;background:currentColor;width:8px;height:8px;margin-right:7px}
#state:before{border-radius:50%}
button,input,select{font:inherit;color:inherit;background:white;border:1px solid #bfc9d1;padding:7px 12px;border-radius:3px}
button,select,summary{cursor:pointer}
button{font-size:13px;font-weight:550}
button:hover,select:hover,input:hover{border-color:var(--blue);color:var(--blue)}
button:disabled{cursor:default}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.good,.pass{color:var(--green)}
.fail,.critical,.error,.high{color:var(--red)}
.warning,.medium,.warn{color:var(--gold)}
.blue,.info,.low{color:var(--blue)}
.mast button{font-size:12px;padding:6px 11px}
nav{gap:28px;border-bottom:1px solid var(--line)}
nav button,.link{border:0;background:none;border-radius:0;padding:0;color:var(--blue)}
nav button{font-size:14px;color:var(--sub);padding:8px 0 10px;border-bottom:2px solid transparent}
nav button[aria-pressed=true]{color:var(--blue);border-color:var(--blue)}
.link:hover{text-decoration:underline}
.space{margin:22px 0 10px}
#view{min-height:48vh}
#view>p.warning{margin-top:14px}
.top{display:grid;grid-template-columns:minmax(0,1fr) 300px;border-bottom:1px solid var(--line)}
.top article{min-width:0;padding:19px 24px 19px 0}
.top article+article{border-left:1px solid var(--line);padding:19px 0 19px 24px}
.chart{display:flex;height:76px;align-items:stretch;gap:1%;margin:10px 0 5px;border-bottom:1px solid var(--line);position:relative}
.chart:before{content:'';position:absolute;top:50%;left:0;right:0;border-top:1px dashed var(--line);z-index:-1}
.column{flex:1;display:flex;align-items:center;flex-direction:column-reverse;min-width:0}
.column div{width:min(90%,40px)}
.column:hover,.column:focus{background:#e8eef5}
.chart .blue,.dot.blue{background:#7694b6}
.chart .warning,.dot.warning{background:#d7942b}
.chart .fail,.dot.fail{background:#c34638}
.axis{display:flex;justify-content:space-between;font:11px/1.5 var(--mono);color:var(--sub)}
.legend{font-size:12px;color:var(--sub);gap:16px}
.hint{display:block;margin-top:4px;font-size:12px}
.check{overflow-wrap:anywhere;min-width:0;padding:6px 0;border-bottom:1px solid var(--line);font-size:13px}
.check:last-child{border-bottom:0}
.work{display:grid;grid-template-columns:290px minmax(0,1fr);border-bottom:1px solid var(--line)}
.queue{padding:23px 0}
.queue h2{margin-bottom:13px}
.queue button{display:block;width:100%;text-align:left;border:0;border-radius:0;background:white;padding:13px 15px 13px 11px;border-left:3px solid transparent;border-top:1px solid var(--line)}
.queue button:last-child{border-bottom:1px solid var(--line)}
.queue button:hover{background:var(--wash)}
.queue button[aria-pressed=true]{background:var(--tint);border-left-color:var(--blue)}
.queue strong{display:block;margin-top:5px;overflow-wrap:anywhere;font-size:14px}
.queue button[aria-pressed=true] strong{color:var(--blue)}
.inspect{border-left:1px solid var(--line);padding:24px 0 24px 30px;overflow-wrap:anywhere}
.inspect h2{font-size:clamp(20px,2vw,25px);line-height:1.26;letter-spacing:-.65px;margin:8px 0 6px}
.inspect p{max-width:85ch}
.inside{margin-top:18px}
.inside .row{margin-bottom:7px}
.logrow{display:grid;grid-template-columns:minmax(170px,30%) minmax(0,1fr);gap:14px;border-top:1px solid var(--line);padding:9px 12px;background:var(--wash)}
.logrow:last-child{border-bottom:1px solid var(--line)}
code,.mono,.logrow{font:12px/1.5 var(--mono)}
.logrow code{color:var(--sub)}
.logrow span{white-space:pre-wrap}
.pair{display:grid;grid-template-columns:1fr 1fr;gap:22px;margin-top:19px}
ol,ul{margin:6px 0 0;padding-left:18px}
li{margin:3px 0;white-space:pre-wrap}
li::marker{color:var(--sub)}
summary{display:flex;gap:12px;align-items:center;flex-wrap:wrap;padding:14px 0;list-style:none}
summary::-webkit-details-marker{display:none}
summary:after{content:'+';margin-left:auto;font:17px var(--mono);color:var(--sub)}
details[open]>summary:after{content:'−'}
details{overflow-wrap:anywhere}
details+details,.inspect details{border-top:1px solid var(--line)}
.inspect details{margin-top:16px}
.inspect summary{color:var(--blue);font-weight:600;padding:11px 0 0}
.content{padding:8px 0 16px}
.content .eyebrow{display:block;margin:12px 0 5px}
.statusline{margin:0}
.controls{margin:20px 0 12px}
input{flex:1;min-width:160px}
select{max-width:100%}
.table{overflow:auto;max-height:70vh}
table{border-collapse:collapse;width:100%;text-align:left;font-size:13px}
th,td{padding:10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{background:var(--wash);position:sticky;top:0}
td:first-child{min-width:150px}
td:last-child{min-width:210px;white-space:pre-wrap}
tbody tr:hover{background:var(--tint)}
.blank{padding:21px 0;color:var(--sub)}
footer{font-size:12px;border-top:1px solid var(--line);padding:16px 0;margin-bottom:14px}
[hidden]{display:none!important}
@media(max-width:940px){
  .work{grid-template-columns:228px minmax(0,1fr)}
  .inspect{padding-left:17px}
  .logrow{display:block}
  .logrow code{display:block;margin-bottom:3px}
  .pair{grid-template-columns:1fr;gap:12px}
  .top{grid-template-columns:minmax(0,1fr) 235px}
  .top article+article{padding-left:14px}
}
@media(max-width:700px){
  .mast,main,footer{width:92%}
  .mast{gap:7px;padding:10px 0}
  .mast .push{display:none}
  .mast h1{font-size:19px}
  #kind{margin-right:auto}
  .mast button{padding:5px 9px}
  .scope{padding:12px 0 7px;gap:6px}
  #scope{font-size:12px}
  nav{gap:5px;justify-content:space-between}
  nav button{font-size:12px}
  .top,.work{display:block}
  .top article,.top article+article,.inspect,.queue{border:0;padding:14px 0}
  .top article+article{border-top:1px solid var(--line)}
  .queue h2{margin-bottom:8px}
  .queue button{padding:8px 10px}
  .queue strong{margin-top:2px}
  .chart{height:54px}
  .axis{font-size:10px}
  .inspect{padding-top:0}
  .pair{margin-top:13px}
  .legend{gap:9px}
  .logrow{padding:8px}
  .controls{gap:6px}
  select{width:100%}
  .controls input{width:100%}
}
@media(max-width:510px){
  .mast{display:grid;grid-template-columns:repeat(3,1fr)}
  .mast h1{white-space:nowrap;grid-column:1/3}
  .mast button{white-space:nowrap}
  .scope{display:block}
  .scope #state{margin-top:7px}
  #kind{width:auto;white-space:nowrap;justify-self:end;margin-right:0;text-align:right;border:none;padding:0}
  .mast button{padding:6px 4px}
}
@media print{
  *{print-color-adjust:exact}
  nav,button,.controls,summary::after,.queue,footer{display:none!important}
  main,.mast{width:100%}
  .work,.top,.inspect,.pair{display:block}
  .inspect,.top article,.top article+article{padding:8px 0;border:0}
  details,tr,.logrow,.chart{break-inside:avoid}
  .table{overflow:visible;max-height:none}
  th,td,td:first-child,td:last-child{position:static;padding:4px;min-width:0}
  table{table-layout:fixed}
  body,td,.mono,.logrow{font-size:10px}
}
</style>
</head>
<body>
<header><div class="mast">
<h1>ePO Doctor</h1>
<span id="kind" class="tag"></span>
<small class="push">Offline report</small>
<button id="print">Print view</button><button id="csv">Export CSV</button><button id="json">Export JSON</button>
</div></header>
<main>
<div class="scope"><p id="scope"></p><span id="state" class="tag push"></span></div>
<nav aria-label="Report views" id="nav"></nav>
<noscript>Enable JavaScript to inspect this offline report.</noscript>
<section id="view"></section>
<footer>Check the original logs before making changes. CSV includes all findings. JSON includes the full report. Print uses the current view.</footer>
</main>
<script type="application/json" id="payload">{{DATA}}</script>
<script>
'use strict';
const data=JSON.parse(document.getElementById('payload').textContent);
const {findings:F=[],events:E=[],checks:C=[],roots:R=[],stats:S={}}=data;
const $=id=>document.getElementById(id),view=$('view');
const text=x=>typeof x==='object'&&x!==null?JSON.stringify(x):String(x??'');
function node(parent,tag,cls='',value=''){
  const el=document.createElement(tag);el.className=cls;el.textContent=text(value);
  parent.appendChild(el);return el;
}
const label=s=>text(s).replaceAll('_',' ').replace(/^./,x=>x.toUpperCase()).replace(/^(sql|dns)\b/i,x=>x.toUpperCase());
const tone=s=>['critical','high','medium','low','warning','warn','info','error','pass','fail'].includes(s)?s:'';
const count=(items,key,value)=>items.filter(x=>x[key]===value).length;
const passed=count(C,'status','pass'),failed=count(C,'status','fail'),unknown=C.length-passed-failed;
const severe=F.filter(x=>['critical','high','error'].includes(x.severity)).length;
const dates=E.map(e=>text(e.time)).filter(x=>/^\d{4}-\d\d-\d\d/.test(x)).sort();
$('kind').textContent=data.synthetic?'Synthetic demo':'Local analysis';
$('scope').textContent=(dates.length?dates[0].slice(0,19).replace('T',' ')+' – '+dates.at(-1).slice(dates[0].slice(0,10)===dates.at(-1).slice(0,10)?11:0,19).replace('T',' ')+' UTC   ·  ':'')+E.length.toLocaleString()+' log entries shown';
const limited=unknown||!C.length||!E.length||S.skipped||S.truncated;
$('state').textContent=severe||failed?'Action needed':F.length?'Review findings':limited?'Limited evidence':'No issues detected';
$('state').classList.add(severe||failed?'fail':F.length||limited?'warning':'good');
function list(parent,title,items,ordered=false){
  if(!items?.length)return;
  node(parent,'div','eyebrow',title);
  const ul=node(parent,ordered?'ol':'ul');
  for(const item of Array.isArray(items)?items:[items])node(ul,'li','',item);
}
function finding(parent,f){
  const d=node(parent,'details'),s=node(d,'summary');
  node(s,'span','tag '+tone(f.severity),f.severity);
  node(s,'strong','',f.title);
  node(s,'small','',f.component);
  node(s,'code','',f.id);
  const c=node(d,'div','content');
  if(f.count)node(c,'p','mono',f.count+' matches'+(f.first?' · '+f.first+' – '+f.last:''));
  node(c,'div','eyebrow','Possible cause · '+text(f.confidence)+' confidence');
  node(c,'p','',f.cause);
  list(c,'Evidence',f.evidence);list(c,'Recommended checks',f.steps?.filter(x=>x!==f.verify),true);
  list(c,'Verify recovery',f.verify);list(c,'References',f.references);
}
function inspect(parent,r){
  const f=F.find(item=>item.id===r.id);
  const a=node(parent,'article','inspect'),row=node(a,'div','row');
  node(row,'span','eyebrow',r.id+(f?.component?' / '+f.component:''));
  node(row,'span','tag push',text(r.confidence)+' confidence');
  node(a,'h2','',r.title);
  if(r.reason)node(a,'p','muted',r.reason);
  if(r.evidence?.length){
    const block=node(a,'div','inside'),header=node(block,'div','row');
    node(header,'h3','eyebrow','Log lines and checks');
    const all=node(header,'button','link push','All evidence');
    all.onclick=()=>show(1,r.id);
    const lines=node(block,'div');
    for(const line of r.evidence){
      const match=text(line).match(/^(health:\S+|.+?:\d+)\s+([\s\S]*)$/);
      const el=node(lines,'div','logrow');
      node(el,'code','',match?match[1]:'Source');
      node(el,'span','',match?match[2]:line);
    }
  }
  const pair=node(a,'div','pair');
  list(node(pair,'div'),'Possible reasons',r.alternatives);
  list(node(pair,'div'),'Still to verify',r.missing);
  if(f){
    const d=node(a,'details');node(d,'summary','','Troubleshooting steps');
    list(node(d,'div','content'),'Recommended checks',f.steps,true);
  }
}
function workspace(){
  const work=node(view,'div','work'),queue=node(work,'div','queue');
  node(queue,'h2','','Findings ('+R.length+')');
  for(const r of R){
    const f=F.find(item=>item.id===r.id),b=node(queue,'button');
    const row=node(b,'span','row');
    node(row,'span','eyebrow '+tone(f?.severity),f?.severity||'Review');
    node(row,'code','push muted',r.id);
    node(b,'strong','',f?.title||r.title);
    b.setAttribute('aria-pressed',String(r===R[0]));
    b.onclick=()=>{
      for(const sibling of queue.querySelectorAll('button'))sibling.setAttribute('aria-pressed',String(b===sibling));
      work.querySelector('.inspect')?.remove();
      inspect(work,r);
      if(window.matchMedia('(max-width:700px)').matches)work.lastElementChild.scrollIntoView({block:'nearest'});
    };
  }
  inspect(work,R[0]);
}
function timeline(panel){
  const row=node(panel,'div','row');
  node(row,'h2','','Event timeline');
  const dated=E.filter(e=>Number.isFinite(Date.parse(e.time)));
  if(!dated.length){node(panel,'p','blank','No timestamped events available.');return}
  let first=Infinity,last=-Infinity;
  for(const e of dated){
    const t=Date.parse(e.time);first=Math.min(first,t);last=Math.max(last,t);
  }
  const step=Math.max(1,Math.ceil((last-first+1)/60000/22))*60000;
  const base=Math.floor(first/step)*step;
  const bins=Array.from({length:Math.floor((last-base)/step)+1},()=>[0,0,0]);
  const labels=['Critical','Warning','Other'],colors=['fail','warning','blue'];
  for(const e of dated){
    const group=['critical','error','high'].includes(e.severity)?0:['warning','warn','medium'].includes(e.severity)?1:2;
    bins[Math.floor((Date.parse(e.time)-base)/step)][group]++;
  }
  const max=Math.max(...bins.map(b=>b[0]+b[1]+b[2]));
  const legend=node(row,'div','legend push');
  labels.forEach((k,j)=>{
    const v=node(legend,'div');node(v,'i','dot '+colors[j]);node(v,'span','',k+' '+bins.reduce((sum,b)=>sum+b[j],0));
  });
  const hint=node(panel,'small','hint',dated.length+' dated events · '+step/60000+' min intervals · Peak '+max);
  const initial=hint.textContent;
  const graph=node(panel,'div','chart');
  const stamp=t=>new Date(t).toISOString().replace('T',' ').slice(0,16);
  bins.forEach((b,i)=>{
    const col=node(graph,'div','column');
    col.tabIndex=0;col.setAttribute('role','img');
    const title=stamp(base+i*step)+' UTC · '+labels.map((k,j)=>b[j]+' '+k.toLowerCase()).join(' · ');
    col.setAttribute('aria-label',title);
    col.onfocus=col.onmouseenter=()=>hint.textContent=title;
    col.onblur=col.onmouseleave=()=>hint.textContent=initial;
    b.forEach((v,j)=>{if(v)node(col,'div',colors[j]).style.height=100*v/max+'%'});
  });
  const axis=node(panel,'div','axis');
  node(axis,'span','',stamp(base)+' UTC');node(axis,'span','',stamp(base+bins.length*step)+' UTC');
}
function health(panel){
  const header=node(panel,'div','row');
  node(header,'h2','','Server checks');
  if(!C.length){node(panel,'p','blank','No infrastructure snapshot supplied.');return}
  const btn=node(header,'button','link push','View all ('+C.length+')');btn.onclick=()=>show(2);
  node(panel,'small','hint',passed+' passed · '+failed+' failed · '+unknown+' unknown');
  const items=C.filter(c=>c.status==='fail').concat(C.filter(c=>c.status==='unknown')).slice(0,3);
  for(const c of items){
    const row=node(panel,'div','row check');node(row,'span','',label(c.name));
    node(row,'span','push tag '+tone(c.status),c.status);
  }
}
function overview(){
  if(S.truncated||S.skipped)node(view,'p','warning','Some inputs were skipped or truncated. See analysis statistics below.');
  const split=node(view,'div','top');timeline(node(split,'article'));health(node(split,'article'));
  if(R.length)workspace();
  else if(F.length)F.forEach(f=>finding(view,f));
  else node(view,'p','blank','No findings. Confirm that all relevant logs and checks were included.');
  const details=node(view,'details','statusline');node(details,'summary','','Analysis statistics');
  const c=node(details,'div','content');
  for(const [key,v] of Object.entries(S))node(c,'div','mono',label(key)+' · '+text(v));
}
function browse(items,key,placeholder,mode,query=''){
  const controls=node(view,'div','controls'),q=node(controls,'input'),filter=node(controls,'select');
  q.type='search';q.value=query;q.placeholder=placeholder;q.setAttribute('aria-label',placeholder);
  filter.setAttribute('aria-label','Filter by '+key);
  node(filter,'option','','All '+({severity:'severities',status:'statuses',component:'components'})[key]).value='';
  for(const value of new Set(items.map(i=>i[key]).filter(Boolean)))node(filter,'option','',value);
  const out=node(view,'div','stack'),pager=node(view,'div','row space');let page=0;
  function refresh(){
    out.replaceChildren();pager.replaceChildren();
    const word=q.value.toLowerCase(),hits=items.filter(i=>(!filter.value||i[key]===filter.value)&&(!word||JSON.stringify(i).toLowerCase().includes(word)));
    const chunk=hits.slice(page*50,page*50+50);
    if(!hits.length)node(out,'p','blank','No results in this view.');
    else if(mode===1)chunk.forEach(f=>finding(out,f));
    else{
      const table=node(node(out,'div','table'),'table'),tr=node(node(table,'thead'),'tr');
      const fields=mode===2?['name','status','detail']:['time','severity','component','source','message'];
      fields.forEach(k=>node(tr,'th','',label(k)));
      const body=node(table,'tbody');
      for(const item of chunk){
        const row=node(body,'tr');fields.forEach(k=>node(row,'td',['status','severity'].includes(k)?tone(item[k]):mode===3?'mono':'',item[k]));
      }
    }
    node(pager,'small','',hits.length+' matches · Page '+(page+1)+' of '+Math.max(1,Math.ceil(hits.length/50)));
    for(const [delta,name] of [[-1,'Previous'],[1,'Next']]){
      if(page+delta>=0&&(page+delta)*50<hits.length)node(pager,'button','',name).onclick=()=>{page+=delta;refresh();q.focus()};
    }
  }
  q.oninput=filter.onchange=()=>{page=0;refresh()};refresh();
  if(query)for(const d of out.querySelectorAll('details'))d.open=true;
}
function show(i,query=''){
  view.replaceChildren();
  Array.from($('nav').children).forEach((b,j)=>b.setAttribute('aria-pressed',String(i===j)));
  if(!i)overview();
  else if(i===1)browse(F,'severity','Search findings and evidence',i,query);
  else if(i===2)browse(C,'status','Search checks',i);
  else browse(E,'component','Search timestamps, messages or sources',i);
  window.scrollTo(0,0);
}
['Overview','Findings ('+F.length+')','Checks ('+C.length+')','Log explorer'].forEach((t,i)=>node($('nav'),'button','',t).onclick=()=>show(i));
function download(name,mime,content){
  const url=URL.createObjectURL(new Blob([content],{type:mime})),a=document.createElement('a');
  a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function cell(value){
  let v=text(value).replace(/[\r\n\t\0]/g,' ');
  if(/^[\s\u0000-\u001f]*[=+@\-＝＋＠－]/u.test(v))v="'"+v;
  return '"'+v.replaceAll('"','""')+'"';
}
$('csv').onclick=()=>{
  const keys=['id','severity','title','component','confidence','count','first','last','cause','evidence','steps','verify','references'];
  download('epo-findings.csv','text/csv;charset=utf-8',[keys.join(','),...F.map(f=>keys.map(k=>cell(f[k])).join(','))].join('\r\n'));
};
$('json').onclick=()=>download('epo-report.json','application/json',JSON.stringify(data,null,2));
let opened=[],extra=[];
window.onbeforeprint=()=>{
  const work=view.querySelector('.work');
  if(work&&!extra.length){
    const selected=Array.from(work.querySelectorAll('.queue button')).findIndex(b=>b.getAttribute('aria-pressed')==='true');
    R.forEach((r,i)=>{if(i!==selected){inspect(work,r);extra.push(work.lastElementChild)}});
  }
  opened=Array.from(view.querySelectorAll('details:not([open])'));opened.forEach(d=>d.open=true)};
window.onafterprint=()=>{opened.forEach(d=>d.open=false);extra.forEach(a=>a.remove());extra=[]};
$('print').onclick=()=>window.print();
show(0);
</script>
</body></html>"""
