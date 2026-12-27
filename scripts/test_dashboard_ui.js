const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs");
class Element {
  constructor(tag="div"){this.tag=tag;this.children=[];this.style={};this.attrs={};this.value="";this.textContent="";this.hidden=false;this.parentElement={setAttribute(){}}}
  append(...items){this.children.push(...items)}
  replaceChildren(...items){this.children=items}
  setAttribute(k,v){this.attrs[k]=v}
  addEventListener(k,v){this[k]=v}
  getBoundingClientRect(){return {width:700,height:230}}
  getContext(){return new Proxy({},{get:(t,k)=>t[k]??(()=>{}),set:(t,k,v)=>(t[k]=v,true)})}
  click(){}
  showModal(){}
}
const elements=new Map(), el=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)};
const buttons=[30,60,120].map(n=>Object.assign(new Element("button"),{dataset:{range:String(n)}}));
let auth=false, received=6, tick=0, requests=[], urls=[], data=[{source_ip:"192.0.2.10",timestamp_ms:1798371489525,severity:"high",confidence:.85,threat_type:"HTTP_FLOOD",applied_action:"RATE_LIMIT",reason:'<img src=x onerror=x>'}];
const sandbox={console,document:{getElementById:el,createElement:t=>new Element(t),querySelectorAll:()=>buttons},performance:{now:()=>tick+=1000},devicePixelRatio:1,window:{addEventListener(){}},setTimeout:()=>1,clearTimeout(){},AbortController,Blob,URL:{createObjectURL:b=>(urls.push(b),"blob:test"),revokeObjectURL(){}},fetch:async(path,opts)=>{requests.push({path,opts});if(auth&&path!=="/api/health"&&opts.headers.Authorization!=="Bearer abc")return{ok:false,status:401};return{ok:true,json:async()=>path==="/api/stats"?{events_received:received,events_processed:received,events_dropped:0,threats_detected:1,actions_rate_limited:1,actions_blocked:0,active_flows:1,queue_depth:0,queue_capacity:16384,uptime_secs:55}:path==="/api/threats"?data:{healthy:true,running:true,mode:"adaptive",message:"Running"}}}};
const ctx=vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(require("node:path").join(__dirname,"../crates/shield-dashboard/assets/index.html"),"utf8").match(/<script>([\s\S]*?)<\/script>/)[1],ctx);
const flush=()=>new Promise(r=>setImmediate(r));
(async()=>{
 await flush();
 assert.equal(el("statusText").textContent,"Live");
 assert.equal(el("received").textContent,"6");
 assert.equal(el("detected").textContent,"1");
 assert.equal(el("rows").children[0].children.at(-1).textContent,'<img src=x onerror=x>');
 el("search").value="xyz";el("search").input();assert.equal(el("rowCount").textContent,"0 of 1 recent records");
 el("search").value="";el("search").input();
 el("severity").value="low";el("severity").change();assert.equal(el("rowCount").textContent,"0 of 1 recent records");
 el("severity").value="";el("severity").change();
 el("export").onclick();assert.equal(urls.length,1);assert.match(await urls[0].text(),/HTTP_FLOOD/);
 received=16;await vm.runInContext("poll(true)",ctx);assert.equal(el("currentRate").textContent,"10.0");
 el("pause").onclick();assert.equal(el("statusText").textContent,"Paused");el("pause").onclick();await flush();
 auth=true;await vm.runInContext("poll(true)",ctx);assert.equal(el("statusText").textContent,"Unauthorized");
 el("tokenInput").value="abc";el("authDialog").returnValue="save";el("authDialog").close();await flush();assert.equal(el("statusText").textContent,"Live");assert.equal(el("tokenInput").value,"");
 data=[];await vm.runInContext("poll(true)",ctx);assert.equal(el("rowCount").textContent,"0 of 0 recent records");
 console.log("PASS: mock DOM + API tests: rendering, event deltas, filtering, CSV, hostile text, pause/resume, bearer auth, empty state");
})().catch(e=>{console.error(e);process.exitCode=1});
