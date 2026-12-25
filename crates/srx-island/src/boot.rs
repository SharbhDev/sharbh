//! Pure-Rust event-driven (`0 Hz` idle) ES module loader for `/learn/studio/`.

/// Zero-dependency ES module that fetches the SRI-pinned `srx_island.wasm`,
/// evaluates Sharbh Cedar invariants strictly on user events, and leaves
/// build-time static output visible on failure.
pub const STUDIO_BOOT_JS: &str = r##"const PRESETS=[
{p:0,a:0,au:1,t:2,e:1,f:0},
{p:0,a:0,au:0,t:1,e:1,f:1},
{p:0,a:2,au:0,t:1,e:1,f:0},
{p:0,a:3,au:0,t:1,e:0,f:0},
{p:5,a:8,au:0,t:1,e:1,f:4},
{p:0,a:1,au:0,t:1,e:1,f:32}
];
const $=i=>document.getElementById(i),s=document.querySelector('script[data-island="studio"]');
const st=$("studio-status"),out=$("studio-out"),pr=$("srx-preset"),pn=$("srx-principal"),ac=$("srx-action"),au=$("srx-autonomy"),tr=$("srx-tier"),eg=$("srx-egress"),cp=$("studio-copy"),rs=$("studio-reset");
const cf=["srx-tainted","srx-protected","srx-voice","srx-approved","srx-biometric","srx-pinned","srx-declass"].map($);
const say=(m,k)=>{if(st){st.textContent=m;if(k)st.dataset.state=k;}};
const node=(id,sub,k)=>{const g=$(id),t=$(id+"-sub");if(g&&k)g.dataset.state=k;if(t)t.textContent=sub;};
const lbl=e=>e?.options[e.selectedIndex]?.text||"";
if(!s||!out||!pr||!pn||!ac||!au||!tr||!eg||cf.some(x=>!x))say("Controls unavailable; showing static receipt.","warn");
else{
const wu=s.dataset.wasmUrl||"",wi=s.dataset.wasmIntegrity||"";
if(!wu||!wi)say("Integrity metadata unavailable; showing static receipt.","warn");
else(async()=>{try{
const res=await fetch(wu,{integrity:wi,credentials:"same-origin"});
if(!res.ok)throw new Error("HTTP "+res.status);
const {instance}=await WebAssembly.instantiate(await res.arrayBuffer(),{});
const ex=instance.exports;if(!ex.studio_init())throw new Error("init failed");
const td=new TextDecoder();
const flags=()=>cf.reduce((v,c,i)=>v|(c.checked?1<<i:0),0);
const setF=f=>cf.forEach((c,i)=>c.checked=!!(f&(1<<i)));
const run=sync=>{
const p=+pn.value||0,a=+ac.value||0,u=+au.value||0,t=+tr.value||0,e=+eg.value||0,f=flags();
const rc=ex.studio_eval(p,a,u,t,e,f),m=ex.memory.buffer;
const txt=td.decode(new Uint8Array(m,ex.studio_out_ptr(),ex.studio_out_len()));
const msg=td.decode(new Uint8Array(m,ex.studio_status_ptr(),ex.studio_status_len()));
out.textContent=txt;
const tone=rc===1?"ok":rc===3?"warn":"danger",dec=rc===1?"ALLOW":rc===3?"ASK":"DENY";
let rule="0 forbid rules";try{const j=JSON.parse(txt);rule=j.forbid_rules?.[0]||j.advice?.[0]||rule;}catch{}
say(msg,tone);
node("srx-f1",(lbl(pn)+" / "+lbl(ac)).slice(0,26),"info");
node("srx-f2",(lbl(au)+" / "+lbl(tr)).slice(0,26),u===1&&t===2?"danger":e===0?"info":"warn");
node("srx-f3",rule.slice(0,26),tone);
node("srx-f4",dec,tone);
if(sync)history.replaceState(null,"","#p="+p+"&a="+a+"&au="+u+"&t="+t+"&e="+e+"&f="+f);
};
const apply=(i,sync)=>{const x=PRESETS[i];if(!x)return;pn.value=String(x.p);ac.value=String(x.a);au.value=String(x.au);tr.value=String(x.t);eg.value=String(x.e);setF(x.f);run(sync);};
pr.addEventListener("change",()=>apply(+pr.value||0,1));
for(const el of [pn,ac,au,tr,eg,...cf])el.addEventListener("change",()=>run(1));
if(cp)cp.addEventListener("click",()=>{
run(1);const ok=navigator.clipboard?.writeText;
if(!ok){say("Copy URL from address bar.","warn");return;}
navigator.clipboard.writeText(location.href).then(()=>{cp.textContent="Copied";say("Permalink copied.","info");setTimeout(()=>cp.textContent="Copy Permalink",1500);}).catch(()=>say("Copy URL from address bar.","warn"));
});
if(rs)rs.addEventListener("click",()=>{history.replaceState(null,"",location.pathname+location.search);pr.value="0";apply(0,0);});
const pick=(el,v,d)=>{el.value=v;if(el.selectedIndex<0)el.value=d;};
const hp=new URLSearchParams(location.hash.slice(1));
if(hp.has("preset")){const raw=+hp.get("preset"),i=Number.isInteger(raw)&&PRESETS[raw]?raw:0;pr.value=String(i);apply(i,0);}
else if(hp.has("p")){pick(pn,hp.get("p")||"0","0");pick(ac,hp.get("a")||"0","0");pick(au,hp.get("au")||"0","0");pick(tr,hp.get("t")||"1","1");pick(eg,hp.get("e")||"1","1");setF((+hp.get("f")||0)&127);run(0);}
else apply(0,0);
}catch(e){say("WASM studio failed ("+(e?.message||"error")+"); showing static receipt.","warn");}})();
}
"##;

#[cfg(test)]
mod tests {
    use super::STUDIO_BOOT_JS;

    #[test]
    fn hash_permalink_validation_guards_present_within_budget() {
        assert!(STUDIO_BOOT_JS.len() < 4096);
        assert!(STUDIO_BOOT_JS.contains("Number.isInteger(raw)&&PRESETS[raw]"));
        assert!(STUDIO_BOOT_JS.contains("el.selectedIndex<0"));
        assert!(STUDIO_BOOT_JS.contains("&127"));
    }
}
