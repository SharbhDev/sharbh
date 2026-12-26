//! Pure-Rust event-driven (`0 Hz` idle) ES module loader for `/learn/studio/`.

/// Zero-dependency ES module that fetches the SRI-pinned `srx_island.wasm`,
/// evaluates Sharbh Cedar, Org Lock, and Base45 optical QR labs strictly on user events,
/// syncs 3-tab hash anchors, and leaves build-time static output visible on failure.
pub const STUDIO_BOOT_JS: &str = r##"const $=i=>document.getElementById(i),s=document.querySelector('script[data-island="studio"]');
const T=["org-mdm","optical","grammar","scrub"],tr=T.map((_,i)=>$("studio-tab-"+(i+1)));
const syncTab=h=>{const i=T.indexOf((h||"").replace(/^#/,""));if(i>=0&&tr[i])tr[i].checked=1;};
tr.forEach((r,i)=>{if(r)r.addEventListener("change",()=>{if(r.checked)history.replaceState(null,"","#"+T[i]);});});
const rawHash=location.hash.slice(1);if(T.includes(rawHash))syncTab(rawHash);
const st=$("studio-status"),out=$("studio-out"),pr=$("srx-preset"),pn=$("srx-principal"),ac=$("srx-action"),au=$("srx-autonomy"),ti=$("srx-tier"),eg=$("srx-egress"),cp=$("studio-copy"),rs=$("studio-reset");
const oa=$("srx-org-autonomy"),ot=$("srx-org-tier"),oe=$("srx-org-egress"),og=$("srx-org-active");
const cf=["srx-tainted","srx-protected","srx-voice","srx-approved","srx-biometric","srx-pinned","srx-declass"].map($);
const of=["srx-org-active","srx-repo-llm","srx-repo-hooks","srx-org-freeze","srx-plan-ro"].map($);
const say=(m,k)=>{if(st){st.textContent=m;if(k)st.dataset.state=k;}};
const node=(id,sub,k)=>{const g=$(id),t=$(id+"-sub");if(g&&k)g.dataset.state=k;if(t)t.textContent=sub;};
const lbl=e=>e?.options[e.selectedIndex]?.text||"";
if(!s||!out||!pr||!pn||!ac||!au||!ti||!eg||cf.some(x=>!x))say("Controls unavailable; showing static receipt.","warn");
else{
const wu=s.dataset.wasmUrl||"",wi=s.dataset.wasmIntegrity||"";
if(!wu||!wi)say("Integrity metadata unavailable; showing static receipt.","warn");
else(async()=>{try{
const res=await fetch(wu,{integrity:wi,credentials:"same-origin"});
if(!res.ok)throw new Error("HTTP "+res.status);
const {instance}=await WebAssembly.instantiate(await res.arrayBuffer(),{});
const ex=instance.exports;if(!ex.studio_init())throw new Error("init failed");
const td=new TextDecoder(),te=new TextEncoder();
const readOut=()=>td.decode(new Uint8Array(ex.memory.buffer,ex.studio_out_ptr(),ex.studio_out_len()));
const readMsg=()=>td.decode(new Uint8Array(ex.memory.buffer,ex.studio_status_ptr(),ex.studio_status_len()));
const writeIn=str=>{const b=te.encode(str),cap=ex.studio_in_cap?ex.studio_in_cap():0,n=Math.min(b.length,cap);new Uint8Array(ex.memory.buffer,ex.studio_in_ptr(),n).set(b.subarray(0,n));return n;};
const bits=list=>list.reduce((v,c,i)=>v|(c&&c.checked?1<<i:0),0);
const setBits=(list,v)=>list.forEach((c,i)=>{if(c)c.checked=!!(v&(1<<i));});
const run=sync=>{
const p=+pn.value||0,a=+ac.value||0,u=+au.value||0,t=+ti.value||0,e=+eg.value||0,f=bits(cf);
const ca=oa?+oa.value||0:3,ct=ot?+ot.value||0:2,ce=oe?+oe.value||0:2,fv=bits(of);
const rc=ex.studio_eval_org?ex.studio_eval_org(p,a,u,t,e,f,ca,ct,ce,fv):ex.studio_eval(p,a,u,t,e,f);
const txt=readOut(),msg=readMsg();out.textContent=txt;
const tone=rc===1?"ok":rc===3?"warn":"danger",dec=rc===1?"ALLOW":rc===3?"ASK":"DENY";
let rule="0 forbid rules";try{const j=JSON.parse(txt);rule=j.forbid_rules?.[0]||j.advice?.[0]||rule;}catch{}
say(msg,tone);
node("srx-f1",(lbl(pn)+" / "+lbl(ac)).slice(0,26),"info");
node("srx-f2",(lbl(au)+" / "+lbl(ti)).slice(0,26),og&&og.checked?"info":u===3&&t===2?"danger":"warn");
node("srx-f3",rule.slice(0,26),tone);
node("srx-f4",dec,tone);
if(sync)history.replaceState(null,"","#p="+p+"&a="+a+"&au="+u+"&t="+t+"&e="+e+"&f="+f+"&oa="+ca+"&ot="+ct+"&oe="+ce+"&of="+fv);
};
const apply=(i,sync)=>{
const opt=pr.options[i],dv=opt?.dataset?.v;if(!dv)return;
const v=dv.split(",").map(x=>+x||0);
pn.value=String(v[0]);ac.value=String(v[1]);au.value=String(v[2]);ti.value=String(v[3]);eg.value=String(v[4]);setBits(cf,v[5]);
if(oa)oa.value=String(v[6]);if(ot)ot.value=String(v[7]);if(oe)oe.value=String(v[8]);setBits(of,v[9]);run(sync);
};
pr.addEventListener("change",()=>apply(+pr.value||0,1));
for(const el of [pn,ac,au,ti,eg,oa,ot,oe,...cf,...of])if(el)el.addEventListener("change",()=>run(1));
if(cp)cp.addEventListener("click",()=>{
run(1);const ok=navigator.clipboard?.writeText;
if(!ok){say("Copy URL from address bar.","warn");return;}
navigator.clipboard.writeText(location.href).then(()=>{cp.textContent="Copied";say("Permalink copied.","info");setTimeout(()=>cp.textContent="Copy Permalink",1500);}).catch(()=>say("Copy URL from address bar.","warn"));
});
if(rs)rs.addEventListener("click",()=>{history.replaceState(null,"",location.pathname+location.search+"#org-mdm");syncTab("org-mdm");pr.value="0";apply(0,0);});
const ows=$("srx-opt-ws"),ohd=$("srx-opt-head"),ocr=$("srx-opt-crdt"),oin=$("srx-opt-in"),osha=$("srx-opt-sha"),ofrm=$("opt-frame"),ost=$("opt-status"),oout=$("opt-out"),qsvg=$("qr-svg"),qpath=$("qr-path");
const osay=(m,k)=>{if(ost){ost.textContent=m;if(k)ost.dataset.state=k;}};
const runEnc=()=>{
if(!ex.studio_optical_encode||!ows||!ohd||!ocr)return;
const n=writeIn(ows.value+"\n"+ohd.value+"\n"+ocr.value+"\n1735000000"),rc=ex.studio_optical_encode(n),txt=readOut();
if(oout)oout.textContent=txt;osay(readMsg(),rc===1?"ok":"danger");
if(rc===1)try{const j=JSON.parse(txt);if(qsvg)qsvg.setAttribute("viewBox","0 0 "+j.qr_size+" "+j.qr_size);if(qpath)qpath.setAttribute("d",j.qr_path);if(ofrm)ofrm.textContent=j.frame;if(osha)osha.value=j.commitment_sha256;}catch{}
};
const runDec=()=>{
if(!ex.studio_optical_decode||!oin)return;
const n=writeIn((osha?osha.value:"")+"\n"+oin.value),rc=ex.studio_optical_decode(n);
if(oout)oout.textContent=readOut();osay(readMsg(),rc===1?"ok":"danger");
};
const bEnc=$("opt-encode"),bSnd=$("opt-send"),bTmp=$("opt-tamper"),bDec=$("opt-decode");
if(bEnc)bEnc.addEventListener("click",runEnc);
if(bDec)bDec.addEventListener("click",runDec);
if(bSnd)bSnd.addEventListener("click",()=>{if(oin&&ofrm){oin.value=ofrm.textContent.trim();runDec();}});
if(bTmp)bTmp.addEventListener("click",()=>{
if(!oin||!ofrm)return;const f=ofrm.textContent.trim(),c=f.split(":");
if(c.length>=3){const p=c.slice(2).join(":"),k=Math.min(Math.max(p.length-3,0),p.length-1),ch=p[k]==="A"?"B":"A";oin.value=c[0]+":"+c[1]+":"+p.slice(0,k)+ch+p.slice(k+1);}
else oin.value=f;runDec();
});
const pick=(el,v,d)=>{el.value=v;if(el.selectedIndex<0)el.value=d;};
const hp=new URLSearchParams(rawHash);
if(hp.has("preset")){const raw=+hp.get("preset"),i=Number.isInteger(raw)&&PRESETS[raw]?raw:0;pr.value=String(i);apply(i,0);}
else if(hp.has("p")){pick(pn,hp.get("p")||"0","0");pick(ac,hp.get("a")||"0","0");pick(au,hp.get("au")||"0","0");pick(ti,hp.get("t")||"1","1");pick(eg,hp.get("e")||"1","1");setBits(cf,(+hp.get("f")||0)&127);if(oa&&hp.has("oa"))pick(oa,hp.get("oa"),oa.value);if(ot&&hp.has("ot"))pick(ot,hp.get("ot"),ot.value);if(oe&&hp.has("oe"))pick(oe,hp.get("oe"),oe.value);if(hp.has("of"))setBits(of,(+hp.get("of")||0)&31);run(0);}
else apply(0,0);
if(ex.studio_optical_encode&&ows)runEnc();
const vp=$("srx-v-preset"),va=$("srx-v-act"),vk=$("srx-v-kind"),vr=$("srx-v-rank"),vt=$("srx-v-att"),vst=$("vault-status"),vout=$("vault-out");
const vf=["srx-v-tv","srx-v-air","srx-v-app","srx-v-scr"].map($);
const runV=()=>{
if(!ex.studio_eval_vault||!va||!vk||!vr||!vt)return;
const rc=ex.studio_eval_vault(+va.value||0,+vk.value||0,+vr.value||0,+vt.value||0,bits(vf));
if(vout)vout.textContent=readOut();if(vst){vst.textContent=readMsg();vst.dataset.state=rc===1?"ok":"danger";}
};
const applyV=i=>{const dv=vp?.options[i]?.dataset?.v;if(!dv)return;const v=dv.split(",").map(x=>+x||0);va.value=String(v[0]);vk.value=String(v[1]);vr.value=String(v[2]);vt.value=String(v[3]);setBits(vf,v[4]);runV();};
if(vp)vp.addEventListener("change",()=>applyV(+vp.value||0));
for(const el of [va,vk,vr,vt,...vf])if(el)el.addEventListener("change",runV);
if(ex.studio_eval_vault&&va)applyV(0);
}catch(e){say("WASM studio failed ("+(e?.message||"error")+"); showing static receipt.","warn");}})();
}
"##;

#[cfg(test)]
mod tests {
    use super::STUDIO_BOOT_JS;

    #[test]
    fn hash_permalink_validation_guards_present() {
        assert!(STUDIO_BOOT_JS.contains("Number.isInteger(raw)&&PRESETS[raw]"));
        assert!(STUDIO_BOOT_JS.contains("el.selectedIndex<0"));
        assert!(STUDIO_BOOT_JS.contains("&127"));
        assert!(STUDIO_BOOT_JS.contains("&31"));
    }
}
