//! Build-time generator for `boot.js` keeping Rust and JS ABI offsets single-source.

use crate::protocol::{ARCADE_ABI_VERSION, ARCADE_MAGIC, ArcadeHeader, HEADER_SIZE};
use core::mem::offset_of;

/// Hard gzip budget for emitted `boot.js` (`4 KiB`).
pub const BOOT_JS_GZIP_HARD_CAP: usize = 4_096;

/// Render the minimal WebGL2 bootstrap JS module from Rust layout constants.
pub fn render_boot_js() -> String {
    let om = offset_of!(ArcadeHeader, magic);
    let ov = offset_of!(ArcadeHeader, abi_version);
    let oc = offset_of!(ArcadeHeader, cmd_bytes);
    let oa = offset_of!(ArcadeHeader, audio_event_count);
    let oh = offset_of!(ArcadeHeader, hud_offset);
    let ol = offset_of!(ArcadeHeader, hud_bytes);

    format!(
        r#"const MG={ARCADE_MAGIC},AB={ARCADE_ABI_VERSION},HD={HEADER_SIZE},OM={om},OV={ov},OC={oc},OA={oa},OH={oh},OL={ol};
const D=document,W=window,$=i=>D.getElementById(i),R=$("arcade-root"),S=D.querySelector('script[data-wasm-url]'),GM=Number(S?.dataset.gameId)||1;
if(R&&S){{
const C=$("arcade-canvas"),eS=$("arcade-streak"),eG=$("arcade-grade"),eR=$("arcade-rule"),a=k=>$("arcade-"+k);
const day=+S.dataset.seed||Math.floor(Date.now()/864e5),dec=new TextDecoder(),on=(e,v,f,o)=>e?.addEventListener(v,f,o),cl=(e,f)=>on(e,"click",f),tx=(e,v)=>{{if(e)e.textContent=v;}},tg=(k,v)=>R.classList.toggle(k,!!v),qa=s=>R.querySelectorAll(s),rf=requestAnimationFrame,cf=cancelAnimationFrame,mx=Math.max,mn=Math.min,GP=()=>navigator.getGamepads?.()[0],U8=Uint8Array,F3=Float32Array;
let ex=null,gl=null,P=null,U={{}},M=[],ac=null,raf=0,lt=0,cls=0,vis=1,idl=0,pd=0,lc=255,pr=255,op=0,sm="",tx0=0;
if(W.matchMedia?.("(prefers-reduced-motion:reduce)").matches)op|=1;
const dv=()=>new DataView(ex.memory.buffer),go=()=>{{lt=performance.now();raf=rf(fr);}},wk=()=>{{idl=0;if(ex&&!cls&&!D.hidden&&vis&&!raf)go();}},rst=()=>{{au();op|=8;wk();}},sc=v=>{{cls=v;tg("arcade-active",!v);if(v&&raf){{cf(raf);raf=0;}}else if(!v&&ex&&!raf&&vis&&!D.hidden&&!idl)go();}};
const au=()=>{{if(!ac&&W.AudioContext)ac=new AudioContext();if(ac?.state==="suspended")ac.resume().catch(()=>{{}});}},fit=()=>{{if(!C)return;const b=C.getBoundingClientRect(),d=mn(2,W.devicePixelRatio||1),w=mx(320,Math.round((b.width||960)*d)),h=mx(180,Math.round((b.height||540)*d));if(C.width!==w||C.height!==h){{C.width=w;C.height=h;ex?.arcade_resize(w,h);}}}};
const cue=id=>{{if(ac?.state!=="running")return;const t=ac.currentTime,co=()=>ac.createOscillator(),o=co(),o2=co(),g=ac.createGain(),f=ac.createBiquadFilter(),lo=id===1||id===4||id===7,fq=[0,110,440,293,185,220,523,98,392][id]||220,sv=(p,v)=>p.setValueAtTime(v,t),er=(p,v,d)=>p.exponentialRampToValueAtTime(v,t+d);o.type=lo?"sawtooth":"triangle";o2.type="sine";sv(o.frequency,fq);er(o.frequency,mx(40,id===1?42:fq*1.2),.14);sv(o2.frequency,fq*(id===6?1.5:lo?.5:1.5));f.type="lowpass";f.Q.value=2.4;sv(f.frequency,id===5?620:1800);sv(g.gain,.001);g.gain.linearRampToValueAtTime(.14,t+.012);er(g.gain,.001,.19);f.connect(g);g.connect(ac.destination);[o,o2].forEach(z=>{{z.connect(f);z.start(t);z.stop(t+.2);}});if(!(op&1)&&(lo||id===8))GP()?.vibrationActuator?.playEffect?.("dual-rumble",{{duration:id===4||id===7?110:55,strongMagnitude:id===4||id===7?.75:.35,weakMagnitude:.5}})?.catch(()=>{{}});}};
const ms=(y,s)=>{{const z=gl.createShader(y);gl.shaderSource(z,s);gl.compileShader(z);return z;}};
const mp=(v,f)=>{{const p=gl.createProgram(),u=n=>gl.getUniformLocation(p,n);gl.attachShader(p,ms(gl.VERTEX_SHADER,v));gl.attachShader(p,ms(gl.FRAGMENT_SHADER,f));gl.linkProgram(p);if(!gl.getProgramParameter(p,gl.LINK_STATUS))return null;U={{vp:u("uVP"),md:u("uModel"),ey:u("uEye"),co:u("uColor"),ma:u("uMat"),ti:u("uTime"),rp:u("uRipple")}};gl.enable(gl.DEPTH_TEST);return p;}};
const um=(id,v,tr,ln)=>{{const E=gl.ELEMENT_ARRAY_BUFFER,bf=(k,z)=>{{const b=gl.createBuffer();gl.bindBuffer(k,b);gl.bufferData(k,z,gl.STATIC_DRAW);return b;}};const vao=gl.createVertexArray();gl.bindVertexArray(vao);bf(gl.ARRAY_BUFFER,v);gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,0,24,0);gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,gl.FLOAT,0,24,12);const tb=bf(E,tr),lb=bf(E,ln);gl.bindVertexArray(null);M[id]={{vao,tb,lb,tc:tr.length,lc:ln.length}};}};
const pa=()=>{{const gp=GP();if(!gp)return;const B=gp.buttons,x=gp.axes[0];pd|=x<-.5?1:x>.5?2:0;[[14,1],[15,2],[7,4],[0,8],[6,16],[1,32],[2,64],[3,128]].forEach(([i,b])=>{{if(B[i]?.pressed)pd|=b;}});}};
const rc=(p,o,e)=>{{let c=o;const m=dv(),buf=ex.memory.buffer,gf=x=>m.getFloat32(x,1),gu=x=>m.getUint16(x,1),g8=x=>m.getUint8(x),f3=(x,y)=>new F3(buf.slice(x,y)),E=gl.ELEMENT_ARRAY_BUFFER;while(c<e){{const k=g8(c++);if(k===1){{gl.viewport(0,0,C.width,C.height);gl.clearColor(gf(c),gf(c+4),gf(c+8),1);gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);c+=12;}}else if(k===2){{if(P){{gl.useProgram(P);gl.uniformMatrix4fv(U.vp,0,f3(c,c+64));gl.uniform3f(U.ey,gf(c+64),gf(c+68),gf(c+72));gl.uniform1f(U.ti,gf(c+76));gl.uniform1f(U.rp,gf(c+80));}}c+=84;}}else if(k===3){{const id=g8(c++),md=g8(c++),s=M[id];if(P&&s){{gl.uniformMatrix4fv(U.md,0,f3(c,c+64));gl.uniform4f(U.co,gf(c+64),gf(c+68),gf(c+72),gf(c+76));gl.uniform4f(U.ma,gf(c+80),gf(c+84),gf(c+88),gf(c+92));gl.bindVertexArray(s.vao);gl.bindBuffer(E,md&1?s.lb:s.tb);gl.drawElements(md&1?gl.LINES:gl.TRIANGLES,md&1?s.lc:s.tc,gl.UNSIGNED_SHORT,0);}}c+=96;}}else if(k===4){{const vl=m.getUint32(c,1),fl=m.getUint32(c+4,1);c+=8;P=mp(dec.decode(new U8(buf,c,vl)),dec.decode(new U8(buf,c+vl,fl)));c+=vl+fl;}}else if(k===5){{const id=g8(c++),vc=gu(c),tc=gu(c+2),l2=gu(c+4);c+=6;const v=f3(c,c+vc*24);c+=vc*24;const tr=new Uint16Array(buf.slice(c,c+tc*2));c+=tc*2;const ln=new Uint16Array(buf.slice(c,c+l2*2));c+=l2*2;um(id,v,tr,ln);}}else break;}}}};
const fr=n=>{{if(cls||!ex||!gl||D.hidden||!vis){{raf=0;return;}}const dt=mn(5e4,mx(1e3,Math.round((n-lt)*1e3)||16667));lt=n;pa();new U8(ex.memory.buffer,ex.arcade_input_ptr(),4).set([pd,lc,pr,op]);pd=0;lc=255;pr=255;op&=~8;ex.arcade_tick(dt);ex.arcade_render();const p=ex.arcade_cmd_ptr(),m=dv(),g=x=>m.getUint32(x,1);if(g(p+OM)!==MG||g(p+OV)!==AB){{sc(1);return;}}const na=g(p+OA),cl2=g(p+OC);for(let i=0;i<na;i++)cue(m.getUint8(p+HD+i));rc(p,p+HD+na,p+HD+na+cl2);const ho=g(p+OH),hl=g(p+OL);if(hl>0)try{{const h=JSON.parse(dec.decode(new U8(ex.memory.buffer,p+ho,hl)));sm=h.summary||"";tx(a("wave"),h.wave);tx(a("hp"),h.hp);tx(a("score"),h.score);tx(a("focus"),h.focus);tx(eS,h.streak);tx(a("mult"),(h.mult||1)+"x");tx(eG,h.grade);tx(eR,h.rule_sn||"");tx(a("status"),h.caption);[["veil",h.veil],["preset",h.preset],["xray",h.xray],["focus",h.focus_on],["boss",h.boss_hp>0],["danger",h.hp<=30],["perfect",h.perfect],["win",h.won],["over",h.over&&!h.won]].forEach(([k,v])=>tg("arcade-"+k+"-open",v));tg("arcade-overdrive",h.overdrive);idl=!!(h.veil||h.over||h.won);}}catch{{}}raf=idl?0:rf(fr);}};
on(W,"keydown",e=>{{if(cls||!ex||!vis)return;const ae=D.activeElement;if(ae&&ae!==D.body&&!R.contains(ae))return;const k=e.key.toLowerCase(),km={{arrowleft:1,a:1,h:1,arrowright:2,d:2,l:2,f:4,"1":4,p:8,"2":8,e:16,"3":16," ":32,x:64,"`":64,escape:128}};if(km[k]){{pd|=km[k];if(k===" "||k==="x"||k==="`")e.preventDefault();if(k==="escape")ae?.blur?.();wk();}}}});
cl(C,e=>{{const b=C.getBoundingClientRect();lc=mn(2,mx(0,Math.floor(((e.clientX-b.left)/b.width)*3)));au();R.focus?.();wk();}});
on(C,"touchstart",e=>{{tx0=e.touches[0].clientX;au();wk();}},{{passive:1}});
on(C,"touchend",e=>{{const dx=e.changedTouches[0].clientX-tx0;if(Math.abs(dx)>24){{pd|=dx<0?1:2;wk();}}}},{{passive:1}});
qa(".arcade-result").forEach(b=>cl(b,rst));qa("[data-preset]").forEach(b=>cl(b,()=>{{pr=+b.dataset.preset;au();wk();}}));qa("[data-act]").forEach(b=>cl(b,()=>{{pd|=+b.dataset.act;au();wk();}}));
cl($("arcade-cvd"),e=>{{op^=2;e.currentTarget.setAttribute("aria-pressed",!!(op&2)+"");au();wk();}});cl(R.querySelector(".arcade-veil"),()=>{{pd|=128;au();wk();}});cl(a("classic"),()=>sc(!cls));cl(a("xray-btn"),()=>{{pd|=64;au();wk();}});
cl(a("copy"),e=>{{const b=e.currentTarget;if(sm&&navigator.clipboard)navigator.clipboard.writeText(sm).then(()=>{{b.textContent="Copied!";setTimeout(()=>b.textContent="Copy Rank Summary",1500);}}).catch(()=>{{}});}});cl(a("start"),rst);on(W,"resize",fit);
if(W.IntersectionObserver)new IntersectionObserver(es=>{{vis=es.some(e=>e.isIntersecting);if(!vis&&raf){{cf(raf);raf=0;}}else if(vis&&!D.hidden&&!cls&&!idl&&ex&&!raf)go();}},{{threshold:.01}}).observe(R);
(async()=>{{gl=C?.getContext("webgl2",{{antialias:1,alpha:0}});if(!gl)return;const wu=S.dataset.wasmUrl||"",wi=S.dataset.wasmIntegrity||"";if(!wu||!wi){{sc(1);return;}}const r=await fetch(wu,{{integrity:wi,credentials:"same-origin"}});if(!r.ok){{sc(1);return;}}const mod=await WebAssembly.instantiate(await r.arrayBuffer(),{{}});ex=mod.instance.exports;if(ex.arcade_init(GM,day,C.width||960,C.height||540,op)!==0)return;on(C,"webglcontextlost",e=>{{e.preventDefault();sc(1);}});on(C,"webglcontextrestored",()=>{{fit();ex.arcade_resize(C.width||960,C.height||540);sc(0);wk();}});on(D,"visibilitychange",()=>{{if(!D.hidden&&!cls&&vis&&!idl&&!raf)go();}});sc(0);fit();if(vis&&!D.hidden)go();}})().catch(()=>sc(1));
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_js_fails_closed_without_sri_and_pins_same_origin() {
        let js = render_boot_js();
        assert!(js.contains("if(!wu||!wi){sc(1);return;}"));
        assert!(js.contains(r#"fetch(wu,{integrity:wi,credentials:"same-origin"})"#));
        assert!(!js.contains(":void 0"));
        assert!(js.len() < BOOT_JS_GZIP_HARD_CAP * 2);
    }
}
