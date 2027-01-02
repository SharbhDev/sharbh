//! Build-time pure-Rust `boot.js` emitter (`<= 12,288 B` gz, zero `el.style.*`).

use crate::core::protocol::{
    FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader, GAME_ID_BEAM, GAME_ID_SERVE,
    GAME_ID_SWEEP, HDR_FLAG_BOARD_ACTIVE, HDR_FLAG_GAME_OVER, HDR_FLAG_MAGNET_ACTIVE,
    HDR_FLAG_VICTORY, IN_BOARD, IN_JUMP, IN_LEFT, IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP,
    OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use core::mem::offset_of;

/// Emit the self-contained WebGL2 PBR v2 bootstrap script.
pub fn emit_boot_js() -> String {
    let o_mag = offset_of!(FlagshipHeader, magic);
    let o_ver = offset_of!(FlagshipHeader, abi_version);
    let o_cmd = offset_of!(FlagshipHeader, cmd_bytes);
    let o_aud = offset_of!(FlagshipHeader, audio_event_count);
    let o_hof = offset_of!(FlagshipHeader, hud_offset);
    let o_hsz = offset_of!(FlagshipHeader, hud_bytes);
    let o_flg = offset_of!(FlagshipHeader, flags);
    let o_drw = offset_of!(FlagshipHeader, draw_calls);
    format!(
        r#"(function(){{"use strict";
const D=document,$=id=>D.getElementById(id),sc=D.currentScript||D.querySelector('script[data-game-id][data-wasm]');
if(!sc)return;
const gid=+(sc.dataset.gameId||1),wasmUrl=sc.dataset.wasm||"",wasmSri=sc.dataset.wasmSri||"";
const gUp=(gid>=6&&gid<=11)||(gid>=13&&gid<=15)||gid===17||gid>=20,gDn=(gid>=5&&gid<=13)||gid===15||gid===17||gid>=20,gSw=gid===4||(gid>=6&&gid!==13),gSpH=gid===5||gid===6||gid===7||gid===19||gid===21||gid>=23,gPtrM=(gid>=7&&gid<=11)||gid===17||gid===22||gid===24||gid===25,gPtrD=gid>=8;
const cv=$("fs-canvas"),root=$("fs-root");
if(!cv||!root)return;
cv.tabIndex=0;
const gl=cv.getContext("webgl2",{{antialias:false,alpha:false,powerPreference:"high-performance"}}),uL=(p,n)=>gl.getUniformLocation(p,n);
if(!gl){{const s=$("fs-status");if(s)s.textContent="WebGL2 unavailable on this browser.";return;}}
const hasF=!!gl.getExtension("EXT_color_buffer_float");
const useRgbm=hasF?0:1;
let ex=null,mem=null,act=0,opt=matchMedia("(prefers-reduced-motion:reduce)").matches?{OPT_REDUCED_MOTION}:0;
let muted=false,ac=null,nBuf=null,raf=0,last=0,lost=false,running=false,starting=false,bakeMs=0,dprCap=Math.min(devicePixelRatio||1,2.0),shSz=2048;
const noScr=e=>{{if((starting||running)&&!(D.activeElement&&/INPUT|TEXTAREA|SELECT/.test(D.activeElement.tagName))&&(e.code==="Space"||e.key===" "||e.key==="Spacebar"||e.key==="ArrowUp"||e.key==="ArrowDown"||e.key==="ArrowLeft"||e.key==="ArrowRight")){{e.preventDefault();if(e.type==="keypress")e.stopPropagation();}}}};
addEventListener("keydown",noScr,{{capture:true,passive:false}});
addEventListener("keypress",noScr,{{capture:true,passive:false}});
addEventListener("keyup",noScr,{{capture:true,passive:false}});
let fSamples=[],selCell=null,dragStart=null,shareLine="",lastPtr=[0,0],cellSwap=[0,0,0,0],stageReq=0,padPrev=0,keysHeld=0;
let progs=[],meshes=[],instBuf=null,fboSh=null,texSh=null,fboSc=null,texSc=null,depSc=null,fboCp=null,texCp=null,fboB0=null,texB0=null,fboB1=null,texB1=null;
let texA=null,texN=null,texE=null,fullW=960,fullH=540,vA=0;
function mkProg(vs,fs){{
const s=(t,src)=>{{const o=gl.createShader(t);gl.shaderSource(o,src);gl.compileShader(o);if(!gl.getShaderParameter(o,35713)){{console.error("GLSL",gl.getShaderInfoLog(o));const st=$("fs-status");if(st)st.textContent="WebGL2 shader error.";root.dataset.glError="shader";}}return o;}};
const p=gl.createProgram();gl.attachShader(p,s(35633,vs));gl.attachShader(p,s(35632,fs));gl.linkProgram(p);
if(!gl.getProgramParameter(p,35714)){{console.error("LINK",gl.getProgramInfoLog(p));const st=$("fs-status");if(st)st.textContent="WebGL2 shader error.";root.dataset.glError="shader";}}
return p;
}}
function mkTex(w,h,ifmt,fmt,typ,lin){{
const t=gl.createTexture();gl.bindTexture(3553,t);
gl.texImage2D(3553,0,ifmt,w,h,0,fmt,typ,null);
gl.texParameteri(3553,10241,lin?9729:9728);gl.texParameteri(3553,10240,lin?9729:9728);
gl.texParameteri(3553,10242,33071);gl.texParameteri(3553,10243,33071);return t;
}}
function mkFbo(t,dep){{
const f=gl.createFramebuffer();gl.bindFramebuffer(36160,f);
gl.framebufferTexture2D(36160,36064,3553,t,0);
if(dep)gl.framebufferTexture2D(36160,36096,3553,dep,0);return f;
}}
function allocTargets(){{
const w=fullW,h=fullH,fmt=useRgbm?32856:35898,cfmt=useRgbm?6408:6407,typ=useRgbm?5121:35899;
if(texSh)gl.deleteTexture(texSh);if(fboSh)gl.deleteFramebuffer(fboSh);
texSh=mkTex(shSz,shSz,33190,6402,5125,false);fboSh=gl.createFramebuffer();
gl.bindFramebuffer(36160,fboSh);gl.framebufferTexture2D(36160,36096,3553,texSh,0);
if(texSc)gl.deleteTexture(texSc);if(depSc)gl.deleteRenderbuffer(depSc);if(fboSc)gl.deleteFramebuffer(fboSc);
texSc=mkTex(w,h,fmt,cfmt,typ,true);depSc=gl.createRenderbuffer();gl.bindRenderbuffer(36161,depSc);gl.renderbufferStorage(36161,35056,w,h);
fboSc=gl.createFramebuffer();gl.bindFramebuffer(36160,fboSc);gl.framebufferTexture2D(36160,36064,3553,texSc,0);gl.framebufferRenderbuffer(36160,33306,36161,depSc);
const cw=Math.max(1,w>>1),ch=Math.max(1,h>>1),bw=Math.max(1,w>>2),bh=Math.max(1,h>>2);
if(texCp)gl.deleteTexture(texCp);if(fboCp)gl.deleteFramebuffer(fboCp);
texCp=mkTex(cw,ch,fmt,cfmt,typ,true);fboCp=mkFbo(texCp,null);
if(texB0)gl.deleteTexture(texB0);if(fboB0)gl.deleteFramebuffer(fboB0);
if(texB1)gl.deleteTexture(texB1);if(fboB1)gl.deleteFramebuffer(fboB1);
texB0=mkTex(bw,bh,fmt,cfmt,typ,true);fboB0=mkFbo(texB0,null);
texB1=mkTex(bw,bh,fmt,cfmt,typ,true);fboB1=mkFbo(texB1,null);
gl.bindFramebuffer(36160,null);
}}
function bake(){{
const t0=performance.now(),p=progs[0],f=gl.createFramebuffer(),vao=gl.createVertexArray();
const sz=512,mk=()=>{{const t=mkTex(sz,sz,32856,6408,5121,true);gl.texParameteri(3553,10242,10497);gl.texParameteri(3553,10243,10497);return t;}};
texA=mk();texN=mk();texE=mkTex(512,256,32856,6408,5121,true);
gl.texParameteri(3553,10242,10497);
gl.useProgram(p);gl.bindVertexArray(vao);gl.bindFramebuffer(36160,f);gl.disable(2929);
const u=uL(p,"uMode");
const run=(tex,w,h,m)=>{{gl.viewport(0,0,w,h);gl.framebufferTexture2D(36160,36064,3553,tex,0);gl.uniform1f(u,m);gl.drawArrays(4,0,3);}};
run(texA,sz,sz,0);run(texN,sz,sz,1);run(texE,512,256,2);
for(const t of[texA,texN,texE]){{gl.bindTexture(3553,t);gl.generateMipmap(3553);gl.texParameteri(3553,10241,9987);}}
gl.bindFramebuffer(36160,null);gl.deleteFramebuffer(f);gl.deleteVertexArray(vao);
bakeMs=Math.round((performance.now()-t0)*10)/10;
}}
function fit(){{
const r=cv.getBoundingClientRect();
fullW=Math.max(320,Math.round((r.width||960)*dprCap));
fullH=Math.max(180,Math.round((r.height||540)*dprCap));
if(cv.width!==fullW||cv.height!==fullH){{cv.width=fullW;cv.height=fullH;if(progs.length)allocTargets();if(ex)ex.flagship_resize(fullW,fullH);}}
}}
function playCue(id){{
if(muted)return;
if(!ac){{const C=window.AudioContext||window.webkitAudioContext;if(!C)return;ac=new C();nBuf=ac.createBuffer(1,ac.sampleRate*0.18,ac.sampleRate);const ch=nBuf.getChannelData(0);for(let i=0;i<ch.length;i++)ch[i]=(Math.random()*2-1)*Math.exp(-i/1200);}}
if(ac.state==="suspended")ac.resume().catch(()=>{{}});
const t=ac.currentTime,o=ac.createOscillator(),o2=ac.createOscillator(),g=ac.createGain();
const hz=[0,120,260,340,180,587,440,145,92,420,160,523,659,784,880][id]||320;
o.type=id===8||id===7?"sawtooth":(id>=11?"triangle":"sine");o2.type="sine";
o.frequency.setValueAtTime(hz,t);o.frequency.exponentialRampToValueAtTime(id>=11?hz*1.5:hz*0.58,t+0.13);
o2.frequency.setValueAtTime(hz*2,t);o2.frequency.exponentialRampToValueAtTime(hz*(id>=11?3:1.1),t+0.1);
g.gain.setValueAtTime(0.085,t);g.gain.exponentialRampToValueAtTime(0.001,t+0.15);
o.connect(g);o2.connect(g);g.connect(ac.destination);o.start(t);o2.start(t);o.stop(t+0.16);o2.stop(t+0.12);
if(nBuf&&(id===7||id===8||id===13||id===14||id===3||id===4)){{const ns=ac.createBufferSource(),nf=ac.createBiquadFilter(),ng=ac.createGain();ns.buffer=nBuf;nf.type="bandpass";nf.frequency.value=id===8?420:1400;ng.gain.setValueAtTime(id===8?0.12:0.06,t);ng.gain.exponentialRampToValueAtTime(0.001,t+0.14);ns.connect(nf);nf.connect(ng);ng.connect(ac.destination);ns.start(t);}}
if(id===7||id===8||id===13){{const gp=navigator.getGamepads?.()?.[0];gp?.vibrationActuator?.playEffect?.("dual-rumble",{{duration:90,weakMagnitude:0.35,strongMagnitude:0.6}})?.catch?.(()=>{{}});}}
}}
function pollPad(){{
const gp=navigator.getGamepads?.()?.[0];if(!gp)return;
const b=i=>!!gp.buttons?.[i]?.pressed,ax=gp.axes?.[0]||0,ay=gp.axes?.[1]||0;
let cur=0;
if(b(14)||ax<-0.55)cur|={IN_LEFT};
if(b(15)||ax>0.55)cur|={IN_RIGHT};
if(b(0)||b(12)||ay<-0.55)cur|={IN_JUMP};
if(b(1)||b(13)||ay>0.55)cur|={IN_ROLL};
if(b(2))cur|={IN_BOARD};
act|=cur&~padPrev;padPrev=cur;
}}
function bindInst(stride,cnt,arr,hasCol,hasMat){{
gl.bindBuffer(34962,instBuf);gl.bufferData(34962,arr,35048);
for(let k=0;k<4;k++){{gl.enableVertexAttribArray(3+k);gl.vertexAttribPointer(3+k,4,5126,false,stride,k*16);gl.vertexAttribDivisor(3+k,1);}}
if(hasCol){{gl.enableVertexAttribArray(7);gl.vertexAttribPointer(7,4,5126,false,stride,64);gl.vertexAttribDivisor(7,1);}}
if(hasMat){{gl.enableVertexAttribArray(8);gl.vertexAttribPointer(8,4,5126,false,stride,80);gl.vertexAttribDivisor(8,1);}}
else gl.disableVertexAttribArray(8);
}}
function exec(ptr,len){{
  if(len<32)return;
  ptr>>>=0;len>>>=0;const bl=mem.buffer.byteLength;
  if(!ptr||ptr+len>bl)return;
  const dv=new DataView(mem.buffer,ptr,len);
  if(dv.getUint32({o_mag},true)!=={FLAGSHIP_MAGIC}||dv.getUint32({o_ver},true)!=={FLAGSHIP_ABI_VERSION})return;
  const cmdB=dv.getUint32({o_cmd},true),audC=dv.getUint32({o_aud},true),hof=dv.getUint32({o_hof},true),hsz=dv.getUint32({o_hsz},true),flg=dv.getUint32({o_flg},true),drw=dv.getUint32({o_drw},true);
  if(32+audC+cmdB>len||hof+hsz>len)return;
  if(hsz>0&&hof<32)return;
  const u8=new Uint8Array(mem.buffer),fdv=new DataView(mem.buffer);
  const aBase=ptr+32;for(let i=0;i<audC;i++)playCue(u8[aBase+i]);
  let o=aBase+audC,end=o+cmdB;const dec=new TextDecoder();
  const need=k=>k>=0&&o+k<=end;
  const rU=()=>{{const v=fdv.getUint32(o,true);o+=4;return v;}};
  const rF=()=>{{const v=fdv.getFloat32(o,true);o+=4;return v;}};
  const rM=()=>{{const a=new Float32Array(16);for(let i=0;i<16;i++)a[i]=rF();return a;}};
  const rA=n=>{{const a=new Float32Array(n);for(let i=0;i<n;i++)a[i]=rF();return a;}};
  const rS=()=>{{if(!need(4))return null;const n=rU();if(!need(n))return null;const s=dec.decode(u8.subarray(o,o+n));o+=n;return s;}};
  let cp=null,inSh=false;
  while(o<end){{
    const op=u8[o++];
    if(op===1){{
      const s=[];for(let i=0;i<13;i++){{const src=rS();if(src===null)return;s.push(src);}}
      progs=[mkProg(s[0],s[1]),mkProg(s[2],s[3]),mkProg(s[4],s[5]),mkProg(s[6],s[7]),mkProg(s[0],s[8]),mkProg(s[0],s[9]),mkProg(s[0],s[10]),mkProg(s[11],s[12])];
      instBuf=gl.createBuffer();vA=gl.createVertexArray();
    }}else if(op===2){{bake();allocTargets();}}
    else if(op===3){{
      if(!need(9))return;
      const mid=u8[o++],vc=rU(),ic=rU(),vb=vc*32,ib=ic*2;
      if(vc>65535||ic>1048576||!need(vb+ib))return;
      const vd=new Float32Array(mem.buffer.slice(o,o+vb));o+=vb;
      const id=new Uint16Array(mem.buffer.slice(o,o+ib));o+=ib;
      const vao=gl.createVertexArray();gl.bindVertexArray(vao);
      const vbObj=gl.createBuffer();gl.bindBuffer(34962,vbObj);gl.bufferData(34962,vd,35044);
      const ibObj=gl.createBuffer();gl.bindBuffer(34963,ibObj);gl.bufferData(34963,id,35044);
      gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,5126,false,32,0);
      gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,5126,false,32,12);
      gl.enableVertexAttribArray(2);gl.vertexAttribPointer(2,2,5126,false,32,24);
      meshes[mid]={{vao,ic}};
    }}else if(op===4){{
      if(!need(64))return;
      const lvp=rM();inSh=true;cp=progs[1];gl.bindFramebuffer(36160,fboSh);gl.viewport(0,0,shSz,shSz);
      gl.disable(3042);gl.depthMask(true);gl.enable(2929);gl.clear(256);gl.useProgram(cp);gl.uniformMatrix4fv(uL(cp,"uLvp"),false,lvp);
    }}else if(op===5){{
      if(!need(384))return;
      inSh=false;
      const vp=rM(),ivp=rM(),lvp=rM(),ex_=rF(),ey_=rF(),ez_=rF(),lx=rF(),ly=rF(),lz=rF(),lr=rF(),lg=rF(),lb=rF(),fr=rF(),fg=rF(),fb=rF(),fd=rF(),pu=rF(),tm=rF(),sm=rF(),pp=rA(16),pc=rA(16);
      gl.bindFramebuffer(36160,fboSc);gl.viewport(0,0,fullW,fullH);gl.disable(3042);
      gl.depthMask(true);gl.clearColor(fr,fg,fb,1);gl.disable(2960);gl.colorMask(true,true,true,true);gl.clear(17664);
      const sk=progs[6];gl.disable(2929);gl.depthMask(false);gl.useProgram(sk);gl.bindVertexArray(vA);
      gl.uniformMatrix4fv(uL(sk,"uInvVp"),false,ivp);
      gl.uniform3f(uL(sk,"uEye"),ex_,ey_,ez_);
      gl.uniform3f(uL(sk,"uLd"),lx,ly,lz);
      gl.uniform3f(uL(sk,"uLc"),lr,lg,lb);
      gl.uniform3f(uL(sk,"uFogC"),fr,fg,fb);
      gl.uniform1f(uL(sk,"uTime"),tm);
      gl.uniform1f(uL(sk,"uSkyMode"),sm);
      gl.drawArrays(4,0,3);
      gl.depthMask(true);gl.enable(2929);cp=progs[2];gl.useProgram(cp);
      gl.uniformMatrix4fv(uL(cp,"uVp"),false,vp);
      gl.uniformMatrix4fv(uL(cp,"uLvp"),false,lvp);
      gl.uniform3f(uL(cp,"uEye"),ex_,ey_,ez_);
      gl.uniform3f(uL(cp,"uLd"),lx,ly,lz);
      gl.uniform3f(uL(cp,"uLc"),lr,lg,lb);
      gl.uniform3f(uL(cp,"uFogC"),fr,fg,fb);
      gl.uniform1f(uL(cp,"uFogD"),fd);
      gl.uniform1f(uL(cp,"uPud"),pu);
      gl.uniform1f(uL(cp,"uUseRgbm"),useRgbm);
      gl.uniform1f(uL(cp,"uTime"),tm);
      gl.uniform4fv(uL(cp,"uPtPos[0]"),pp);
      gl.uniform4fv(uL(cp,"uPtCol[0]"),pc);
      const bindT=(u,i,t)=>{{gl.activeTexture(33984+i);gl.bindTexture(3553,t);gl.uniform1i(uL(cp,u),i);}};
      bindT("uTexA",0,texA);bindT("uTexN",1,texN);bindT("uEnv",2,texE);bindT("uShadow",3,texSh);
    }}else if(op===6||op===8||op===11){{
      if(!need(5))return;
      const mid=u8[o++],cnt=rU();
      const nf=op===6?24:20,st=nf*4;
      if(cnt>16384||!need(cnt*st))return;
      const arr=new Float32Array(mem.buffer.slice(o,o+cnt*st));o+=cnt*st;
      const m=meshes[mid];if(!m)continue;
      gl.bindVertexArray(m.vao);bindInst(st,cnt,arr,op!==6||!inSh,op===6&&!inSh);
      gl.drawElementsInstanced(4,m.ic,5123,0,cnt);
    }}else if(op===7){{
      if(!need(104))return;
      const vp=rM(),ex_=rF(),ey_=rF(),ez_=rF(),lx=rF(),ly=rF(),lz=rF(),lr=rF(),lg=rF(),lb=rF(),tm=rF();
      gl.bindFramebuffer(36008,fboSc);gl.bindFramebuffer(36009,fboCp);
      gl.blitFramebuffer(0,0,fullW,fullH,0,0,Math.max(1,fullW>>1),Math.max(1,fullH>>1),16384,9729);
      gl.bindFramebuffer(36160,fboSc);gl.viewport(0,0,fullW,fullH);gl.disable(3042);gl.depthMask(true);gl.enable(2929);
      cp=progs[3];gl.useProgram(cp);
      gl.uniformMatrix4fv(uL(cp,"uVp"),false,vp);
      gl.uniform3f(uL(cp,"uEye"),ex_,ey_,ez_);
      gl.uniform3f(uL(cp,"uLd"),lx,ly,lz);
      gl.uniform3f(uL(cp,"uLc"),lr,lg,lb);
      gl.uniform1f(uL(cp,"uUseRgbm"),useRgbm);
      gl.uniform1f(uL(cp,"uTime"),tm);
      gl.activeTexture(33984);gl.bindTexture(3553,texCp);gl.uniform1i(uL(cp,"uSceneCopy"),0);
      gl.activeTexture(33985);gl.bindTexture(3553,texE);gl.uniform1i(uL(cp,"uEnv"),1);
    }}else if(op===10){{
      if(!need(76))return;
      const vp=rM(),ex_=rF(),ey_=rF(),ez_=rF();
      cp=progs[7];gl.bindFramebuffer(36160,fboSc);gl.viewport(0,0,fullW,fullH);
      gl.enable(2929);gl.depthMask(false);gl.enable(3042);gl.blendFunc(1,1);
      gl.useProgram(cp);gl.uniformMatrix4fv(uL(cp,"uVp"),false,vp);
      gl.uniform3f(uL(cp,"uEye"),ex_,ey_,ez_);
    }}else if(op===12){{
      if(!need(1))return;
      const m=u8[o++];
      if(m===1){{gl.disable(2960);gl.colorMask(true,true,true,true);gl.depthMask(true);gl.clear(256);if(!useRgbm){{gl.enable(3042);gl.blendFunc(770,771);}}}}
      else if(m===2){{gl.disable(3042);gl.enable(2960);gl.stencilFunc(519,1,255);gl.stencilOp(7680,7680,7681);gl.colorMask(false,false,false,false);gl.depthMask(false);}}
      else if(m===3){{gl.disable(3042);gl.enable(2960);gl.stencilFunc(514,1,255);gl.stencilOp(7680,7680,7680);gl.colorMask(true,true,true,true);gl.depthMask(true);}}
      else{{gl.disable(3042);gl.disable(2960);gl.colorMask(true,true,true,true);gl.depthMask(true);}}
    }}else if(op===9){{
      if(!need(24))return;
      const bt=rF(),bs=rF(),xp=rF(),vg=rF(),fl=rF(),ch=rF();
      gl.disable(3042);gl.depthMask(true);gl.disable(2929);gl.bindVertexArray(vA);
      const bw=Math.max(1,fullW>>2),bh=Math.max(1,fullH>>2),bp=progs[4];
      gl.useProgram(bp);gl.viewport(0,0,bw,bh);gl.bindFramebuffer(36160,fboB0);
      gl.activeTexture(33984);gl.bindTexture(3553,texSc);
      gl.uniform1i(uL(bp,"uSrc"),0);gl.uniform1f(uL(bp,"uThresh"),bt);gl.drawArrays(4,0,3);
      gl.uniform1f(uL(bp,"uThresh"),0);
      for(let k=0;k<4;k++){{
        const sx=k<2?(0.75+k*0.85)/bw:(1.5+k*1.75)/bw,sy=k<2?(0.75+k*0.85)/bh:(0.50+k*0.20)/bh;
        gl.uniform2f(uL(bp,"uStep"),sx,sy);
        gl.bindFramebuffer(36160,(k&1)?fboB0:fboB1);gl.bindTexture(3553,(k&1)?texB1:texB0);gl.drawArrays(4,0,3);
      }}
      const fp=progs[5];gl.useProgram(fp);gl.bindFramebuffer(36160,null);gl.viewport(0,0,fullW,fullH);
      gl.activeTexture(33984);gl.bindTexture(3553,texSc);gl.uniform1i(uL(fp,"uScene"),0);
      gl.activeTexture(33985);gl.bindTexture(3553,texB0);gl.uniform1i(uL(fp,"uBloom"),1);
      gl.uniform1f(uL(fp,"uExp"),xp);gl.uniform1f(uL(fp,"uBloomS"),bs);
      gl.uniform1f(uL(fp,"uVig"),vg);gl.uniform1f(uL(fp,"uFlash"),fl);
      gl.uniform1f(uL(fp,"uChroma"),ch);
      gl.drawArrays(4,0,3);
    }}else break;
  }}
  if(hsz>0){{
    let h=null;
    try{{h=JSON.parse(dec.decode(u8.subarray(ptr+hof,ptr+hof+hsz)));}}catch{{return;}}
    if(!h||typeof h!=="object")return;
    shareLine=h.share||"";
    const tx=(i,v)=>{{const e=$(i);if(e)e.textContent=v;}};
    tx("fs-score",h.score);tx("fs-ma-l",h.mlA);tx("fs-ma",h.mA);tx("fs-mb-l",h.mlB);tx("fs-mb",h.mB);tx("fs-status",h.status);
    tx("fs-tel-draws",drw);tx("fs-tel-bake",bakeMs+"ms");tx("fs-tel-dpr",dprCap.toFixed(2));
    tx("fs-tel-sh",shSz+"px");tx("fs-tel-fmt",useRgbm?"RGBM RGBA8":"R11G11B10F");
    root.classList.toggle("fs-over",(flg&{HDR_FLAG_GAME_OVER})!==0);
    root.classList.toggle("fs-win",(flg&{HDR_FLAG_VICTORY})!==0);
    root.classList.toggle("fs-board",(flg&{HDR_FLAG_BOARD_ACTIVE})!==0);
    root.classList.toggle("fs-magnet",(flg&{HDR_FLAG_MAGNET_ACTIVE})!==0);
  }}
}}
function stepFrame(ts){{
  if(lost||!running)return;
  const dt=last?Math.min(50,Math.max(1,ts-last)):16.67;last=ts;
  fSamples.push(dt);if(fSamples.length>60){{
    fSamples.sort((a,b)=>a-b);const p90=fSamples[53];fSamples.length=0;
    const t=$("fs-tel-p90");if(t)t.textContent=p90.toFixed(1)+"ms";
    if(p90>16.4&&dprCap>1.0){{dprCap=Math.max(1.0,dprCap-0.25);shSz=1024;fit();}}
  }}
  pollPad();
  const ip=ex.flagship_input_ptr()>>>0;
  if(!ip||ip+64>mem.buffer.byteLength)return;
  const dv=new DataView(mem.buffer,ip,64);
  const aOut=act|stageReq|(gid===3||(gid>=5&&gid<=11)||gid===13||gid===15||gid===17||(gid>=19&&gid<=53)?keysHeld:gid===12?(keysHeld&{IN_ROLL}):0);
  dv.setUint32(0,aOut,true);dv.setUint32(4,opt,true);
  dv.setFloat32(8,lastPtr[0],true);dv.setFloat32(12,lastPtr[1],true);
  dv.setUint8(16,cellSwap[0]);dv.setUint8(17,cellSwap[1]);dv.setUint8(18,cellSwap[2]);dv.setUint8(19,cellSwap[3]);
  dv.setUint8(21,selCell?selCell[0]:255);dv.setUint8(22,selCell?selCell[1]:255);
  ex.flagship_tick(Math.round(dt*1000));
  const len=ex.flagship_render();
  if(len>0&&len<0xffff0000)exec(ex.flagship_cmd_ptr(),len);
  else if(len>=0xffff0000){{const st=$("fs-status");if(st)st.textContent="Engine overflow ("+len+")";}}
  act=0;stageReq=0;opt&=~{OPT_RESTART};if(gid===4)cellSwap[1]=0;
  raf=requestAnimationFrame(stepFrame);
}}
function gridCell(ev){{
  const r=cv.getBoundingClientRect(),n=+(sc.dataset.grid||8);
  const x=(ev.clientX-r.left)/Math.max(1,r.width),y=(ev.clientY-r.top)/Math.max(1,r.height);
  const pad=0.14;if(x<pad||x>1-pad||y<pad||y>1-pad)return null;
  const c=Math.floor((x-pad)/(1-2*pad)*n),rw=Math.floor((y-pad)/(1-2*pad)*n);
  return(rw>=0&&rw<n&&c>=0&&c<n)?[rw,c]:null;
}}
function towerCell(ev){{
  const r=cv.getBoundingClientRect();
  const x=(ev.clientX-r.left)/Math.max(1,r.width),y=(ev.clientY-r.top)/Math.max(1,r.height);
  const px=0.12,py=0.14;if(x<px||x>1-px||y<py||y>1-py)return null;
  const c=Math.floor((x-px)/(1-2*px)*9),rw=Math.floor((y-py)/(1-2*py)*7);
  return(rw>=0&&rw<7&&c>=0&&c<9)?[rw,c]:null;
}}
function queueSwap(a,b){{if(Math.abs(a[0]-b[0])+Math.abs(a[1]-b[1])===1){{cellSwap=[a[0],a[1],b[0],b[1]];act|={IN_SWAP};}}}}
function bindInput(){{
  const actionKey=(k,sp)=>{{
    if(k==="e"&&gid>={GAME_ID_SERVE}&&gid<={GAME_ID_BEAM})return {IN_SWAP};
    if(sp&&gid==={GAME_ID_SWEEP})return {IN_JUMP};
    return (sp||k==="enter")?(gSw?{IN_SWAP}:{IN_JUMP}):0;
  }};
  const kb=e=>{{
    if(D.activeElement&&/INPUT|TEXTAREA|SELECT/.test(D.activeElement.tagName))return;
    const k=e.key.toLowerCase(),sp=k===" "||e.code==="Space",f=actionKey(k,sp);
    if(k==="arrowleft"||k==="a"||(gid===5&&k==="z")){{act|={IN_LEFT};keysHeld|={IN_LEFT};}}
    else if(k==="arrowright"||k==="d"||(gid===5&&k==="/")){{act|={IN_RIGHT};keysHeld|={IN_RIGHT};}}
    else if(k==="arrowup"||k==="w"){{act|={IN_JUMP};if(gUp)keysHeld|={IN_JUMP};}}
    else if(f){{act|=f;if(gSpH)keysHeld|=f;}}
    else if(k==="arrowdown"||k==="s"){{act|={IN_ROLL};if(gDn)keysHeld|={IN_ROLL};}}
    else if(k==="b")act|={IN_BOARD};
    else if(gid===4&&(k==="1"||k==="2"||k==="3"||k==="4"))cellSwap[1]=+k;
    else if(k==="r")opt|={OPT_RESTART};
    else if(k==="m"){{muted=!muted;const b=$("fs-mute");if(b)b.setAttribute("aria-pressed",String(muted));}}
    else return;
    e.preventDefault();
  }};
  const ku=e=>{{
    const k=e.key.toLowerCase(),sp=k===" "||e.code==="Space",f=actionKey(k,sp);
    if(running&&sp)e.preventDefault();
    if(k==="arrowleft"||k==="a"||(gid===5&&k==="z"))keysHeld&=~{IN_LEFT};
    else if(k==="arrowright"||k==="d"||(gid===5&&k==="/"))keysHeld&=~{IN_RIGHT};
    else if(f&&gSpH)keysHeld&=~f;
    else if(gid===5&&(k==="arrowdown"||k==="s"))keysHeld&=~{IN_ROLL};
    else if(gUp&&(k==="arrowup"||k==="w"))keysHeld&=~{IN_JUMP};
    else if(gDn&&(k==="arrowdown"||k==="s"))keysHeld&=~{IN_ROLL};
  }};
  addEventListener("keydown",kb,{{capture:true,passive:false}});
  addEventListener("keyup",ku,{{capture:true,passive:false}});
  addEventListener("blur",()=>{{keysHeld=0;}});
  const pN=e=>{{const r=cv.getBoundingClientRect();lastPtr=[((e.clientX-r.left)/Math.max(1,r.width))*2-1,((e.clientY-r.top)/Math.max(1,r.height))*2-1];}};
  cv.addEventListener("pointermove",e=>{{
    if(gid===3){{const r=cv.getBoundingClientRect();lastPtr=[((e.clientX-r.left)/Math.max(1,r.width))*2-1,1];}}
    else if(gPtrM)pN(e);
    else if(gid===4){{const tc=towerCell(e);if(tc)selCell=tc;}}
  }});
  cv.addEventListener("pointerdown",e=>{{
    cv.focus({{preventScroll:true}});
    if(gid===3){{const r=cv.getBoundingClientRect();lastPtr=[((e.clientX-r.left)/Math.max(1,r.width))*2-1,1];act|={IN_JUMP};return;}}
    if(gid===7){{pN(e);act|={IN_SWAP};keysHeld|={IN_SWAP};return;}}
    if(gid===14||gid===16||gid===18||gPtrD){{pN(e);act|={IN_SWAP};return;}}
    if(gid===4){{const tc=towerCell(e);if(tc)selCell=tc;act|={IN_SWAP};return;}}
    if(gid===5){{const r=cv.getBoundingClientRect();const x=(e.clientX-r.left)/Math.max(1,r.width);const f=x<0.42?{IN_LEFT}:x>0.58?{IN_RIGHT}:{IN_JUMP};act|=f;keysHeld|=f;return;}}
    if(gid===6){{const r=cv.getBoundingClientRect();const x=(e.clientX-r.left)/Math.max(1,r.width);const f=x<0.38?({IN_LEFT}|{IN_JUMP}):x>0.62?({IN_RIGHT}|{IN_JUMP}):({IN_JUMP}|{IN_SWAP});act|=f|(x>=0.38&&x<=0.62?{IN_BOARD}:0);keysHeld|=f;return;}}
    dragStart={{x:e.clientX,y:e.clientY,cell:gid===2?gridCell(e):null}};
  }});
  cv.addEventListener("pointercancel",()=>{{if(gid===5||gid===6||gid===7)keysHeld=0;}});
  cv.addEventListener("pointerup",e=>{{
    if(gid===5||gid===6||gid===7){{keysHeld=0;return;}}
    if(!dragStart)return;
    const dx=e.clientX-dragStart.x,dy=e.clientY-dragStart.y;
    if(gid===2){{
      const endC=gridCell(e);
      if(dragStart.cell&&endC&&Math.hypot(dx,dy)>18)queueSwap(dragStart.cell,endC);
      else if(dragStart.cell){{if(selCell){{queueSwap(selCell,dragStart.cell);selCell=null;}}else selCell=dragStart.cell;}}
    }}else if(Math.hypot(dx,dy)>24){{
      if(Math.abs(dx)>Math.abs(dy))act|=dx>0?{IN_RIGHT}:{IN_LEFT};
      else act|=dy<0?{IN_JUMP}:{IN_ROLL};
    }}
    dragStart=null;
  }});
  const wire=(id,fn)=>{{const e=$(id);if(e)e.addEventListener("click",fn);}};
  wire("fs-mute",()=>{{muted=!muted;$("fs-mute").setAttribute("aria-pressed",String(muted));}});
  wire("fs-cvd",()=>{{opt^={OPT_CVD_SAFE};$("fs-cvd").setAttribute("aria-pressed",String((opt&{OPT_CVD_SAFE})!==0));}});
  wire("fs-restart",()=>{{opt|={OPT_RESTART};}});
  wire("fs-next",()=>{{stageReq={IN_STAGE_NEXT};}});
  wire("fs-share",()=>{{if(navigator.clipboard&&shareLine)navigator.clipboard.writeText(shareLine).catch(()=>{{}});}});
  cv.addEventListener("webglcontextlost",e=>{{e.preventDefault();lost=true;cancelAnimationFrame(raf);}});
  cv.addEventListener("webglcontextrestored",()=>{{lost=false;if(ex){{const day=Math.floor(Date.now()/86400000);if(ex.flagship_init(gid,day,fullW,fullH,opt)===0)raf=requestAnimationFrame(stepFrame);}}}});
  addEventListener("resize",fit);
}}
async function start(){{
  if(running)return;
  if(!wasmUrl||!/^sha(256|384|512)-[A-Za-z0-9+/=]+$/.test(wasmSri))throw new Error("missing wasm/sri");
  const st=$("fs-status");if(st)st.textContent="Loading WebGL2 PBR engine...";
  const res=await fetch(wasmUrl,{{integrity:wasmSri,credentials:"same-origin"}});
  if(!res.ok)throw new Error("wasm fetch failed");
  const buf=await res.arrayBuffer();
  const mod=await WebAssembly.instantiate(buf,{{}});
  ex=mod.instance.exports;mem=ex.memory;fit();
  const day=Math.floor(Date.now()/86400000);
  if(ex.flagship_init(gid,day,fullW,fullH,opt)!==0)throw new Error("init failed");
  bindInput();running=true;starting=false;cv.focus({{preventScroll:true}});last=0;raf=requestAnimationFrame(stepFrame);
}}
const btn=$("fs-start");if(btn)btn.addEventListener("click",()=>{{btn.classList.add("fs-hidden");btn.blur();cv.focus({{preventScroll:true}});starting=true;start().catch(()=>{{starting=false;const s=$("fs-status");if(s)s.textContent="Failed to initialize engine.";}});}});
}})();
"#
    )
}

#[cfg(test)]
mod tests {
    use super::emit_boot_js;

    #[test]
    fn action_keys_match_game_controls_on_press_and_release() {
        use crate::core::protocol::{GAME_ID_BEAM, GAME_ID_SERVE, GAME_ID_SWEEP, IN_JUMP, IN_SWAP};

        let js = emit_boot_js();
        // Games 46 through 50 add E. Sweep alone changes Space to reveal.
        assert!(js.contains(&format!(
            r#"if(k==="e"&&gid>={GAME_ID_SERVE}&&gid<={GAME_ID_BEAM})return {IN_SWAP};"#
        )));
        assert!(js.contains(&format!(
            r#"if(sp&&gid==={GAME_ID_SWEEP})return {IN_JUMP};"#
        )));
        // Enter and other games retain their previous swap or jump action.
        assert!(js.contains("gSw=gid===4||(gid>=6&&gid!==13)"));
        assert!(js.contains(&format!(
            r#"return (sp||k==="enter")?(gSw?{IN_SWAP}:{IN_JUMP}):0;"#
        )));
        assert_eq!(js.matches("f=actionKey(k,sp)").count(), 2);
        assert!(js.contains("else if(f){act|=f;if(gSpH)keysHeld|=f;}"));
        assert!(js.contains("else if(f&&gSpH)keysHeld&=~f;"));
    }

    #[test]
    fn boot_js_enforces_sri_and_command_buffer_bounds() {
        let js = emit_boot_js();
        assert!(js.contains("if(len<32)return;"));
        assert!(js.contains("if(32+audC+cmdB>len||hof+hsz>len)return;"));
        assert!(js.contains("/^sha(256|384|512)-[A-Za-z0-9+/=]+$/.test(wasmSri)"));
        assert!(js.contains("if(!res.ok)throw new Error(\"wasm fetch failed\");"));
        assert!(js.contains("cv.tabIndex=0;"));
        assert!(js.contains("e.code===\"Space\""));
        assert!(js.contains("addEventListener(\"keypress\",noScr"));
        assert!(js.contains("if(!ptr||ptr+len>bl)return;"));
        assert!(js.contains("if(!ip||ip+64>mem.buffer.byteLength)return;"));
        assert!(js.contains("if(!need(384))return;"));
        assert!(js.contains("if(ex.flagship_init(gid,day,fullW,fullH,opt)!==0)"));
        assert!(js.contains("gid===13||gid===15||gid===17||(gid>=19&&gid<=53)?keysHeld:gid===12?"));
    }
}
