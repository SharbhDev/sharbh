//! Build-time pure-Rust `boot.js` emitter (`<= 12,288 B` gz, zero `el.style.*`).

use crate::core::protocol::{
    FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader, HDR_FLAG_BOARD_ACTIVE,
    HDR_FLAG_GAME_OVER, HDR_FLAG_MAGNET_ACTIVE, HDR_FLAG_VICTORY, IN_BOARD, IN_JUMP, IN_LEFT,
    IN_RIGHT, IN_ROLL, IN_STAGE_NEXT, IN_SWAP, OPT_CVD_SAFE, OPT_REDUCED_MOTION, OPT_RESTART,
};
use core::mem::offset_of;

/// Emit the self-contained WebGL2 multi-pass PBR bootstrap script.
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
const cv=$("fs-canvas"),root=$("fs-root");
if(!cv||!root)return;
const gl=cv.getContext("webgl2",{{antialias:false,alpha:false,powerPreference:"high-performance"}});
if(!gl){{const s=$("fs-status");if(s)s.textContent="WebGL2 unavailable on this browser.";return;}}
const hasF=!!gl.getExtension("EXT_color_buffer_float");
const hasL=!!gl.getExtension("OES_texture_float_linear");
const useRgbm=(hasF&&hasL)?0:1;
let ex=null,mem=null,act=0,opt=matchMedia("(prefers-reduced-motion:reduce)").matches?{OPT_REDUCED_MOTION}:0;
let muted=false,ac=null,raf=0,last=0,lost=false,running=false,bakeMs=0,dprCap=Math.min(devicePixelRatio||1,1.75),shSz=1024;
let fSamples=[],selCell=null,dragStart=null,shareLine="",lastPtr=[0,0],cellSwap=[0,0,0,0],stageReq=0,padPrev=0,keysHeld=0;
let progs=[],meshes=[],instBuf=null,fboSh=null,texSh=null,fboSc=null,texSc=null,depSc=null,fboCp=null,texCp=null,fboB0=null,texB0=null,fboB1=null,texB1=null;
let texA=null,texN=null,texE=null,fullW=960,fullH=540,vA=0;
function mkProg(vs,fs){{
  const s=(t,src)=>{{const o=gl.createShader(t);gl.shaderSource(o,src);gl.compileShader(o);return o;}};
  const p=gl.createProgram();gl.attachShader(p,s(35633,vs));gl.attachShader(p,s(35632,fs));gl.linkProgram(p);return p;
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
  const w=fullW,h=fullH,fmt=useRgbm?32856:34842,typ=useRgbm?5121:5131;
  if(texSh)gl.deleteTexture(texSh);if(fboSh)gl.deleteFramebuffer(fboSh);
  texSh=mkTex(shSz,shSz,33190,6402,5125,false);fboSh=gl.createFramebuffer();
  gl.bindFramebuffer(36160,fboSh);gl.framebufferTexture2D(36160,36096,3553,texSh,0);
  if(texSc)gl.deleteTexture(texSc);if(depSc)gl.deleteTexture(depSc);if(fboSc)gl.deleteFramebuffer(fboSc);
  texSc=mkTex(w,h,fmt,6408,typ,true);depSc=mkTex(w,h,33190,6402,5125,false);fboSc=mkFbo(texSc,depSc);
  const cw=Math.max(1,w>>1),ch=Math.max(1,h>>1),bw=Math.max(1,w>>2),bh=Math.max(1,h>>2);
  if(texCp)gl.deleteTexture(texCp);if(fboCp)gl.deleteFramebuffer(fboCp);
  texCp=mkTex(cw,ch,fmt,6408,typ,true);fboCp=mkFbo(texCp,null);
  if(texB0)gl.deleteTexture(texB0);if(fboB0)gl.deleteFramebuffer(fboB0);
  if(texB1)gl.deleteTexture(texB1);if(fboB1)gl.deleteFramebuffer(fboB1);
  texB0=mkTex(bw,bh,fmt,6408,typ,true);fboB0=mkFbo(texB0,null);
  texB1=mkTex(bw,bh,fmt,6408,typ,true);fboB1=mkFbo(texB1,null);
  gl.bindFramebuffer(36160,null);
}}
function bake(){{
  const t0=performance.now(),p=progs[0],f=gl.createFramebuffer(),vao=gl.createVertexArray();
  const sz=512,mk=()=>{{const t=mkTex(sz,sz,32856,6408,5121,true);gl.texParameteri(3553,10242,10497);gl.texParameteri(3553,10243,10497);return t;}};
  texA=mk();texN=mk();texE=mkTex(256,128,32856,6408,5121,true);
  gl.useProgram(p);gl.bindVertexArray(vao);gl.bindFramebuffer(36160,f);gl.disable(2929);
  const u=gl.getUniformLocation(p,"uMode");
  const run=(tex,w,h,m)=>{{gl.viewport(0,0,w,h);gl.framebufferTexture2D(36160,36064,3553,tex,0);gl.uniform1f(u,m);gl.drawArrays(4,0,3);}};
  run(texA,sz,sz,0);run(texN,sz,sz,1);run(texE,256,128,2);
  gl.bindTexture(3553,texA);gl.generateMipmap(3553);gl.bindTexture(3553,texN);gl.generateMipmap(3553);
  gl.bindFramebuffer(36160,null);gl.deleteFramebuffer(f);gl.deleteVertexArray(vao);
  bakeMs=Math.round((performance.now()-t0)*10)/10;
}}
function fit(){{
  const r=cv.getBoundingClientRect();
  fullW=Math.max(320,Math.round(r.width*dprCap));fullH=Math.max(200,Math.round(r.height*dprCap));
  if(cv.width!==fullW||cv.height!==fullH){{cv.width=fullW;cv.height=fullH;allocTargets();if(ex)ex.flagship_resize(fullW,fullH);}}
}}
function playCue(id){{
  if(muted)return;if(!ac){{const A=window.AudioContext||window.webkitAudioContext;if(!A)return;ac=new A();}}
  if(ac.state==="suspended")ac.resume().catch(()=>{{}});
  const t=ac.currentTime,o=ac.createOscillator(),g=ac.createGain();
  const hz=[0,120,260,340,180,587,440,145,92,420,160,523,659,784,880][id]||320;
  o.type=id===8||id===7?"sawtooth":(id>=11?"triangle":"sine");
  o.frequency.setValueAtTime(hz,t);o.frequency.exponentialRampToValueAtTime(id>=11?hz*1.5:hz*0.6,t+0.11);
  g.gain.setValueAtTime(0.08,t);g.gain.exponentialRampToValueAtTime(0.001,t+0.12);
  o.connect(g);g.connect(ac.destination);o.start(t);o.stop(t+0.13);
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
function bindInst(matLoc,colLoc,cnt,arr){{
  gl.bindBuffer(34962,instBuf);gl.bufferData(34962,arr,35048);
  for(let k=0;k<4;k++){{gl.enableVertexAttribArray(matLoc+k);gl.vertexAttribPointer(matLoc+k,4,5126,false,80,k*16);gl.vertexAttribDivisor(matLoc+k,1);}}
  gl.enableVertexAttribArray(colLoc);gl.vertexAttribPointer(colLoc,4,5126,false,80,64);gl.vertexAttribDivisor(colLoc,1);
}}
function exec(ptr,len){{
  if(len<32)return;
  const dv=new DataView(mem.buffer,ptr,len);
  if(dv.getUint32({o_mag},true)!=={FLAGSHIP_MAGIC}||dv.getUint32({o_ver},true)!=={FLAGSHIP_ABI_VERSION})return;
  const cmdB=dv.getUint32({o_cmd},true),audC=dv.getUint32({o_aud},true),hof=dv.getUint32({o_hof},true),hsz=dv.getUint32({o_hsz},true),flg=dv.getUint32({o_flg},true),drw=dv.getUint32({o_drw},true);
  if(32+audC+cmdB>len||hof+hsz>len)return;
  const aBase=ptr+32;for(let i=0;i<audC;i++)playCue(new Uint8Array(mem.buffer,aBase+i,1)[0]);
  let o=aBase+audC,end=o+cmdB;const dec=new TextDecoder();
  const rU=()=>{{const v=new DataView(mem.buffer).getUint32(o,true);o+=4;return v;}};
  const rF=()=>{{const v=new DataView(mem.buffer).getFloat32(o,true);o+=4;return v;}};
  const rM=()=>{{const a=new Float32Array(16);for(let i=0;i<16;i++)a[i]=rF();return a;}};
  const rS=()=>{{const n=rU();const s=dec.decode(new Uint8Array(mem.buffer,o,n));o+=n;return s;}};
  let cp=null;
  while(o<end){{
    const op=new Uint8Array(mem.buffer,o,1)[0];o++;
    if(op===1){{
      const s0=rS(),s1=rS(),s2=rS(),s3=rS(),s4=rS(),s5=rS(),s6=rS(),s7=rS(),s8=rS(),s9=rS();
      progs=[mkProg(s0,s1),mkProg(s2,s3),mkProg(s4,s5),mkProg(s6,s7),mkProg(s0,s8),mkProg(s0,s9)];
      instBuf=gl.createBuffer();vA=gl.createVertexArray();
    }}else if(op===2){{bake();allocTargets();}}
    else if(op===3){{
      const mid=new Uint8Array(mem.buffer,o,1)[0];o++;const vc=rU(),ic=rU();
      const vd=new Float32Array(mem.buffer.slice(o,o+vc*32));o+=vc*32;
      const id=new Uint16Array(mem.buffer.slice(o,o+ic*2));o+=ic*2;
      const vao=gl.createVertexArray();gl.bindVertexArray(vao);
      const vb=gl.createBuffer();gl.bindBuffer(34962,vb);gl.bufferData(34962,vd,35044);
      const ib=gl.createBuffer();gl.bindBuffer(34963,ib);gl.bufferData(34963,id,35044);
      gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,5126,false,32,0);
      gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,5126,false,32,12);
      gl.enableVertexAttribArray(2);gl.vertexAttribPointer(2,2,5126,false,32,24);
      meshes[mid]={{vao,ic}};
    }}else if(op===4){{
      const lvp=rM();cp=progs[1];gl.bindFramebuffer(36160,fboSh);gl.viewport(0,0,shSz,shSz);
      gl.enable(2929);gl.clear(256);gl.useProgram(cp);gl.uniformMatrix4fv(gl.getUniformLocation(cp,"uLvp"),false,lvp);
    }}else if(op===5){{
      const vp=rM(),lvp=rM(),ex_=rF(),ey_=rF(),ez_=rF(),lx=rF(),ly=rF(),lz=rF(),lr=rF(),lg=rF(),lb=rF(),fr=rF(),fg=rF(),fb=rF(),fd=rF(),pu=rF();
      cp=progs[2];gl.bindFramebuffer(36160,fboSc);gl.viewport(0,0,fullW,fullH);
      gl.enable(2929);gl.clearColor(fr,fg,fb,1);gl.clear(16640);gl.useProgram(cp);
      gl.uniformMatrix4fv(gl.getUniformLocation(cp,"uVp"),false,vp);
      gl.uniformMatrix4fv(gl.getUniformLocation(cp,"uLvp"),false,lvp);
      gl.uniform3f(gl.getUniformLocation(cp,"uEye"),ex_,ey_,ez_);
      gl.uniform3f(gl.getUniformLocation(cp,"uLd"),lx,ly,lz);
      gl.uniform3f(gl.getUniformLocation(cp,"uLc"),lr,lg,lb);
      gl.uniform3f(gl.getUniformLocation(cp,"uFogC"),fr,fg,fb);
      gl.uniform1f(gl.getUniformLocation(cp,"uFogD"),fd);
      gl.uniform1f(gl.getUniformLocation(cp,"uPud"),pu);
      gl.uniform1f(gl.getUniformLocation(cp,"uUseRgbm"),useRgbm);
      const bindT=(u,i,t)=>{{gl.activeTexture(33984+i);gl.bindTexture(3553,t);gl.uniform1i(gl.getUniformLocation(cp,u),i);}};
      bindT("uTexA",0,texA);bindT("uTexN",1,texN);bindT("uEnv",2,texE);bindT("uShadow",3,texSh);
    }}else if(op===6||op===8){{
      const mid=new Uint8Array(mem.buffer,o,1)[0];o++;const cnt=rU();
      const arr=new Float32Array(mem.buffer.slice(o,o+cnt*80));o+=cnt*80;
      const m=meshes[mid];if(m&&cnt>0){{gl.bindVertexArray(m.vao);bindInst(3,7,cnt,arr);gl.drawElementsInstanced(4,m.ic,5123,0,cnt);}}
    }}else if(op===7){{
      gl.bindFramebuffer(36008,fboSc);gl.bindFramebuffer(36009,fboCp);
      gl.blitFramebuffer(0,0,fullW,fullH,0,0,Math.max(1,fullW>>1),Math.max(1,fullH>>1),16384,9729);
      const vp=rM(),ex_=rF(),ey_=rF(),ez_=rF(),lx=rF(),ly=rF(),lz=rF();
      cp=progs[3];gl.bindFramebuffer(36160,fboSc);gl.viewport(0,0,fullW,fullH);gl.useProgram(cp);
      gl.uniformMatrix4fv(gl.getUniformLocation(cp,"uVp"),false,vp);
      gl.uniform3f(gl.getUniformLocation(cp,"uEye"),ex_,ey_,ez_);
      gl.uniform3f(gl.getUniformLocation(cp,"uLd"),lx,ly,lz);
      gl.uniform1f(gl.getUniformLocation(cp,"uUseRgbm"),useRgbm);
      gl.activeTexture(33984);gl.bindTexture(3553,texCp);gl.uniform1i(gl.getUniformLocation(cp,"uSceneCopy"),0);
      gl.activeTexture(33985);gl.bindTexture(3553,texE);gl.uniform1i(gl.getUniformLocation(cp,"uEnv"),1);
    }}else if(op===9){{
      const bt=rF(),bs=rF(),xp=rF(),vg=rF(),fl=rF();
      const bw=Math.max(1,fullW>>2),bh=Math.max(1,fullH>>2);
      gl.bindVertexArray(vA);gl.disable(2929);
      const bp=progs[4];gl.useProgram(bp);gl.viewport(0,0,bw,bh);
      gl.bindFramebuffer(36160,fboB0);gl.activeTexture(33984);gl.bindTexture(3553,texSc);
      gl.uniform1i(gl.getUniformLocation(bp,"uSrc"),0);gl.uniform1f(gl.getUniformLocation(bp,"uThresh"),bt);gl.drawArrays(4,0,3);
      gl.uniform1f(gl.getUniformLocation(bp,"uThresh"),0);gl.uniform2f(gl.getUniformLocation(bp,"uStep"),1.5/bw,1.5/bh);
      gl.bindFramebuffer(36160,fboB1);gl.bindTexture(3553,texB0);gl.drawArrays(4,0,3);
      gl.bindFramebuffer(36160,fboB0);gl.bindTexture(3553,texB1);gl.drawArrays(4,0,3);
      const fp=progs[5];gl.useProgram(fp);gl.bindFramebuffer(36160,null);gl.viewport(0,0,fullW,fullH);
      gl.activeTexture(33984);gl.bindTexture(3553,texSc);gl.uniform1i(gl.getUniformLocation(fp,"uScene"),0);
      gl.activeTexture(33985);gl.bindTexture(3553,texB0);gl.uniform1i(gl.getUniformLocation(fp,"uBloom"),1);
      gl.uniform1f(gl.getUniformLocation(fp,"uExp"),xp);gl.uniform1f(gl.getUniformLocation(fp,"uBloomS"),bs);
      gl.uniform1f(gl.getUniformLocation(fp,"uVig"),vg);gl.uniform1f(gl.getUniformLocation(fp,"uFlash"),fl);
      gl.drawArrays(4,0,3);
    }}else break;
  }}
  if(hsz>0){{
    const h=JSON.parse(dec.decode(new Uint8Array(mem.buffer,ptr+hof,hsz)));
    shareLine=h.share||"";
    const tx=(i,v)=>{{const e=$(i);if(e)e.textContent=v;}};
    tx("fs-score",h.score);tx("fs-ma-l",h.mlA);tx("fs-ma",h.mA);tx("fs-mb-l",h.mlB);tx("fs-mb",h.mB);tx("fs-status",h.status);
    tx("fs-tel-draws",drw);tx("fs-tel-bake",bakeMs+"ms");tx("fs-tel-dpr",dprCap.toFixed(2));
    tx("fs-tel-sh",shSz+"px");tx("fs-tel-fmt",useRgbm?"RGBM RGBA8":"RGBA16F");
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
    if(p90>17.5&&dprCap>1.0){{dprCap=Math.max(1.0,dprCap-0.25);shSz=512;fit();}}
  }}
  pollPad();
  const ip=ex.flagship_input_ptr(),dv=new DataView(mem.buffer,ip,64);
  const aOut=act|stageReq|(gid===3||gid===5?keysHeld:0);
  dv.setUint32(0,aOut,true);dv.setUint32(4,opt,true);
  dv.setFloat32(8,lastPtr[0],true);dv.setFloat32(12,lastPtr[1],true);
  dv.setUint8(16,cellSwap[0]);dv.setUint8(17,cellSwap[1]);dv.setUint8(18,cellSwap[2]);dv.setUint8(19,cellSwap[3]);
  dv.setUint8(21,selCell?selCell[0]:255);dv.setUint8(22,selCell?selCell[1]:255);
  ex.flagship_tick(Math.round(dt*1000));
  const len=ex.flagship_render();
  if(len>0&&len<0xffff0000)exec(ex.flagship_cmd_ptr(),len);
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
  const kb=e=>{{
    const k=e.key.toLowerCase();
    if(k==="arrowleft"||k==="a"||(gid===5&&k==="z")){{act|={IN_LEFT};keysHeld|={IN_LEFT};}}
    else if(k==="arrowright"||k==="d"||(gid===5&&k==="/")){{act|={IN_RIGHT};keysHeld|={IN_RIGHT};}}
    else if(k==="arrowup"||k==="w")act|={IN_JUMP};
    else if(k===" "||k==="enter"){{const f=gid===4?{IN_SWAP}:{IN_JUMP};act|=f;if(gid===5)keysHeld|=f;}}
    else if(k==="arrowdown"||k==="s"){{act|={IN_ROLL};if(gid===5)keysHeld|={IN_ROLL};}}
    else if(k==="b")act|={IN_BOARD};
    else if(gid===4&&(k==="1"||k==="2"||k==="3"||k==="4"))cellSwap[1]=+k;
    else if(k==="r")opt|={OPT_RESTART};
    else if(k==="m"){{muted=!muted;const b=$("fs-mute");if(b)b.setAttribute("aria-pressed",String(muted));}}
    else return;
    e.preventDefault();
  }};
  const ku=e=>{{
    const k=e.key.toLowerCase();
    if(k==="arrowleft"||k==="a"||(gid===5&&k==="z"))keysHeld&=~{IN_LEFT};
    else if(k==="arrowright"||k==="d"||(gid===5&&k==="/"))keysHeld&=~{IN_RIGHT};
    else if(gid===5&&(k===" "||k==="enter"))keysHeld&=~{IN_JUMP};
    else if(gid===5&&(k==="arrowdown"||k==="s"))keysHeld&=~{IN_ROLL};
  }};
  addEventListener("keydown",kb);
  addEventListener("keyup",ku);
  addEventListener("blur",()=>{{keysHeld=0;}});
  cv.addEventListener("pointermove",e=>{{
    if(gid===3){{const r=cv.getBoundingClientRect();lastPtr=[((e.clientX-r.left)/Math.max(1,r.width))*2-1,1];}}
    else if(gid===4){{const tc=towerCell(e);if(tc)selCell=tc;}}
  }});
  cv.addEventListener("pointerdown",e=>{{
    if(gid===3){{const r=cv.getBoundingClientRect();lastPtr=[((e.clientX-r.left)/Math.max(1,r.width))*2-1,1];act|={IN_JUMP};return;}}
    if(gid===4){{const tc=towerCell(e);if(tc)selCell=tc;act|={IN_SWAP};return;}}
    if(gid===5){{const r=cv.getBoundingClientRect();const x=(e.clientX-r.left)/Math.max(1,r.width);const f=x<0.42?{IN_LEFT}:x>0.58?{IN_RIGHT}:{IN_JUMP};act|=f;keysHeld|=f;return;}}
    dragStart={{x:e.clientX,y:e.clientY,cell:gid===2?gridCell(e):null}};
  }});
  cv.addEventListener("pointercancel",()=>{{if(gid===5)keysHeld=0;}});
  cv.addEventListener("pointerup",e=>{{
    if(gid===5){{keysHeld=0;return;}}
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
  cv.addEventListener("webglcontextrestored",()=>{{lost=false;if(ex){{const day=Math.floor(Date.now()/86400000);ex.flagship_init(gid,day,fullW,fullH,opt);raf=requestAnimationFrame(stepFrame);}}}});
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
  ex.flagship_init(gid,day,fullW,fullH,opt);
  bindInput();running=true;last=0;raf=requestAnimationFrame(stepFrame);
}}
const btn=$("fs-start");if(btn)btn.addEventListener("click",()=>{{btn.classList.add("fs-hidden");start().catch(()=>{{const s=$("fs-status");if(s)s.textContent="Failed to initialize engine.";}});}});
}})();
"#
    )
}

#[cfg(test)]
mod tests {
    use super::emit_boot_js;

    #[test]
    fn boot_js_enforces_sri_and_command_buffer_bounds() {
        let js = emit_boot_js();
        assert!(js.contains("if(len<32)return;"));
        assert!(js.contains("if(32+audC+cmdB>len||hof+hsz>len)return;"));
        assert!(js.contains("/^sha(256|384|512)-[A-Za-z0-9+/=]+$/.test(wasmSri)"));
        assert!(js.contains("if(!res.ok)throw new Error(\"wasm fetch failed\");"));
    }
}
