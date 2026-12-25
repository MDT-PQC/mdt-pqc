import {randomBytes,createHash,sign,verify} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {createOffer,answerOffer,PROFILES} from './session41.js';
import {frame,copyRoots,clearRoots,validateTime,validateContext} from './strict/temporal.js';
const DOMAIN='MDT-PQC/4.1/transport', MAGIC=Buffer.from('MDR1'), HEAD=41, SIG=3373;
const REQ=1,OFFER=2,RESPONSE=3,ACK=4,DATA=5;
const hash=(...parts)=>createHash('sha256').update(frame(parts)).digest();
const u32=n=>{const b=Buffer.alloc(4);b.writeUInt32BE(n);return b};
const t64=n=>{validateTime(n);const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b};
const num=b=>{const n=Number(b.readBigUInt64BE());validateTime(n);return n};
function envelope(type,g,nonce,body){return Buffer.concat([MAGIC,Buffer.from([type]),u32(g),nonce,body])}
function parse(raw){
 if(!(raw instanceof Uint8Array)||raw.byteLength<HEAD||raw.byteLength>HEAD+65536+89)throw Error('wire size');
 const b=Buffer.from(raw);if(!b.subarray(0,4).equals(MAGIC))throw Error('wire version');
 const type=b[4],g=b.readUInt32BE(5),nonce=b.subarray(9,41),body=b.subarray(HEAD);
 const lengths={[REQ]:8+SIG,[OFFER]:8+32+1206+44+SIG,[RESPONSE]:1088+32+SIG,[ACK]:32};
 if(!g||!(type===DATA?body.length>=89&&body.length<=65536+89:body.length===lengths[type]))throw Error('wire framing');
 return {type,g,nonce,body,raw:b};
}
function pubId(p){
 if(p?.sigPQ?.type!=='public'||p.sigPQ.asymmetricKeyType!=='ml-dsa-65'||p.sigEC?.type!=='public'||p.sigEC.asymmetricKeyType!=='ed25519')throw Error('pinned identity');
 return hash(p.sigPQ.export({type:'spki',format:'der'}),p.sigEC.export({type:'spki',format:'der'}));
}
function signed(id,body){return Buffer.concat([sign(null,body,id.private.sigPQ),sign(null,body,id.private.sigEC)])}
function verified(peer,body,s){return s.length===SIG&&verify(null,body,peer.sigPQ,s.subarray(0,3309))&&verify(null,body,peer.sigEC,s.subarray(3309))}
function bind(c,g,n,created){return frame([DOMAIN,'rekey-request',c.context,c.mode,c.pad?'padding-v1':'no-padding',c.sender,c.receiver,u32(g),n,t64(created)])}
function scope(request){return 'v41:'+hash(request).toString('hex')}
function same(p,x){return x&&p.g===x.g&&p.nonce.equals(x.nonce)}
function checkPair(p,kind,g,n){if(p.type!==kind||p.g!==g||!p.nonce.equals(n))throw Error('unexpected handshake')}
const buckets=[256,512,1024,2048,4096,8192,16384,32768,65536];
export function pack(input,pad=true){
 if(!(input instanceof Uint8Array)||input.byteLength>65532)throw Error('payload size');
 const n=input.byteLength+4,size=pad?buckets.find(x=>x>=n):n;
 const b=Buffer.alloc(size);b.writeUInt32BE(input.byteLength);b.set(input,4);return b
}
export function unpack(b,pad=true){
 if(!Buffer.isBuffer(b)||b.length<4)throw Error('padding');const n=b.readUInt32BE();
 if(n>b.length-4||(pad?buckets.find(x=>x>=n+4)!==b.length:n+4!==b.length))throw Error('padding');
 // Canonical zero padding. The entire padded plaintext is authenticated.
 if(b.subarray(n+4).some(x=>x!==0))throw Error('padding');
 return Buffer.from(b.subarray(4,n+4));
}
function config(o,role){
 validateContext(o.context);if(!Object.hasOwn(PROFILES,o.mode??'balanced'))throw Error('profile');
 if(!o.factor||typeof o.factor.derive!=='function')throw Error('factor required');if(o.pad!==undefined&&typeof o.pad!=='boolean')throw Error('padding policy');
 const a=pubId(o.identity.public),b=pubId(o.peer);if(a.equals(b))throw Error('self');
 return {...o,mode:o.mode??'balanced',roots:copyRoots(o.roots),pad:o.pad??true,clock:o.clock??Date.now,mono:o.mono??(()=>performance.now()),sender:role==='send'?a:b,receiver:role==='send'?b:a}
}
function offerBytes(o){return Buffer.concat([t64(o.created),o.nonce,o.pq,o.ec,o.signature])}
function readOffer(b,mode){return {mode,created:num(b),nonce:b.subarray(8,40),pq:b.subarray(40,1246),ec:b.subarray(1246,1290),signature:b.subarray(1290)}}
function responseBytes(x){return Buffer.concat([x.pq,x.ec,x.signature])}
function readResponse(b){return {pq:b.subarray(0,1088),ec:b.subarray(1088,1120),signature:b.subarray(1120)}}
const configs=new WeakMap(),closed=new WeakSet();const cfg=x=>configs.get(x);
class Base {
  #last=null;constructor(o,role){configs.set(this,config(o,role))}
 get dead(){return closed.has(this)}
 now(){if(this.dead)throw Error('closed');const n=cfg(this).clock();validateTime(n);if(this.#last!==null&&n<this.#last)throw Error('clock rollback');this.#last=n;return n}
 close(){if(!this.dead){closed.add(this);clearRoots(cfg(this).roots)}}
}
export class Receiver extends Base{
 #g=0;#pending;#active;#old;#timer;
 constructor(o){super(o,'receive');this.#timer=setInterval(()=>this.#prune(),1000);this.#timer.unref()}
 #prune(){const m=cfg(this).mono();if(this.#pending&&m>=this.#pending.deadline){this.#pending.offer.close();this.#pending=null}for(const k of ['old','active']){const x=k==='old'?this.#old:this.#active;if(x&&m>=x.deadline){x.rx.close();if(k==='old')this.#old=null;else this.#active=null}}}
 get generation(){return this.#g}
 handle(raw){
  const now=this.now();this.#prune();const p=parse(raw),c=cfg(this),m=c.mono();
  if(p.type===REQ){
   const t=num(p.body);if(Math.abs(t-now)>5000||!verified(c.peer,bind(c,p.g,p.nonce,t),p.body.subarray(8)))throw Error('request auth/time');
   if(same(p,this.#pending)&&p.raw.equals(this.#pending.request))return Buffer.from(this.#pending.wire);
   if(same(p,this.#active)&&p.raw.equals(this.#active.request))return Buffer.from(this.#active.offerWire);
   if(p.g!==this.#g+1||this.#pending)throw Error('generation or pending');
   const context=scope(p.raw),offer=createOffer(c.identity,c.peer,{context,mode:c.mode,now});
   const wire=envelope(OFFER,p.g,p.nonce,offerBytes(offer.offer));
   this.#pending={g:p.g,nonce:p.nonce,request:p.raw,offer,wire,deadline:m+15000,born:now,mono:m};return Buffer.from(wire)
  }
  if(p.type===RESPONSE){
   if(same(p,this.#active)&&p.raw.equals(this.#active.response))return Buffer.from(this.#active.ack);
   const h=this.#pending;if(!same(p,h))throw Error('unexpected response');
   this.#pending=null;let result;
   try{result=h.offer.accept(readResponse(p.body),c.roots,{now,factor:c.factor})}finally{h.offer.close()}
   if(this.#old)this.#old.rx.close();
   this.#old=this.#active;
   if(this.#old)this.#old.deadline=Math.min(this.#old.deadline,m+10000);
   this.#g=p.g;const ack=envelope(ACK,p.g,p.nonce,result.ack);
   this.#active={g:p.g,nonce:p.nonce,rx:result.receiver,ack,request:h.request,offerWire:h.wire,response:p.raw,deadline:h.mono+60000};return Buffer.from(ack)
  }
  if(p.type===DATA){
   const x=same(p,this.#active)?this.#active:same(p,this.#old)?this.#old:null;
   if(!x)throw Error('unknown retired generation');
   const padded=x.rx.open(p.body,{now});try{return unpack(padded,c.pad)}finally{padded.fill(0)}
  }
  throw Error('unexpected type')
 }
 close(){if(this.dead)return;clearInterval(this.#timer);this.#pending?.offer.close();this.#active?.rx.close();this.#old?.rx.close();this.#pending=this.#active=this.#old=null;super.close()}
}
export class Sender extends Base{
 #g=0;#current;#busy=false;#timer;#limit;#interval;
 constructor(o){super(o,'send');this.#limit=o.rekeyEvery??PROFILES[cfg(this).mode].cap;this.#interval=o.rekeyMs??45000;
  if(!Number.isInteger(this.#limit)||this.#limit<1||this.#limit>PROFILES[cfg(this).mode].cap||!Number.isInteger(this.#interval)||this.#interval<1000||this.#interval>45000){super.close();throw Error('rekey policy')}
  this.#timer=setInterval(()=>{if(this.#current&&cfg(this).mono()>=this.#current.mono+60000){this.#current.tx.close();this.#current=null}},1000);this.#timer.unref()
 }
 get generation(){return this.#g}
 async #exchange(send,wire){let error;for(let i=0;i<3;i++){let timer;try{const r=await Promise.race([Promise.resolve().then(()=>send(Buffer.from(wire))),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('exchange timeout')),2000)})]);return parse(r)}catch(e){error=e}finally{clearTimeout(timer)}}throw Error('handshake transport failed',{cause:error})}
 async #rotate(exchange){
  const c=cfg(this),now=this.now(),m=c.mono(),g=this.#g+1;if(g>0xffffffff)throw Error('generation exhausted');const nonce=randomBytes(32);
  const req=envelope(REQ,g,nonce,Buffer.concat([t64(now),signed(c.identity,bind(c,g,nonce,now))]));
  let answer;try{
   const offer=await this.#exchange(exchange,req);checkPair(offer,OFFER,g,nonce);
   if(c.mono()-m>10000)throw Error('handshake deadline');
   answer=answerOffer(c.identity,c.peer,readOffer(offer.body,c.mode),c.roots,{context:scope(req),mode:c.mode,now:this.now(),factor:c.factor});
   const response=envelope(RESPONSE,g,nonce,responseBytes(answer.response));
   const ack=await this.#exchange(exchange,response);checkPair(ack,ACK,g,nonce);
   if(c.mono()-m>10000)throw Error('handshake deadline');
   const tx=answer.confirm(ack.body,{now:this.now()});this.#current?.tx.close();
   this.#g=g;this.#current={tx,g,nonce,mono:m,created:now,count:0}
  }finally{answer?.close()}
 }
 async seal(input,exchange,{ttl=60000}={}){
  if(this.dead||this.#busy)throw Error('closed or busy');
  if(typeof exchange!=='function')throw Error('exchange adapter required');
  const b=pack(input,cfg(this).pad);this.#busy=true;
  try{
   let n=this.now();const x=this.#current;
   if(!x||x.count>=this.#limit||cfg(this).mono()-x.mono>=this.#interval||n-x.created>=this.#interval)await this.#rotate(exchange);
   n=this.now();const s=this.#current,p=s.tx.seal(b,{now:n,ttl});s.count++;
   return envelope(DATA,s.g,s.nonce,p)
  }catch(e){this.close();throw e}finally{b.fill(0);this.#busy=false}
 }
 close(){if(this.dead)return;clearInterval(this.#timer);this.#current?.tx.close();this.#current=null;super.close()}
}
export const wireSizes=Object.freeze({request:HEAD+8+SIG,offer:HEAD+8+32+1206+44+SIG,response:HEAD+1088+32+SIG,ack:HEAD+32,dataOverhead:HEAD+89+4});
