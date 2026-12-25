import crypto from 'node:crypto';
import {createIdentity} from './strict/protocol.js';
import {totpSha256,stepAt,expiryAt,checkTime,validateContext,validateTime,frame,copyRoots,clearRoots} from './strict/temporal.js';
export {createIdentity};
const D='MDT-PQC/v4.1-alpha/session';
const {randomBytes,createHash,createHmac,hkdfSync,generateKeyPairSync,createPublicKey,encapsulate,decapsulate,sign,verify,createCipheriv,createDecipheriv,timingSafeEqual}=crypto;
const H=(...x)=>createHash('sha256').update(frame(x)).digest(), M=(k,...x)=>createHmac('sha256',k).update(frame(x)).digest();
const K=(ikm,salt,...info)=>Buffer.from(hkdfSync('sha256',ikm,salt,frame([D,...info]),32));
const zero=(...xs)=>xs.forEach(x=>x?.fill(0));
const U=n=>{const b=Buffer.alloc(4);b.writeUInt32BE(n);return b}; const T=n=>{validateTime(n);const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(n));return b};
const der=k=>k.export({type:'spki',format:'der'});
const equal=(a,b)=>a.length===b.length&&timingSafeEqual(a,b);
const profile=Object.freeze({balanced:Object.freeze({id:1,cap:256,skip:32}),performance:Object.freeze({id:2,cap:4096,skip:64})});
export const PROFILES=profile;
const domain=(label,...parts)=>frame([D,label,...parts]);
const validPublic=p=>{if(p?.sigPQ?.asymmetricKeyType!=='ml-dsa-65'||p.sigEC?.asymmetricKeyType!=='ed25519'||p.sigPQ.type!=='public'||p.sigEC.type!=='public')throw Error('identity');return H('identity',der(p.sigPQ),der(p.sigEC))};
function sig(id,body){validPublic(id.public);return Buffer.concat([sign(null,body,id.private.sigPQ),sign(null,body,id.private.sigEC)])}
function verifySig(pub,body,s){if(s.length!==3373||!verify(null,body,pub.sigPQ,s.subarray(0,3309))||!verify(null,body,pub.sigEC,s.subarray(3309)))throw Error('signature')}
const pub=(bytes,type)=>{const p=createPublicKey({key:bytes,type:'spki',format:'der'});if(p.asymmetricKeyType!==type||!der(p).equals(bytes))throw Error('key encoding');return p};
const bounded=(b,n)=>{if(!(b instanceof Uint8Array)||b.byteLength!==n)throw Error('length');return Buffer.from(b)};
const time=(now)=>{validateTime(now);return now};
function config(identity,peer,context,p){validateContext(context);if(!Object.hasOwn(profile,p))throw Error('profile');const self=validPublic(identity.public),other=validPublic(peer);if(equal(self,other))throw Error('self');return {identity,peer,context,profile:profile[p],self,other}}
function offerBody(c,nonce,pq,ec,created){return domain('offer',c.context,U(c.profile.id),c.self,c.other,nonce,T(created),pq,ec)};
function responseBody(c,offerHash,pq,ec){return domain('response',c.context,U(c.profile.id),c.self,c.other,offerHash,pq,ec)};
function factorValue(factor,label,session,scope,slot){if(!factor||typeof factor.derive!=='function')throw Error('external temporal factor required');const out=factor.derive(label,Buffer.from(session),Buffer.from(scope),slot);if(!Buffer.isBuffer(out)||out.length!==32)throw Error('factor output');return out}
function establish(c,roots,pq,ec,transcript,receiver,sender,born,factor){let ikm,ext,ackInput;try{ikm=frame([pq,ec,roots.totp,roots.epoch]);ext=factorValue(factor,'confirm',transcript,H(c.context),stepAt(born));const chain=K(ikm,transcript,'chain'),totp=K(ikm,transcript,'temporal-otp'),epoch=K(ikm,transcript,'temporal-epoch'),ack=K(ackInput=frame([ikm,ext]),transcript,'confirm');return {chain,totp,epoch,ack,factor,session:transcript,receiver,sender,born,profile:c.profile,context:c.context}}finally{zero(ikm,ext,ackInput)}}
// One pending offer is single-use. Caller must authenticate/pin the peer out of band.
export function createOffer(identity,peer,{context,mode='balanced',now=Date.now()}={}){
 const c=config(identity,peer,context,mode);time(now);let pq=generateKeyPairSync('ml-kem-768'),ec=generateKeyPairSync('x25519');const nonce=randomBytes(32),pd=der(pq.publicKey),ed=der(ec.publicKey),body=offerBody(c,nonce,pd,ed,now),signature=sig(identity,body),hash=H(body,signature);let used=false;
 const offer=Object.freeze({mode,created:now,nonce:Buffer.from(nonce),pq:Buffer.from(pd),ec:Buffer.from(ed),signature:Buffer.from(signature)});
 return {offer,accept(response,roots,{now:at=Date.now(),factor}={}){if(used)throw Error('offer consumed');used=true;let a,b,r,root;try{time(at);if(at<now||at-now>60000)throw Error('offer expired');const cp=bounded(response.pq,1088),ce=bounded(response.ec,32),s=bounded(response.signature,3373),rb=responseBody({...c,self:c.other,other:c.self},hash,cp,ce);verifySig(peer,rb,s);r=copyRoots(roots);a=decapsulate(pq.privateKey,cp);b=decapsulate(ec.privateKey,ce);root=establish(c,r,a,b,H(hash,rb,s),c.self,c.other,now,factor);const ack=M(root.ack,'accept',root.session);zero(root.ack);return {ack,receiver:new Session(root,'receive',at)}}finally{pq=ec=null;zero(a,b);clearRoots(r)}},close(){used=true;pq=ec=null}};
}
export function answerOffer(identity,peer,offer,roots,{context,mode='balanced',now=Date.now(),factor}={}){
 const c=config(identity,peer,context,mode);time(now);validateTime(offer.created);if(offer.mode!==mode||offer.created>now+5000||now-offer.created>15000)throw Error('offer profile/time');const nonce=bounded(offer.nonce,32),pd=bounded(offer.pq,1206),ed=bounded(offer.ec,44),signature=bounded(offer.signature,3373),ob=offerBody({...c,self:c.other,other:c.self},nonce,pd,ed,offer.created);verifySig(peer,ob,signature);const hash=H(ob,signature);let a,b,r,root;try{r=copyRoots(roots);a=encapsulate(pub(pd,'ml-kem-768'));b=encapsulate(pub(ed,'x25519'));const rb=responseBody(c,hash,a.ciphertext,b.ciphertext),s=sig(identity,rb);root=establish(c,r,a.sharedKey,b.sharedKey,H(hash,rb,s),c.other,c.self,offer.created,factor);const response=Object.freeze({pq:Buffer.from(a.ciphertext),ec:Buffer.from(b.ciphertext),signature:s});let pending=root;
 return {response,confirm(ack,{now:at=Date.now()}={}){if(!pending)throw Error('confirmation consumed');const x=pending;pending=null;try{time(at);if(at<now||at-now>60000||!equal(bounded(ack,32),M(x.ack,'accept',x.session)))throw Error('confirmation');zero(x.ack);return new Session(x,'send',at)}catch(e){zero(x.chain,x.ack,x.totp,x.epoch);throw e}},close(){if(pending)zero(pending.chain,pending.totp,pending.epoch,pending.ack);pending=null}};
 }finally{zero(a?.sharedKey,b?.sharedKey);clearRoots(r)}
}
// Wire: magic/version + profile + 32-byte transcript ID + seq + created + expires + length + ciphertext + tag.
const MAGIC=Buffer.from('MD41'),HEAD=73,MAX=65536;
function header(s,seq,created,expires,len,iv){return Buffer.concat([MAGIC,Buffer.from([s.profile.id]),s.session,U(seq),T(created),T(expires),U(len),iv])}
function parse(input){if(!(input instanceof Uint8Array)||input.byteLength<HEAD+16||input.byteLength>HEAD+MAX+16)throw Error('length');const b=Buffer.from(input);if(!b.subarray(0,4).equals(MAGIC))throw Error('version');const n=b.readUInt32BE(57);if(n>MAX||b.length!==HEAD+n+16)throw Error('length');const created=Number(b.readBigUInt64BE(41)),expires=Number(b.readBigUInt64BE(49));validateTime(created);validateTime(expires);return {mode:b[4],session:b.subarray(5,37),seq:b.readUInt32BE(37),created,expires,head:b.subarray(0,HEAD),iv:b.subarray(61,73),ct:b.subarray(HEAD,HEAD+n),tag:b.subarray(HEAD+n)}}
export function inspect(input){const p=parse(input);return {seq:p.seq,created:p.created,expires:p.expires,overhead:HEAD+16,mode:p.mode}}
function next(chain,seq){return [M(chain,'message',U(seq)),M(chain,'next',U(seq))]}
function key(s,msg,head,created){const slot=stepAt(created),slotB=T(slot);let otp,bind,ep,ikm,ext;try{otp=totpSha256(s.totp,slot);bind=M(s.totp,'full-totp',s.session,slotB);ep=M(s.epoch,'epoch',s.session,slotB);ext=factorValue(s.factor,'packet',s.session,H(head,slotB),slot);ikm=frame([msg,otp,bind,ep,ext]);return K(ikm,H(head),'AEAD',s.context,s.sender,s.receiver)}finally{zero(otp,bind,ep,ikm,ext)}}
// Session state is intentionally volatile. Never restore a chain from disk.
// A reboot or crash requires fresh signed KEM exchange and key confirmation.
class Session{
 #s;#role;#seq=0;#skip=new Map();#closed=false;#last;#born;#mono;
 constructor(s,role,now){this.#s=s;this.#role=role;this.#last=now;this.#born=s.born;this.#mono=performance.now()+Math.max(0,60000-Math.max(0,now-s.born))}
 #check(role,now){time(now);if(this.#closed||role!==this.#role)throw Error('closed/role');if(now<this.#last)throw Error('clock rollback');if(now-this.#born>60000||performance.now()>this.#mono){this.close();throw Error('rekey required')};this.#last=now}
 seal(input,{now=Date.now(),ttl=60000}={}){this.#check('send',now);if(!(input instanceof Uint8Array)||input.length>MAX)throw Error('length');if(this.#seq>=this.#s.profile.cap)throw Error('rekey required');const seq=this.#seq++,expires=Math.min(expiryAt(now,ttl),this.#born+60000);if(expires-now<1000){this.close();throw Error('rekey required')};const [msg,chain]=next(this.#s.chain,seq);zero(this.#s.chain);this.#s.chain=chain;let k;try{const iv=randomBytes(12),h=header(this.#s,seq,now,expires,input.length,iv);k=key(this.#s,msg,h,now);const cipher=createCipheriv('aes-256-gcm',k,iv);cipher.setAAD(h);return Buffer.concat([h,cipher.update(input),cipher.final(),cipher.getAuthTag()])}catch(e){this.close();throw e}finally{zero(msg,k)}}
 open(input,{now=Date.now()}={}){this.#check('receive',now);const p=parse(input),s=this.#s;if(p.mode!==s.profile.id||!equal(p.session,s.session)||p.seq>=s.profile.cap||p.expires>this.#born+60000)throw Error('session/profile');checkTime({...p,step:stepAt(p.created)},now,{maxFutureSkewMs:5000});let msg,chain,k,plain,chunk;const staged=[];const old=p.seq<this.#seq;
 try{if(old){msg=this.#skip.get(p.seq);if(!msg)throw Error('replay')}else{if(p.seq-this.#seq>s.profile.skip||this.#skip.size+p.seq-this.#seq>s.profile.skip)throw Error('gap exceeds capacity');chain=Buffer.from(s.chain);for(let i=this.#seq;i<=p.seq;i++){const [m,n]=next(chain,i);zero(chain);chain=n;if(i===p.seq)msg=m;else staged.push([i,m])}}
 k=key(s,msg,p.head,p.created);const d=createDecipheriv('aes-256-gcm',k,p.iv);d.setAAD(p.head);d.setAuthTag(p.tag);chunk=d.update(p.ct);const final=d.final();try{plain=Buffer.concat([chunk,final])}finally{zero(final)}
 if(old){this.#skip.delete(p.seq);zero(msg)}else{zero(s.chain);s.chain=chain;chain=null;this.#seq=p.seq+1;for(const [i,m] of staged)this.#skip.set(i,m);staged.length=0}return plain;
 }finally{zero(k,chain,chunk);if(!old)zero(msg);for(const [,m] of staged)zero(m)}}
 close(){if(!this.#closed){this.#closed=true;zero(this.#s.chain,this.#s.totp,this.#s.epoch);for(const m of this.#skip.values())zero(m);this.#skip.clear()}}
}
