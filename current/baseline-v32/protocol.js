import crypto from 'node:crypto';
import {MemoryReplay,DurableReplay} from './replay.js';
import {frame,temporalMaterial,stepAt,expiryAt,checkTime,validateContext,validateTime,MAX_TTL,copyRoots,clearRoots,validateGeneration,rotatedRoots} from './temporal.js';
const {generateKeyPairSync,encapsulate,decapsulate,sign,verify,randomBytes,createHash,hkdfSync,createCipheriv,createDecipheriv,createPublicKey}=crypto;
export const SUITE='MDT-PQC-v3.2/one-time-ML-KEM-768+X25519/independent-TOTP-SHA256+HMAC256/HKDF-SHA256/AES-256-GCM/ML-DSA-65+Ed25519';
export const MAX_PLAINTEXT=65536,MAX_PACKET=71000,MAX_PREKEYS=1024;
const CERT_MAGIC=Buffer.from([77,68,84,67,32]),MSG_MAGIC=Buffer.from([77,68,84,49,32]);
const SIG_PQ=3309,SIG_EC=64,WIRE_DOMAIN='MDT-PQC/v3.2',CERT_DOMAIN=Buffer.from(WIRE_DOMAIN+'/prekey\0'),SIG_DOMAIN=Buffer.from(WIRE_DOMAIN+'/signature\0');
const hash=b=>createHash('sha256').update(b).digest();
const hex=b=>b.toString('hex');
const validId=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const keyType=(k,t,kind)=>{if(k?.asymmetricKeyType!==t||k.type!==kind)throw Error('Tipo de chave inválido: '+t)};
const der=k=>k.export({type:'spki',format:'der'});
function idOf(p){return hex(hash(frame([SUITE,der(p.sigPQ),der(p.sigEC)])))}
function pinned(p){keyType(p?.sigPQ,'ml-dsa-65','public');keyType(p.sigEC,'ed25519','public');if(!validId(p.id)||p.id!==idOf(p))throw Error('Identidade inválida.');return Object.freeze({id:p.id,sigPQ:p.sigPQ,sigEC:p.sigEC})}
function signingIdentity(a){const p=pinned(a?.public);keyType(a.private?.sigPQ,'ml-dsa-65','private');keyType(a.private.sigEC,'ed25519','private');if(!der(createPublicKey(a.private.sigPQ)).equals(der(p.sigPQ))||!der(createPublicKey(a.private.sigEC)).equals(der(p.sigEC)))throw Error('Chaves privadas não correspondem à identidade.');return Object.freeze({public:p,private:Object.freeze({sigPQ:a.private.sigPQ,sigEC:a.private.sigEC})})}
export function createIdentity(){const p=generateKeyPairSync('ml-dsa-65'),e=generateKeyPairSync('ed25519'),pub={sigPQ:p.publicKey,sigEC:e.publicKey};pub.id=idOf(pub);return Object.freeze({public:Object.freeze(pub),private:Object.freeze({sigPQ:p.privateKey,sigEC:e.privateKey})})}
const writeU32=n=>{const b=Buffer.allocUnsafe(4);b.writeUInt32BE(n);return b};
const writeU64=n=>{const b=Buffer.allocUnsafe(8);b.writeBigUInt64BE(BigInt(n));return b};
function reader(input,max){if(!(input instanceof Uint8Array)||input.byteLength>max)throw Error('Tamanho inválido.');
 // Copy externally supplied mutable bytes once; views thereafter.
 const b=Buffer.from(input);let pos=0;const take=n=>{if(!Number.isSafeInteger(n)||n<0||n>b.length-pos)throw Error('Pacote truncado.');const x=b.subarray(pos,pos+n);pos+=n;return x};
 const u64=()=>{const x=take(8).readBigUInt64BE();if(x>BigInt(Number.MAX_SAFE_INTEGER))throw Error('Relógio inválido.');return Number(x)};
 return {b,take,u32:()=>take(4).readUInt32BE(),u64,at:()=>pos,end:()=>{if(pos!==b.length)throw Error('Bytes excedentes.')}};
}
function decodeContext(r,n){if(n<1||n>128)throw Error('Contexto inválido.');const b=r.take(n);if(b.some(x=>x>127))throw Error('Contexto inválido.');const s=b.toString('ascii');validateContext(s);return s}
function signedBytes(domain,data){return Buffer.concat([domain,data])}
function dualSign(domain,data,identity){const input=signedBytes(domain,data);return [sign(null,input,identity.private.sigPQ),sign(null,input,identity.private.sigEC)]}
function dualVerify(domain,data,pq,ec,pub){const input=signedBytes(domain,data);if(!verify(null,input,pub.sigPQ,pq)||!verify(null,input,pub.sigEC,ec))throw Error('Assinatura inválida.')}
function prekeyBody({sender,recipient,context,generation,issued,expires,pq,ec}){
 const c=Buffer.from(context,'ascii');return Buffer.concat([CERT_MAGIC,Buffer.from([c.length]),Buffer.from(sender,'hex'),Buffer.from(recipient,'hex'),writeU32(generation),writeU64(issued),writeU64(expires),c,writeU32(pq.length),pq,writeU32(ec.length),ec]);
}
function parseCert(bytes){
 const r=reader(bytes,8192);if(!r.take(5).equals(CERT_MAGIC))throw Error('Certificado: versão inválida.');
 const n=r.take(1)[0],sender=hex(r.take(32)),recipient=hex(r.take(32)),generation=r.u32(),issued=r.u64(),expires=r.u64(),context=decodeContext(r,n);
 validateGeneration(generation);validateTime(issued);validateTime(expires);if(expires-issued<1000||expires-issued>MAX_TTL)throw Error('Certificado: prazo inválido.');
 const pq=r.take(r.u32()),ec=r.take(r.u32());if(pq.length>2048||ec.length>128)throw Error('Certificado: chave inválida.');
 const body=r.b.subarray(0,r.at()),sigPQ=r.take(SIG_PQ),sigEC=r.take(SIG_EC);r.end();
 return {id:hex(hash(r.b)),sender,recipient,generation,issued,expires,context,pq,ec,body,sigPQ,sigEC};
}
function verifyCert(bytes,recipient,senderId,context,generation,now){
 const c=parseCert(bytes);
 if(c.recipient!==recipient.id||c.sender!==senderId||c.context!==context||c.generation!==generation)throw Error('Certificado: escopo ou geração incorreta.');
 if(now<c.issued-30000||now>c.expires-1000)throw Error('Certificado expirado ou futuro.');
 dualVerify(CERT_DOMAIN,c.body,c.sigPQ,c.sigEC,recipient);
 const pubPQ=createPublicKey({key:c.pq,format:'der',type:'spki'}),pubEC=createPublicKey({key:c.ec,format:'der',type:'spki'});
 keyType(pubPQ,'ml-kem-768','public');keyType(pubEC,'x25519','public');
 if(!der(pubPQ).equals(c.pq)||!der(pubEC).equals(c.ec))throw Error('DER não canônico.');
 return {...c,pubPQ,pubEC};
}
function derive(pq,ec,aad,p,roots){
 const m=temporalMaterial(roots,p.context,p.sender,p.recipient,p.step,p.generation);
 let ikm;
 try{ikm=frame([pq,ec,m.epoch,m.totpBinding,m.totp]);return Buffer.from(hkdfSync('sha256',ikm,hash(aad),frame([WIRE_DOMAIN+'/AEAD',p.context,p.id,p.prekey]),32))}
 finally{ikm?.fill(0);m.epoch.fill(0);m.totpBinding.fill(0);m.totp.fill(0)}
}
function header(p,ctLength){
 const c=Buffer.from(p.context,'ascii');return Buffer.concat([MSG_MAGIC,Buffer.from([c.length]),Buffer.from(p.sender,'hex'),Buffer.from(p.recipient,'hex'),Buffer.from(p.id,'hex'),Buffer.from(p.prekey,'hex'),writeU32(p.generation),c,writeU64(p.step),writeU64(p.created),writeU64(p.expires),p.kemPQ,p.kemEC,p.iv,writeU32(ctLength)]);
}
function parsePacket(bytes){
 const r=reader(bytes,MAX_PACKET);if(!r.take(5).equals(MSG_MAGIC))throw Error('Versão inválida.');
 const n=r.take(1)[0],sender=hex(r.take(32)),recipient=hex(r.take(32)),id=hex(r.take(16)),prekey=hex(r.take(32)),generation=r.u32(),context=decodeContext(r,n),step=r.u64(),created=r.u64(),expires=r.u64();
 const kemPQ=r.take(1088),kemEC=r.take(32),iv=r.take(12),len=r.u32();if(len>MAX_PLAINTEXT)throw Error('Mensagem longa demais.');
 const aad=r.b.subarray(0,r.at()),ct=r.take(len),tag=r.take(16),signed=r.b.subarray(0,r.at()),sigPQ=r.take(SIG_PQ),sigEC=r.take(SIG_EC);r.end();
 validateGeneration(generation);validateTime(created);validateTime(expires);if(step!==stepAt(created)||expires-created<1000||expires>expiryAt(created,MAX_TTL))throw Error('Prazo inválido.');
 return {v:32,sender,recipient,id,prekey,generation,context,step,created,expires,kemPQ,kemEC,iv,aad,ct,tag,signed,sigPQ,sigEC};
}
export function inspectPacket(bytes){const p=parsePacket(bytes);return Object.freeze({v:32,sender:p.sender,recipient:p.recipient,id:p.id,prekey:p.prekey,generation:p.generation,context:p.context,created:p.created,expires:p.expires,cipherBytes:p.ct.length})}
// Sender is stateful: only one use per certificate in its lifetime.
export class Sender {
 #identity;#recipient;#roots;#used;#last=-1;#closed=false;#generation;#context;
 constructor(identity,recipient,{context,temporalSecrets,generation=1,maxSeen=10000}={}){
  validateContext(context);validateGeneration(generation);if(!Number.isSafeInteger(maxSeen)||maxSeen<1||maxSeen>1000000)throw Error('Limite inválido.');
  this.#identity=signingIdentity(identity);this.#recipient=pinned(recipient);this.#context=context;this.#generation=generation;this.#roots=copyRoots(temporalSecrets);this.#used=new MemoryReplay(maxSeen);
 }
 get generation(){return this.#generation}
 rotateTemporal(next,generation){if(this.#closed)throw Error('Encerrado.');const n=rotatedRoots(this.#roots,next,this.#generation,generation);clearRoots(this.#roots);this.#roots=n;this.#generation=generation;this.#used.close()}
 seal(text,cert,{now=Date.now(),ttl=MAX_TTL}={}){
  if(this.#closed)throw Error('Encerrado.');validateTime(now);if(now<this.#last)throw Error('Retrocesso do relógio.');this.#last=now;
  if(typeof text!=='string'||Buffer.byteLength(text)>MAX_PLAINTEXT)throw Error('Mensagem inválida.');
  const c=verifyCert(cert,this.#recipient,this.#identity.public.id,this.#context,this.#generation,now);
  const expires=Math.min(expiryAt(now,ttl),c.expires);if(expires-now<1000)throw Error('Certificado quase expirado.');
  // Reserve even if a later operation fails: never re-use an issued one-time key.
  this.#used.commit(c.id,c.expires,now);
  let pq,ec,key;
  try{
   pq=encapsulate(c.pubPQ);ec=encapsulate(c.pubEC);
   const p={sender:this.#identity.public.id,recipient:this.#recipient.id,id:hex(randomBytes(16)),prekey:c.id,generation:this.#generation,context:this.#context,step:stepAt(now),created:now,expires,kemPQ:pq.ciphertext,kemEC:ec.ciphertext,iv:randomBytes(12)};
   const aad=header(p,Buffer.byteLength(text));key=derive(pq.sharedKey,ec.sharedKey,aad,p,this.#roots);
   const cipher=createCipheriv('aes-256-gcm',key,p.iv,{authTagLength:16});cipher.setAAD(aad);
   const ct=Buffer.concat([cipher.update(text,'utf8'),cipher.final()]),tag=cipher.getAuthTag(),body=Buffer.concat([aad,ct,tag]);
   const [sigPQ,sigEC]=dualSign(SIG_DOMAIN,body,this.#identity);
   return Buffer.concat([body,sigPQ,sigEC]);
  }finally{pq?.sharedKey.fill(0);ec?.sharedKey.fill(0);key?.fill(0)}
 }
 close(){if(!this.#closed){this.#closed=true;clearRoots(this.#roots);this.#used.close()}}
}
export class Receiver{
 #identity;#trusted;#roots;#generation;#context;#replay;#keys=new Map();#last=-1;#closed=false;#cap;#skew;
 constructor(identity,trustedSenders,{context,temporalSecrets,generation=1,maxPrekeys=128,maxSeen=10000,replayPath,initializeReplay=false,maxFutureSkewMs=30000}={}){
  validateContext(context);validateGeneration(generation);
  if(!Number.isSafeInteger(maxPrekeys)||maxPrekeys<1||maxPrekeys>MAX_PREKEYS||!Number.isSafeInteger(maxSeen)||maxSeen<1||maxSeen>1000000||!Number.isSafeInteger(maxFutureSkewMs)||maxFutureSkewMs<0||maxFutureSkewMs>30000)throw Error('Limites inválidos.');
  this.#identity=signingIdentity(identity);this.#trusted=new Map(trustedSenders.map(x=>{const p=pinned(x);return [p.id,p]}));this.#context=context;this.#generation=generation;this.#cap=maxPrekeys;this.#skew=maxFutureSkewMs;this.#roots=copyRoots(temporalSecrets);
  try{this.#replay=replayPath?new DurableReplay(replayPath,this.#identity.public.id+':'+context,maxSeen,{initialize:initializeReplay}):new MemoryReplay(maxSeen);this.#last=this.#replay.highWater()}catch(e){clearRoots(this.#roots);throw e}
 }
 get generation(){return this.#generation}
 get pendingPrekeys(){return this.#keys.size}
 #clock(now){if(this.#closed)throw Error('Encerrado.');validateTime(now);if(now<this.#last)throw Error('Retrocesso do relógio.');this.#last=now;for(const [id,k] of this.#keys)if(k.expires<now)this.#keys.delete(id)}
 issuePrekey(senderId,{now=Date.now(),ttl=MAX_TTL}={}){
  this.#clock(now);if(!this.#trusted.has(senderId))throw Error('Remetente não confiável.');
  if(this.#keys.size>=this.#cap)throw Error('Limite de prekeys atingido.');
  if(!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)throw Error('TTL inválido.');
  const pq=generateKeyPairSync('ml-kem-768'),ec=generateKeyPairSync('x25519');
  const body=prekeyBody({sender:senderId,recipient:this.#identity.public.id,context:this.#context,generation:this.#generation,issued:now,expires:now+ttl,pq:der(pq.publicKey),ec:der(ec.publicKey)});
  const cert=Buffer.concat([body,...dualSign(CERT_DOMAIN,body,this.#identity)]),id=hex(hash(cert));
  if(this.#keys.has(id))throw Error('Colisão de prekey.');
  this.#keys.set(id,{pq:pq.privateKey,ec:ec.privateKey,sender:senderId,issued:now,expires:now+ttl});
  return cert;
 }
 rotateTemporal(next,generation){if(this.#closed)throw Error('Encerrado.');const n=rotatedRoots(this.#roots,next,this.#generation,generation);clearRoots(this.#roots);this.#roots=n;this.#generation=generation;this.#keys.clear()}
 open(bytes,{now=Date.now()}={}){
  this.#clock(now);const p=parsePacket(bytes);
  if(p.recipient!==this.#identity.public.id||p.context!==this.#context||p.generation!==this.#generation)throw Error('Destinatário, contexto ou geração incorreta.');
  const sender=this.#trusted.get(p.sender);if(!sender)throw Error('Remetente não confiável.');
  checkTime(p,now,{maxFutureSkewMs:this.#skew});
  dualVerify(SIG_DOMAIN,p.signed,p.sigPQ,p.sigEC,sender);
  const replayId=p.sender+':'+p.id;this.#replay.check(replayId,now);
  const k=this.#keys.get(p.prekey);
  if(!k||k.sender!==p.sender||p.created<k.issued-30000||p.expires>k.expires)throw Error('Prekey ausente, consumida ou expirada.');
  let pq,ec,key,plain;
  try{
   pq=decapsulate(k.pq,p.kemPQ);ec=decapsulate(k.ec,p.kemEC);key=derive(pq,ec,p.aad,p,this.#roots);
   const d=createDecipheriv('aes-256-gcm',key,p.iv,{authTagLength:16});d.setAAD(p.aad);d.setAuthTag(p.tag);
   const chunk=d.update(p.ct);try{const final=d.final();try{plain=Buffer.concat([chunk,final])}finally{final.fill(0)}}finally{chunk.fill(0)}
   // Remove private key reference before committing replay or returning any plaintext.
   // On DB commit failure the key remains consumed (fail closed).
   this.#keys.delete(p.prekey);this.#replay.commit(replayId,p.expires,now);
   return plain.toString('utf8');
  }catch(e){if(/Replay|Cache|Retrocesso/.test(e.message))throw e;throw Error('Falha de autenticação, desencapsulamento ou persistência.')}
  finally{pq?.fill(0);ec?.fill(0);key?.fill(0);plain?.fill(0)}
 }
 close(){if(!this.#closed){this.#closed=true;this.#keys.clear();clearRoots(this.#roots);this.#replay.close()}}
}
