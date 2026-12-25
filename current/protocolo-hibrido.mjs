/* MDT-PQC 3.3 — arquivo independente gerado dos módulos. Experimental, não auditado. */
import crypto from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,openSync,closeSync} from 'node:fs';
const {createHmac}=crypto;

// src/temporal.js

const STEP_MS = 30000;
const WINDOW = 1;
const MAX_TTL = 60000;
const DOMAIN = 'MDT-PQC/v3.3';
function frame(parts) {
  const buffers=parts.map(part=>Buffer.isBuffer(part)?part:Buffer.from(part));
  const out=Buffer.allocUnsafe(buffers.reduce((n,b)=>n+4+b.length,0));
  let off=0;for(const b of buffers){out.writeUInt32BE(b.length,off);off+=4;b.copy(out,off);off+=b.length}
  return out;
}
function validateTime(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > Number.MAX_SAFE_INTEGER - 2*STEP_MS)
    throw Error('Relógio inválido.');
}
function validateContext(context) {
  if (typeof context !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(context))
    throw Error('Contexto inválido.');
}
function validateRoots(roots) {
 if(!roots||!Buffer.isBuffer(roots.totp)||!Buffer.isBuffer(roots.epoch)||roots.totp.length!==32||roots.epoch.length!==32||roots.totp.equals(roots.epoch))throw Error('Dois segredos temporais independentes de 32 bytes são obrigatórios.');
}
function createTemporalSecrets(){return {totp:randomBytes(32),epoch:randomBytes(32)}}
function copyRoots(r){validateRoots(r);return {totp:Buffer.from(r.totp),epoch:Buffer.from(r.epoch)}}
function clearRoots(r){r?.totp.fill(0);r?.epoch.fill(0)}
function validateGeneration(n){if(!Number.isSafeInteger(n)||n<1||n>0xffffffff)throw Error('Geração inválida.')}
function rotatedRoots(old,next,current,generation){
 validateRoots(next);validateGeneration(generation);
 if(generation!==current+1||[next.totp,next.epoch].some(a=>[old.totp,old.epoch].some(b=>a.equals(b))))throw Error('Rotação exige geração consecutiva e dois novos segredos.');
 return copyRoots(next);
}
function stepAt(ms) {validateTime(ms);return Math.floor(ms/STEP_MS);}
function counter(slot) {
  if (!Number.isSafeInteger(slot)||slot<0) throw Error('Contador temporal inválido.');
  const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(slot));return b;
}
// RFC 6238, SHA-256, dynamic truncation. Raw key. 6 digits in protocol; 8 for RFC vectors.
function totpSha256(secret,slot,digits=6) {
  if(!Buffer.isBuffer(secret)||secret.length<16||![6,8].includes(digits)) throw Error('Parâmetros TOTP inválidos.');
  const h = createHmac('sha256',secret).update(counter(slot)).digest();
  try {
    const offset=h[h.length-1]&15, n=h.readUInt32BE(offset)&0x7fffffff;
    return Buffer.from(String(n%10**digits).padStart(digits,'0'),'ascii');
  } finally {h.fill(0)}
}
// Three domain-separated outputs. TOTP's full-strength binding prevents the short
// six-digit value from being the only contribution of its independent root.
function temporalMaterial(roots,context,sender,recipient,slot,generation){
 validateRoots(roots);validateContext(context);validateGeneration(generation);
 const scope=frame([DOMAIN,context,sender,recipient,String(generation)]);
 let otpKey;
 try{
  otpKey=createHmac('sha256',roots.totp).update(frame([scope,'rfc6238-key'])).digest();
  const totp=totpSha256(otpKey,slot,6);
  const totpBinding=createHmac('sha256',roots.totp).update(frame([scope,'totp-full',counter(slot)])).digest();
  const epoch=createHmac('sha256',roots.epoch).update(frame([scope,'epoch',counter(slot)])).digest();
  return {totp,totpBinding,epoch};
 }finally{otpKey?.fill(0)}
}
function expiryAt(created,ttl=MAX_TTL){
  validateTime(created);
  if(!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)throw Error('Prazo inválido.');
  // Last millisecond of the next TOTP step, inclusive.
  return Math.min(created+ttl,(stepAt(created)+WINDOW+1)*STEP_MS-1);
}
function checkTime(p,now,{maxFutureSkewMs=STEP_MS}={}){
  if(!Number.isSafeInteger(maxFutureSkewMs)||maxFutureSkewMs<0||maxFutureSkewMs>STEP_MS)throw Error('Tolerância temporal inválida.');
  validateTime(now);validateTime(p.created);validateTime(p.expires);
  if(p.step!==stepAt(p.created) || p.expires-p.created<1000 || p.expires>expiryAt(p.created,MAX_TTL))
    throw Error('Janela temporal inválida.');
  const current=stepAt(now);
  if(Math.abs(current-p.step)>WINDOW || p.created>now+maxFutureSkewMs || now>p.expires)
    throw Error('Mensagem expirada ou futura (TOTP).');
}

// src/replay.js
// Expiration min-heap plus hash set. Every entry is removed at most once.
class MemoryReplay {
 #seen=new Map(); #heap=[];
 constructor(limit){this.limit=limit}
 #pop(){
  const h=this.#heap, top=h[0], last=h.pop();
  if(h.length){let i=0;while(i*2+1<h.length){let j=i*2+1;if(j+1<h.length&&h[j+1][0]<h[j][0])j++;if(h[j][0]>=last[0])break;h[i]=h[j];i=j}h[i]=last}
  return top;
 }
 check(id,now){
  while(this.#heap.length&&this.#heap[0][0]<now){const [,k]=this.#pop();this.#seen.delete(k)}
  if(this.#seen.has(id))throw Error('Replay detectado.');
  if(this.#seen.size>=this.limit)throw Error('Cache de replay cheio; rejeição segura.');
 }
 commit(id,expires,now){
  this.check(id,now);this.#seen.set(id,expires);
  const item=[expires,id],h=this.#heap;let i=h.length;h.push(item);while(i>0){const p=(i-1)>>1;if(h[p][0]<=expires)break;h[i]=h[p];i=p}h[i]=item;
 }
 highWater(){return -1}
 close(){this.#seen.clear();this.#heap=[]}
}
// Separate database per receiver fingerprint + context. Explicit initialization.
// WAL + FULL synchronous, atomic replay insertion before releasing plaintext.
class DurableReplay {
 #db;
 constructor(path,scope,limit,{initialize=false}={}){
  if(typeof path!=='string'||!path||path===':memory:')throw Error('Caminho SQLite inválido.');
  if(initialize){const fd=openSync(path,'wx',0o600);closeSync(fd)}
  else if(!existsSync(path))throw Error('Banco de replay ausente; inicialização explícita necessária.');
  this.limit=limit;
  this.#db=new DatabaseSync(path);
  try{
   this.#db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;');
   if(initialize)this.#db.exec('BEGIN IMMEDIATE; CREATE TABLE meta(scope TEXT PRIMARY KEY, high INTEGER NOT NULL, n INTEGER NOT NULL); CREATE TABLE seen(id TEXT PRIMARY KEY, expires INTEGER NOT NULL); CREATE INDEX seen_exp ON seen(expires); COMMIT;');
   if(initialize)this.#db.prepare('INSERT INTO meta VALUES (?, -1, 0)').run(scope);
   const m=this.#db.prepare('SELECT * FROM meta').all();
   if(m.length!==1||m[0].scope!==scope||!Number.isSafeInteger(m[0].high)||m[0].high< -1||!Number.isSafeInteger(m[0].n)||m[0].n<0)throw Error('Estado de replay inválido ou escopo incorreto.');
   if(m[0].n!==this.#db.prepare('SELECT count(*) AS n FROM seen').get().n)throw Error('Estado de replay inconsistente.');
   this.meta=this.#db.prepare('SELECT high,n FROM meta');this.lookup=this.#db.prepare('SELECT expires FROM seen WHERE id=?');
   this.remove=this.#db.prepare('DELETE FROM seen WHERE expires < ?');this.insert=this.#db.prepare('INSERT INTO seen VALUES (?,?)');this.update=this.#db.prepare('UPDATE meta SET high=?,n=?');
  }catch(e){this.#db.close();throw e}
 }
 highWater(){return this.meta.get().high}
 check(id,now){
  if(now<this.highWater())throw Error('Retrocesso do relógio; rejeição segura.');
  const hit=this.lookup.get(id);if(hit&&hit.expires>=now)throw Error('Replay detectado.');
 }
 commit(id,expires,now){
  this.#db.exec('BEGIN IMMEDIATE');
  try{
   const m=this.meta.get();if(now<m.high)throw Error('Retrocesso do relógio; rejeição segura.');
   const removed=Number(this.remove.run(now).changes),n=m.n-removed;
   if(this.lookup.get(id))throw Error('Replay detectado.');
   if(n>=this.limit)throw Error('Cache de replay cheio; rejeição segura.');
   this.insert.run(id,expires);this.update.run(now,n+1);this.#db.exec('COMMIT');
  }catch(e){try{this.#db.exec('ROLLBACK')}catch{}throw e}
 }
 close(){this.#db.close()}
}

// Compact expiration buckets: exact duplicate check, conservative pruning at
// the next 1s boundary; never evicts a live ID, capacity failure is closed.
class BucketReplay {
 #seen=new Map();#buckets=new Map();
 constructor(limit){this.limit=limit}
 #prune(now){for(const [end,list] of this.#buckets)if(end<now){for(const id of list){const expiry=this.#seen.get(id);if(expiry!==undefined&&Math.floor(expiry/1000)*1000+999===end)this.#seen.delete(id)}this.#buckets.delete(end)}}
 check(id,now){this.#prune(now);const old=this.#seen.get(id);if(old!==undefined&&old>=now)throw Error('Replay detectado.');if(old!==undefined)this.#seen.delete(id);if(this.#seen.size>=this.limit)throw Error('Cache de replay cheio; rejeição segura.')}
 commit(id,expiry,now){this.check(id,now);const end=Math.floor(expiry/1000)*1000+999;let b=this.#buckets.get(end);if(!b){b=[];this.#buckets.set(end,b)}b.push(id);this.#seen.set(id,expiry)}
 highWater(){return -1}
 close(){this.#seen.clear();this.#buckets.clear()}
}

// src/protocol.js
const {generateKeyPairSync,encapsulate,decapsulate,sign,verify,randomBytes,createHash,hkdfSync,createCipheriv,createDecipheriv,createPublicKey}=crypto;
const SUITE='MDT-PQC-v3.3/batch-Merkle-one-time-ML-KEM-768+X25519/independent-TOTP-SHA256+HMAC256/HKDF-SHA256/AES-256-GCM/ML-DSA-65+Ed25519';
const MAX_PLAINTEXT=65536,MAX_PACKET=71000,MAX_PREKEYS=1024;
const CERT_MAGIC=Buffer.from([77,68,84,67,33]),MSG_MAGIC=Buffer.from([77,68,84,49,33]);
const SIG_PQ=3309,SIG_EC=64,WIRE_DOMAIN='MDT-PQC/v3.3',CERT_DOMAIN=Buffer.from(WIRE_DOMAIN+'/batch\0'),SIG_DOMAIN=Buffer.from(WIRE_DOMAIN+'/signature\0');
const hash=b=>createHash('sha256').update(b).digest();
const hex=b=>b.toString('hex');
const validId=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const keyType=(k,t,kind)=>{if(k?.asymmetricKeyType!==t||k.type!==kind)throw Error('Tipo de chave inválido: '+t)};
const der=k=>k.export({type:'spki',format:'der'});
function idOf(p){return hex(hash(frame([SUITE,der(p.sigPQ),der(p.sigEC)])))}
function pinned(p){keyType(p?.sigPQ,'ml-dsa-65','public');keyType(p.sigEC,'ed25519','public');if(!validId(p.id)||p.id!==idOf(p))throw Error('Identidade inválida.');return Object.freeze({id:p.id,sigPQ:p.sigPQ,sigEC:p.sigEC})}
function signingIdentity(a){const p=pinned(a?.public);keyType(a.private?.sigPQ,'ml-dsa-65','private');keyType(a.private.sigEC,'ed25519','private');if(!der(createPublicKey(a.private.sigPQ)).equals(der(p.sigPQ))||!der(createPublicKey(a.private.sigEC)).equals(der(p.sigEC)))throw Error('Chaves privadas não correspondem à identidade.');return Object.freeze({public:p,private:Object.freeze({sigPQ:a.private.sigPQ,sigEC:a.private.sigEC})})}
function createIdentity(){const p=generateKeyPairSync('ml-dsa-65'),e=generateKeyPairSync('ed25519'),pub={sigPQ:p.publicKey,sigEC:e.publicKey};pub.id=idOf(pub);return Object.freeze({public:Object.freeze(pub),private:Object.freeze({sigPQ:p.privateKey,sigEC:e.privateKey})})}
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
// Merkle tree over a fixed ordered vector of power-of-two leaves. Each leaf
// commits to its index and canonical SPKI keys; interior domain differs.
const MAX_BATCH=32,MAX_BATCH_BYTES=65536;
const leafHash=(index,pq,ec)=>hash(frame([WIRE_DOMAIN+'/leaf',writeU32(index),pq,ec]));
const treeRoot=leaves=>{let level=leaves;while(level.length>1){const next=[];for(let i=0;i<level.length;i+=2)next.push(hash(frame([WIRE_DOMAIN+'/node',level[i],level[i+1]])));level=next}return level[0]};
const validCount=n=>Number.isInteger(n)&&n>=1&&n<=MAX_BATCH&&(n&(n-1))===0;
const prekeyId=(batchId,index,leaf)=>hex(hash(frame([WIRE_DOMAIN+'/prekey-id',Buffer.from(batchId,'hex'),writeU32(index),leaf])));
function batchBody({sender,recipient,context,generation,issued,expires,count,root}){
 const c=Buffer.from(context,'ascii');return Buffer.concat([CERT_MAGIC,Buffer.from([c.length,count]),Buffer.from(sender,'hex'),Buffer.from(recipient,'hex'),writeU32(generation),writeU64(issued),writeU64(expires),c,root]);
}
function parseBatch(bytes){
 const r=reader(bytes,MAX_BATCH_BYTES);if(!r.take(5).equals(CERT_MAGIC))throw Error('Certificado: versão inválida.');
 const n=r.take(1)[0],count=r.take(1)[0];if(!validCount(count))throw Error('Tamanho de lote inválido.');
 const sender=hex(r.take(32)),recipient=hex(r.take(32)),generation=r.u32(),issued=r.u64(),expires=r.u64(),context=decodeContext(r,n),root=r.take(32);
 validateGeneration(generation);validateTime(issued);validateTime(expires);if(expires-issued<1000||expires-issued>MAX_TTL)throw Error('Certificado: prazo inválido.');
 const body=r.b.subarray(0,r.at()),sigPQ=r.take(SIG_PQ),sigEC=r.take(SIG_EC),cert=r.b.subarray(0,r.at()),id=hex(hash(cert)),leaves=[];
 for(let i=0;i<count;i++){const pl=r.u32();if(pl<1||pl>2048)throw Error('Certificado: chave inválida.');const pq=r.take(pl),el=r.u32();if(el<1||el>128)throw Error('Certificado: chave inválida.');const ec=r.take(el);leaves.push({pq,ec,leaf:leafHash(i,pq,ec)})}
 r.end();if(!treeRoot(leaves.map(x=>x.leaf)).equals(root))throw Error('Merkle root inválida.');
 return {id,sender,recipient,generation,issued,expires,context,count,leaves,body,sigPQ,sigEC};
}
function verifyBatch(bytes,recipient,senderId,context,generation,now){
 const c=parseBatch(bytes);
 if(c.recipient!==recipient.id||c.sender!==senderId||c.context!==context||c.generation!==generation)throw Error('Certificado: escopo ou geração incorreta.');
 if(now<c.issued-30000||now>c.expires-1000)throw Error('Certificado expirado ou futuro.');
 dualVerify(CERT_DOMAIN,c.body,c.sigPQ,c.sigEC,recipient);
 // Retain the raw public keys only. Verify canonical SPKI type when reserved.
 return {id:c.id,issued:c.issued,expires:c.expires,count:c.count,leaves:c.leaves,bitmap:0};
}
function inspectBatch(bytes){const c=parseBatch(bytes);return Object.freeze({id:c.id,count:c.count,expires:c.expires,generation:c.generation,context:c.context,bytes:bytes.byteLength})}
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
 return {v:33,sender,recipient,id,prekey,generation,context,step,created,expires,kemPQ,kemEC,iv,aad,ct,tag,signed,sigPQ,sigEC};
}
function inspectPacket(bytes){const p=parsePacket(bytes);return Object.freeze({v:33,sender:p.sender,recipient:p.recipient,id:p.id,prekey:p.prekey,generation:p.generation,context:p.context,created:p.created,expires:p.expires,cipherBytes:p.ct.length})}
// Only trusted in-process callers may invoke this worker entry point. Network
// input must enter via Sender.installBatch and reserve; receiver validates one-time key.
function sealReserved(text,c,identity,recipientId,context,generation,roots,{now=Date.now(),ttl=MAX_TTL}={}){
 validateTime(now);if(typeof text!=='string'||Buffer.byteLength(text)>MAX_PLAINTEXT)throw Error('Mensagem inválida.');
 if(c.generation!==generation||c.context!==context||c.sender!==identity.public.id||c.recipient!==recipientId||now<c.issued-30000)throw Error('Reserva inválida.');
 const expires=Math.min(expiryAt(now,ttl),c.expires);if(expires-now<1000)throw Error('Certificado quase expirado.');
 let pq,ec,key;
 try{
  const pubPQ=createPublicKey({key:Buffer.from(c.pq),format:'der',type:'spki'}),pubEC=createPublicKey({key:Buffer.from(c.ec),format:'der',type:'spki'});
  keyType(pubPQ,'ml-kem-768','public');keyType(pubEC,'x25519','public');
  if(!der(pubPQ).equals(Buffer.from(c.pq))||!der(pubEC).equals(Buffer.from(c.ec)))throw Error('DER não canônico.');
  pq=encapsulate(pubPQ);ec=encapsulate(pubEC);
  const p={sender:identity.public.id,recipient:recipientId,id:hex(randomBytes(16)),prekey:c.id,generation,context,step:stepAt(now),created:now,expires,kemPQ:pq.ciphertext,kemEC:ec.ciphertext,iv:randomBytes(12)};
  const aad=header(p,Buffer.byteLength(text));key=derive(pq.sharedKey,ec.sharedKey,aad,p,roots);
  const cipher=createCipheriv('aes-256-gcm',key,p.iv,{authTagLength:16});cipher.setAAD(aad);
  const ct=Buffer.concat([cipher.update(text,'utf8'),cipher.final()]),tag=cipher.getAuthTag(),body=Buffer.concat([aad,ct,tag]);
  const [sigPQ,sigEC]=dualSign(SIG_DOMAIN,body,identity);
  return Buffer.concat([body,sigPQ,sigEC]);
 }finally{pq?.sharedKey.fill(0);ec?.sharedKey.fill(0);key?.fill(0)}
}
// Bounded signed-batch cache. A 32-bit bitmap replaces one replay record per
// certificate; consumed public key slots are released, batch ID retained to expiry.
class Sender{
 #identity;#recipient;#roots;#batches=new Map();#last=-1;#closed=false;#generation;#context;#cap;
 constructor(identity,recipient,{context,temporalSecrets,generation=1,maxBatches=1024}={}){
  validateContext(context);validateGeneration(generation);if(!Number.isSafeInteger(maxBatches)||maxBatches<1||maxBatches>16384)throw Error('Limite inválido.');
  this.#identity=signingIdentity(identity);this.#recipient=pinned(recipient);this.#context=context;this.#generation=generation;this.#roots=copyRoots(temporalSecrets);this.#cap=maxBatches;
 }
 get generation(){return this.#generation}
 #clock(now){if(this.#closed)throw Error('Encerrado.');validateTime(now);if(now<this.#last)throw Error('Retrocesso do relógio.');this.#last=now;for(const [id,b] of this.#batches)if(b.expires<now)this.#batches.delete(id)}
 installBatch(cert,{now=Date.now()}={}){
  this.#clock(now);const c=verifyBatch(cert,this.#recipient,this.#identity.public.id,this.#context,this.#generation,now);
  if(this.#batches.has(c.id))throw Error('Lote já instalado; replay.');
  if(this.#batches.size>=this.#cap)throw Error('Limite de lotes atingido.');
  this.#batches.set(c.id,c);return Object.freeze({id:c.id,count:c.count,expires:c.expires});
 }
 reserve(batchId,index,{now=Date.now()}={}){
  this.#clock(now);const c=this.#batches.get(batchId);if(!c||now>c.expires-1000)throw Error('Lote ausente ou expirado.');
  if(!Number.isInteger(index)||index<0||index>=c.count)throw Error('Índice inválido.');
  const mask=(1<<index)>>>0;if((c.bitmap&mask)!==0)throw Error('Prekey já reservada; replay.');
  const leaf=c.leaves[index];c.bitmap=(c.bitmap|mask)>>>0;c.leaves[index]=null;
  // Copy only this leaf; when last leaf consumed, release entire public vector.
  // Retain tiny tombstone to prevent reinstall until expiry.
  const out={id:prekeyId(c.id,index,leaf.leaf),generation:this.#generation,context:this.#context,sender:this.#identity.public.id,recipient:this.#recipient.id,issued:c.issued,expires:c.expires,pq:Buffer.from(leaf.pq),ec:Buffer.from(leaf.ec)};
  if(c.leaves.every(x=>x===null))c.leaves=[];
  return out;
 }
 seal(text,batchId,index,options={}){const now=options.now??Date.now(),c=this.reserve(batchId,index,{now});return sealReserved(text,c,this.#identity,this.#recipient.id,this.#context,this.#generation,this.#roots,{...options,now})}
 rotateTemporal(next,generation){if(this.#closed)throw Error('Encerrado.');const n=rotatedRoots(this.#roots,next,this.#generation,generation);clearRoots(this.#roots);this.#roots=n;this.#generation=generation;this.#batches.clear()}
 close(){if(!this.#closed){this.#closed=true;clearRoots(this.#roots);this.#batches.clear()}}
}
class Receiver{
 #identity;#trusted;#roots;#generation;#context;#replay;#keys=new Map();#last=-1;#closed=false;#cap;#skew;
 constructor(identity,trustedSenders,{context,temporalSecrets,generation=1,maxPrekeys=128,maxSeen=10000,replayPath,initializeReplay=false,maxFutureSkewMs=30000}={}){
  validateContext(context);validateGeneration(generation);
  if(!Number.isSafeInteger(maxPrekeys)||maxPrekeys<1||maxPrekeys>MAX_PREKEYS||!Number.isSafeInteger(maxSeen)||maxSeen<1||maxSeen>1000000||!Number.isSafeInteger(maxFutureSkewMs)||maxFutureSkewMs<0||maxFutureSkewMs>30000)throw Error('Limites inválidos.');
  this.#identity=signingIdentity(identity);this.#trusted=new Map(trustedSenders.map(x=>{const p=pinned(x);return [p.id,p]}));this.#context=context;this.#generation=generation;this.#cap=maxPrekeys;this.#skew=maxFutureSkewMs;this.#roots=copyRoots(temporalSecrets);
  try{this.#replay=replayPath?new DurableReplay(replayPath,this.#identity.public.id+':'+context,maxSeen,{initialize:initializeReplay}):new BucketReplay(maxSeen);this.#last=this.#replay.highWater()}catch(e){clearRoots(this.#roots);throw e}
 }
 get generation(){return this.#generation}
 get pendingPrekeys(){return this.#keys.size}
 #clock(now){if(this.#closed)throw Error('Encerrado.');validateTime(now);if(now<this.#last)throw Error('Retrocesso do relógio.');this.#last=now;for(const [id,k] of this.#keys)if(k.expires<now)this.#keys.delete(id)}
 issueBatch(senderId,{now=Date.now(),ttl=MAX_TTL,count=MAX_BATCH}={}){
  this.#clock(now);if(!this.#trusted.has(senderId))throw Error('Remetente não confiável.');
  if(!validCount(count)||this.#keys.size+count>this.#cap)throw Error('Limite de prekeys/lote atingido.');
  if(!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)throw Error('TTL inválido.');
  const entries=[];
  for(let i=0;i<count;i++){const pq=generateKeyPairSync('ml-kem-768'),ec=generateKeyPairSync('x25519'),pd=der(pq.publicKey),ed=der(ec.publicKey);entries.push({pq:pq.privateKey,ec:ec.privateKey,pd,ed,leaf:leafHash(i,pd,ed)})}
  const root=treeRoot(entries.map(e=>e.leaf)),body=batchBody({sender:senderId,recipient:this.#identity.public.id,context:this.#context,generation:this.#generation,issued:now,expires:now+ttl,count,root});
  const cert=Buffer.concat([body,...dualSign(CERT_DOMAIN,body,this.#identity)]),id=hex(hash(cert));
  const keys=entries.map((e,i)=>prekeyId(id,i,e.leaf));if(new Set(keys).size!==count||keys.some(k=>this.#keys.has(k)))throw Error('Colisão de prekey.');
  for(let i=0;i<count;i++)this.#keys.set(keys[i],{pq:entries[i].pq,ec:entries[i].ec,sender:senderId,issued:now,expires:now+ttl});
  return Buffer.concat([cert,...entries.flatMap(e=>[writeU32(e.pd.length),e.pd,writeU32(e.ed.length),e.ed])]);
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

// src/axiom.js
// Codificação visual reversível: NÃO adiciona segurança criptográfica.
// 0-9 ASCII e seis caracteres privados da fonte Axiom Geometry.
const alphabet='0123456789'+String.fromCharCode(0xe100,0xe101,0xe102,0xe103,0xe104,0xe105);
function encodeAxiom(bytes){return Array.from(Buffer.from(bytes),b=>alphabet[b>>4]+alphabet[b&15]).join('')}
function decodeAxiom(s,{maxBytes=110000}={}){
 if(typeof s!=='string'||s.length%2!==0||s.length>maxBytes*2)throw Error('Tamanho AXIOM inválido.');
 const result=Buffer.alloc(s.length/2);for(let i=0;i<s.length;i+=2){let hi=alphabet.indexOf(s[i]),lo=alphabet.indexOf(s[i+1]);if(hi<0||lo<0)throw Error('Símbolo AXIOM inválido.');result[i/2]=hi*16+lo}return result
}

// src/demo.js
const alice=createIdentity(),bob=createIdentity(),roots=createTemporalSecrets(),opts={context:'demo',temporalSecrets:roots};
const r=new Receiver(bob,[alice.public],opts),s=new Sender(alice,bob.public,opts);
try{const cert=r.issueBatch(alice.public.id,{count:1}),b=s.installBatch(cert),p=s.seal(process.argv.slice(2).join(' ')||'Olá, MDT-PQC 3.3!',b.id,0),m=inspectPacket(p),w=encodeAxiom(p);console.log('MDT-PQC 3.3 · AXIOM:',w.slice(0,96)+'…');console.log('Certificado:',cert.length,'bytes; mensagem:',p.length,'bytes; geração:',m.generation);console.log('Mensagem recuperada:',r.open(decodeAxiom(w)));console.log('Prekeys pendentes:',r.pendingPrekeys)}
finally{r.close();s.close();clearRoots(roots)}
