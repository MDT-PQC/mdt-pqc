/* MDT-PQC 3.0 — arquivo independente gerado dos módulos. Experimental, não auditado. */
import crypto from 'node:crypto';
const {createHmac}=crypto;

// src/temporal.js

const STEP_MS = 30000;
const WINDOW = 1;
const MAX_TTL = 60000;
const DOMAIN = 'MDT-PQC/v3';
function frame(parts) {
  const all=[];
  for (const part of parts) {
    const b=Buffer.from(part), n=Buffer.alloc(4);
    n.writeUInt32BE(b.length); all.push(n,b);
  }
  return Buffer.concat(all);
}
function validateTime(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > Number.MAX_SAFE_INTEGER - 2*STEP_MS)
    throw Error('Relógio inválido.');
}
function validateContext(context) {
  if (typeof context !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(context))
    throw Error('Contexto inválido.');
}
function validateMaster(master) {
  if (!Buffer.isBuffer(master)|| master.length!==32) throw Error('Segredo temporal deve ter 32 bytes.');
}
function createTemporalSecret() { return randomBytes(32); }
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
// Split the provisioned 256-bit secret into distinct keys (domain-separated).
// Scope each to the context AND ordered sender/recipient fingerprints.
function temporalMaterial(master,context,sender,recipient,slot) {
  validateMaster(master);validateContext(context);
  if(![sender,recipient].every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)))throw Error('Identidade temporal inválida.');
  const scope=frame([DOMAIN,context,sender,recipient]);
  const derive=label=>Buffer.from(hkdfSync('sha256',master,Buffer.alloc(0),frame([scope,label]),32));
  let totpKey,epochKey;
  try {
    totpKey=derive('totp-rfc6238');epochKey=derive('epoch-hmac');
    const epoch=createHmac('sha256',epochKey).update(frame([DOMAIN,'epoch',counter(slot)])).digest();
    const totp=totpSha256(totpKey,slot,6);
    return {epoch,totp};
  } finally {totpKey?.fill(0);epochKey?.fill(0)}
}
function expiryAt(created,ttl=MAX_TTL){
  validateTime(created);
  if(!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)throw Error('Prazo inválido.');
  // Last millisecond of the next TOTP step, inclusive.
  return Math.min(created+ttl,(stepAt(created)+WINDOW+1)*STEP_MS-1);
}
function checkTime(p,now){
  validateTime(now);validateTime(p.created);validateTime(p.expires);
  if(p.step!==stepAt(p.created) || p.expires-p.created<1000 || p.expires>expiryAt(p.created,MAX_TTL))
    throw Error('Janela temporal inválida.');
  const current=stepAt(now);
  if(Math.abs(current-p.step)>WINDOW || p.created>now+STEP_MS || now>p.expires)
    throw Error('Mensagem expirada ou futura (TOTP).');
}

// src/protocol.js
const {generateKeyPairSync,encapsulate,decapsulate,sign,verify,randomBytes,createHash,hkdfSync,createCipheriv,createDecipheriv}=crypto;
const SUITE='MDT-PQC-v3/ML-KEM-768+X25519/TOTP-SHA256+HMAC256/HKDF-SHA256/AES-256-GCM/ML-DSA-65+Ed25519';
const MAX_PLAINTEXT=65536, MAX_PACKET=110000;
const keys=['v','suite','sender','recipient','id','context','step','created','expires','kemPQ','kemEC','iv','ct','tag','sigPQ','sigEC'];
const b64=b=>Buffer.from(b).toString('base64url');
const serial=x=>Buffer.from(JSON.stringify(x),'utf8');
function strict(s,exact,max=exact){
 if(typeof s!=='string'||s.length>Math.ceil(max*4/3)||!/^[A-Za-z0-9_-]*$/.test(s))throw Error('Codificação inválida.');
 const b=Buffer.from(s,'base64url');if(b.length<exact||b.length>max||b64(b)!==s)throw Error('Tamanho ou codificação inválida.');return b;
}
function mustKey(k,type,kind){if(k?.asymmetricKeyType!==type||k.type!==kind)throw Error('Tipo de chave inválido: '+type);}
function pubDer(k){return b64(k.export({type:'spki',format:'der'}))}
function idOf(p){const b=frame([Buffer.from(SUITE),...['kemPQ','kemEC','sigPQ','sigEC'].map(n=>Buffer.from(pubDer(p[n])))]);return createHash('sha256').update(b).digest('hex')}
function checkPublic(p){
 if(!p)throw Error('Identidade inválida.');
 for(const [name,alg] of Object.entries({kemPQ:'ml-kem-768',kemEC:'x25519',sigPQ:'ml-dsa-65',sigEC:'ed25519'}))mustKey(p[name],alg,'public');
 if(p.id!==idOf(p))throw Error('Identidade não corresponde às chaves.');
}
function createIdentity(){
 const pub={},priv={};
 for(const [name,alg] of Object.entries({kemPQ:'ml-kem-768',kemEC:'x25519',sigPQ:'ml-dsa-65',sigEC:'ed25519'})){const p=generateKeyPairSync(alg);pub[name]=p.publicKey;priv[name]=p.privateKey}
 pub.id=idOf(pub);return {public:pub,private:priv};
}
function header(p){return serial([p.v,p.suite,p.sender,p.recipient,p.id,p.context,p.step,p.created,p.expires,p.kemPQ,p.kemEC,p.iv])}
function binding(p){return serial(['MDT-PQC/v3/signature',...JSON.parse(header(p)),p.ct,p.tag])}
function derive(pq,ec,aad,p,master){
 const material=temporalMaterial(master,p.context,p.sender,p.recipient,p.step);
 const input=frame([pq,ec,material.epoch,material.totp]);
 try{return Buffer.from(hkdfSync('sha256',input,createHash('sha256').update(aad).digest(),frame(['MDT-PQC/v3/AEAD',p.context,p.id]),32))}
 finally{input.fill(0);material.epoch.fill(0);material.totp.fill(0)}
}
function seal(text,sender,recipient,{now=Date.now(),ttl=MAX_TTL,context,temporalSecret}={}){
 if(typeof text!=='string'||Buffer.byteLength(text)>MAX_PLAINTEXT)throw Error('Mensagem inválida ou longa demais.');
 validateTime(now);validateMaster(temporalSecret);validateContext(context);const expires=expiryAt(now,ttl);
 checkPublic(sender.public);checkPublic(recipient);
 mustKey(sender.private.sigPQ,'ml-dsa-65','private');mustKey(sender.private.sigEC,'ed25519','private');
 let pq,ec,key;
 try{
  pq=encapsulate(recipient.kemPQ);ec=encapsulate(recipient.kemEC);
  const p={v:3,suite:SUITE,sender:sender.public.id,recipient:recipient.id,id:randomBytes(16).toString('hex'),context,step:stepAt(now),created:now,expires,kemPQ:b64(pq.ciphertext),kemEC:b64(ec.ciphertext),iv:b64(randomBytes(12))};
  const aad=header(p);key=derive(pq.sharedKey,ec.sharedKey,aad,p,temporalSecret);
  const cipher=createCipheriv('aes-256-gcm',key,Buffer.from(p.iv,'base64url'),{authTagLength:16});cipher.setAAD(aad);
  p.ct=b64(Buffer.concat([cipher.update(text,'utf8'),cipher.final()]));p.tag=b64(cipher.getAuthTag());
  const signed=binding(p);p.sigPQ=b64(sign(null,signed,sender.private.sigPQ));p.sigEC=b64(sign(null,signed,sender.private.sigEC));return p;
 }finally{pq?.sharedKey.fill(0);ec?.sharedKey.fill(0);key?.fill(0)}
}
function parsePacket(p){
 if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).length!==keys.length||keys.some(k=>!Object.hasOwn(p,k)))throw Error('Esquema inválido.');
 if(p.v!==3||p.suite!==SUITE||!['sender','recipient'].every(k=>typeof p[k]==='string'&&/^[0-9a-f]{64}$/.test(p[k]))||typeof p.id!=='string'||!/^[0-9a-f]{32}$/.test(p.id))throw Error('Cabeçalho inválido.');
 validateContext(p.context);validateTime(p.created);validateTime(p.expires);if(!Number.isSafeInteger(p.step)||p.step!==stepAt(p.created)||p.expires-p.created<1000||p.expires>expiryAt(p.created,MAX_TTL))throw Error('Prazo inválido.');
 return {kemPQ:strict(p.kemPQ,1088),kemEC:strict(p.kemEC,32),iv:strict(p.iv,12),ct:strict(p.ct,0,MAX_PLAINTEXT),tag:strict(p.tag,16),sigPQ:strict(p.sigPQ,3309),sigEC:strict(p.sigEC,64)};
}
class Receiver{
 #seen=new Map();
 #master;
 #lastNow=-1;
 #closed=false;
 constructor(identity, trustedSenders,{maxSeen=10000,context,temporalSecret}={}){
  validateContext(context);validateMaster(temporalSecret);this.context=context;this.#master=Buffer.from(temporalSecret);
  checkPublic(identity.public);mustKey(identity.private.kemPQ,'ml-kem-768','private');mustKey(identity.private.kemEC,'x25519','private');
  if(!Number.isSafeInteger(maxSeen)||maxSeen<1||maxSeen>100000)throw Error('Limite de replay inválido.');
  this.identity=identity;this.trusted=new Map();for(const p of trustedSenders){checkPublic(p);this.trusted.set(p.id,p)}this.maxSeen=maxSeen;
 }
 close(){this.#master.fill(0);this.#closed=true;this.#seen.clear()}
 open(p,{now=Date.now()}={}){
  if(this.#closed)throw Error('Receptor encerrado.');validateTime(now);if(now<this.#lastNow)throw Error('Retrocesso do relógio; rejeição segura.');this.#lastNow=now;
  const b=parsePacket(p);if(p.recipient!==this.identity.public.id)throw Error('Destinatário incorreto.');
  const sender=this.trusted.get(p.sender);if(!sender)throw Error('Remetente não confiável.');
  if(p.context!==this.context)throw Error('Contexto incorreto.');checkTime(p,now);
  const signed=binding(p);if(!verify(null,signed,sender.sigPQ,b.sigPQ)||!verify(null,signed,sender.sigEC,b.sigEC))throw Error('Assinatura inválida.');
  for(const [id,expires] of this.#seen){if(now>expires)this.#seen.delete(id)}
  const replayId=p.sender+':'+p.id;if(this.#seen.has(replayId))throw Error('Replay detectado.');
  if(this.#seen.size>=this.maxSeen)throw Error('Cache de replay cheio; rejeição segura.');
  let pq,ec,key;
  try{pq=decapsulate(this.identity.private.kemPQ,b.kemPQ);ec=decapsulate(this.identity.private.kemEC,b.kemEC);
   const aad=header(p);key=derive(pq,ec,aad,p,this.#master);const decipher=createDecipheriv('aes-256-gcm',key,b.iv,{authTagLength:16});decipher.setAAD(aad);decipher.setAuthTag(b.tag);
   const plaintext=Buffer.concat([decipher.update(b.ct),decipher.final()]).toString('utf8');
   this.#seen.set(replayId,p.expires);return plaintext;
  }catch{throw Error('Falha de autenticação ou desencapsulamento.')}finally{pq?.fill(0);ec?.fill(0);key?.fill(0)}
 }
}
const serializePacket=p=>JSON.stringify(p);
function deserializePacket(s){if(typeof s!=='string'||Buffer.byteLength(s)>MAX_PACKET)throw Error('Pacote muito grande.');const p=JSON.parse(s);parsePacket(p);return p}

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
const alice=createIdentity(),bob=createIdentity(),temporalSecret=createTemporalSecret(),context='demo.alice-bob';
const r=new Receiver(bob,[alice.public],{temporalSecret,context});
try{
 const p=seal(process.argv.slice(2).join(' ')||'Olá, mundo pós-quântico temporal!',alice,bob.public,{temporalSecret,context});
 const raw=serializePacket(p),wire=encodeAxiom(Buffer.from(raw));
 console.log('MDT-PQC 3.0 | início do pacote AXIOM:',wire.slice(0,96)+'…');
 console.log('Validade efetiva (ms):',p.expires-p.created);
 console.log('Bytes do pacote:',Buffer.byteLength(raw));
 console.log('Mensagem recuperada:',r.open(deserializePacket(decodeAxiom(wire).toString('utf8'))));
}finally{r.close();temporalSecret.fill(0)}
