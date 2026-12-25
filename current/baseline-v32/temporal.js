import { createHmac, hkdfSync, randomBytes } from 'node:crypto';

export const STEP_MS = 30000;
export const WINDOW = 1;
export const MAX_TTL = 60000;
const DOMAIN = 'MDT-PQC/v3.2';
export function frame(parts) {
  const buffers=parts.map(part=>Buffer.isBuffer(part)?part:Buffer.from(part));
  const out=Buffer.allocUnsafe(buffers.reduce((n,b)=>n+4+b.length,0));
  let off=0;for(const b of buffers){out.writeUInt32BE(b.length,off);off+=4;b.copy(out,off);off+=b.length}
  return out;
}
export function validateTime(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > Number.MAX_SAFE_INTEGER - 2*STEP_MS)
    throw Error('Relógio inválido.');
}
export function validateContext(context) {
  if (typeof context !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(context))
    throw Error('Contexto inválido.');
}
export function validateRoots(roots) {
 if(!roots||!Buffer.isBuffer(roots.totp)||!Buffer.isBuffer(roots.epoch)||roots.totp.length!==32||roots.epoch.length!==32||roots.totp.equals(roots.epoch))throw Error('Dois segredos temporais independentes de 32 bytes são obrigatórios.');
}
export function createTemporalSecrets(){return {totp:randomBytes(32),epoch:randomBytes(32)}}
export function copyRoots(r){validateRoots(r);return {totp:Buffer.from(r.totp),epoch:Buffer.from(r.epoch)}}
export function clearRoots(r){r?.totp.fill(0);r?.epoch.fill(0)}
export function validateGeneration(n){if(!Number.isSafeInteger(n)||n<1||n>0xffffffff)throw Error('Geração inválida.')}
export function rotatedRoots(old,next,current,generation){
 validateRoots(next);validateGeneration(generation);
 if(generation!==current+1||[next.totp,next.epoch].some(a=>[old.totp,old.epoch].some(b=>a.equals(b))))throw Error('Rotação exige geração consecutiva e dois novos segredos.');
 return copyRoots(next);
}
export function stepAt(ms) {validateTime(ms);return Math.floor(ms/STEP_MS);}
function counter(slot) {
  if (!Number.isSafeInteger(slot)||slot<0) throw Error('Contador temporal inválido.');
  const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(slot));return b;
}
// RFC 6238, SHA-256, dynamic truncation. Raw key. 6 digits in protocol; 8 for RFC vectors.
export function totpSha256(secret,slot,digits=6) {
  if(!Buffer.isBuffer(secret)||secret.length<16||![6,8].includes(digits)) throw Error('Parâmetros TOTP inválidos.');
  const h = createHmac('sha256',secret).update(counter(slot)).digest();
  try {
    const offset=h[h.length-1]&15, n=h.readUInt32BE(offset)&0x7fffffff;
    return Buffer.from(String(n%10**digits).padStart(digits,'0'),'ascii');
  } finally {h.fill(0)}
}
// Three domain-separated outputs. TOTP's full-strength binding prevents the short
// six-digit value from being the only contribution of its independent root.
export function temporalMaterial(roots,context,sender,recipient,slot,generation){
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
export function expiryAt(created,ttl=MAX_TTL){
  validateTime(created);
  if(!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)throw Error('Prazo inválido.');
  // Last millisecond of the next TOTP step, inclusive.
  return Math.min(created+ttl,(stepAt(created)+WINDOW+1)*STEP_MS-1);
}
export function checkTime(p,now,{maxFutureSkewMs=STEP_MS}={}){
  if(!Number.isSafeInteger(maxFutureSkewMs)||maxFutureSkewMs<0||maxFutureSkewMs>STEP_MS)throw Error('Tolerância temporal inválida.');
  validateTime(now);validateTime(p.created);validateTime(p.expires);
  if(p.step!==stepAt(p.created) || p.expires-p.created<1000 || p.expires>expiryAt(p.created,MAX_TTL))
    throw Error('Janela temporal inválida.');
  const current=stepAt(now);
  if(Math.abs(current-p.step)>WINDOW || p.created>now+maxFutureSkewMs || now>p.expires)
    throw Error('Mensagem expirada ou futura (TOTP).');
}
