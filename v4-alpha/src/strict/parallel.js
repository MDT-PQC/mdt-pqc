import { Worker } from 'node:worker_threads';
import { Sender,MAX_PLAINTEXT } from './protocol.js';
import { MAX_TTL,validateRoots } from './temporal.js';
// One parent authority verifies signed batches and atomically reserves each slot.
// Only outbound sealing runs in workers. The receiver never shares its KEM private keys.
export class SealPool {
 #sender;#slots=[];#queue=[];#closed=false;#seq=0;#rotating=false;#stopPromise;#generation;
 constructor(identity,recipient,{context,temporalSecrets,generation=1,workers=2,maxQueued=128,maxBatches=1024,workerOldGenerationMiB=64}={}){
  if(!Number.isInteger(workers)||workers<1||workers>8||!Number.isInteger(maxQueued)||maxQueued<1||maxQueued>1024||!Number.isInteger(workerOldGenerationMiB)||workerOldGenerationMiB<16||workerOldGenerationMiB>256)throw Error('Limites inválidos.');
  this.maxQueued=maxQueued;this.#generation=generation;this.#sender=new Sender(identity,recipient,{context,temporalSecrets,generation,maxBatches});
  try{
   for(let i=0;i<workers;i++){
    const worker=new Worker(new URL('./seal-worker.js',import.meta.url),{workerData:{identity,recipient:recipient.id,context,generation,roots:temporalSecrets},resourceLimits:{maxOldGenerationSizeMb:workerOldGenerationMiB,maxYoungGenerationSizeMb:16}});
    const slot={worker,job:null,rotation:null};this.#slots.push(slot);
    worker.on('message',m=>{
     if(this.#closed)return;
     if(m.type==='rotated'||m.type==='rotation-error'){const q=slot.rotation;slot.rotation=null;if(!q||m.type==='rotation-error'||m.generation!==q.generation){q?.reject(Error(m.error||'Rotação inválida'));this.#fail(Error('Rotação falhou'));return}q.resolve();return}
     const j=slot.job;if(m.type!=='result'||!j||j.id!==m.id){this.#fail(Error('Resposta worker inválida.'));return}
     slot.job=null;if(m.error)j.reject(Error(m.error));else j.resolve(Buffer.from(m.packet.buffer,m.packet.byteOffset,m.packet.byteLength));this.#pump();
    });
    worker.on('error',e=>this.#fail(e));worker.on('exit',()=>{if(!this.#closed)this.#fail(Error('Worker encerrou inesperadamente.'))});
   }
  }catch(e){this.#fail(e);throw e}
 }
 installBatch(cert,options){if(this.#closed||this.#rotating)throw Error('Pool indisponível.');return this.#sender.installBatch(cert,options)}
 seal(text,batchId,index,{ttl=MAX_TTL}={}){
  if(this.#closed||this.#rotating)return Promise.reject(Error('Pool indisponível.'));
  if(typeof text!=='string'||Buffer.byteLength(text)>MAX_PLAINTEXT||!Number.isSafeInteger(ttl)||ttl<1000||ttl>MAX_TTL)return Promise.reject(Error('Mensagem ou TTL inválido.'));
  if(this.#queue.length>=this.maxQueued)return Promise.reject(Error('Fila cheia; backpressure.'));
  let reservation;try{reservation=this.#sender.reserve(batchId,index)}catch(e){return Promise.reject(e)}
  return new Promise((resolve,reject)=>{this.#queue.push({id:++this.#seq,text,reservation,ttl,resolve,reject});this.#pump()});
 }
 #pump(){if(this.#closed||this.#rotating)return;for(const slot of this.#slots){if(!slot.job&&this.#queue.length){const j=slot.job=this.#queue.shift();try{slot.worker.postMessage({type:'seal',id:j.id,text:j.text,reservation:j.reservation,ttl:j.ttl})}catch(e){this.#fail(e);return}}}}
 async rotateTemporal(next,generation){
  if(this.#closed||this.#rotating||this.#queue.length||this.#slots.some(s=>s.job))throw Error('Pool deve estar ocioso para rotacionar.');
  validateRoots(next);this.#sender.rotateTemporal(next,generation);this.#rotating=true;
  try{await Promise.all(this.#slots.map(slot=>new Promise((resolve,reject)=>{slot.rotation={resolve,reject,generation};try{slot.worker.postMessage({type:'rotate',roots:next,generation})}catch(e){slot.rotation=null;reject(e)}})));this.#generation=generation}
  catch(e){this.#fail(e);throw e}finally{this.#rotating=false}
 }
 #fail(e){
  if(this.#closed)return;this.#closed=true;this.#sender.close();for(const j of this.#queue.splice(0))j.reject(e);
  for(const s of this.#slots){s.job?.reject(e);s.rotation?.reject(e);s.job=null;s.rotation=null}
  this.#stopPromise=Promise.allSettled(this.#slots.map(s=>s.worker.terminate()));
 }
 async close(){
  if(this.#closed){await this.#stopPromise;return}
  if(this.#queue.length||this.#slots.some(s=>s.job||s.rotation)){this.#fail(Error('Pool encerrado.'));await this.#stopPromise;return}
  this.#closed=true;this.#sender.close();
  this.#stopPromise=Promise.allSettled(this.#slots.map(s=>new Promise(resolve=>{const timer=setTimeout(()=>{void s.worker.terminate().finally(resolve)},2000);s.worker.once('exit',()=>{clearTimeout(timer);resolve()});try{s.worker.postMessage({type:'close'})}catch{clearTimeout(timer);void s.worker.terminate().finally(resolve)}})));await this.#stopPromise;
 }
}
