import { DatabaseSync } from 'node:sqlite';
import { existsSync, openSync, closeSync } from 'node:fs';
// Expiration min-heap plus hash set. Every entry is removed at most once.
export class MemoryReplay {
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
export class DurableReplay {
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
export class BucketReplay {
 #seen=new Map();#buckets=new Map();
 constructor(limit){this.limit=limit}
 #prune(now){for(const [end,list] of this.#buckets)if(end<now){for(const id of list){const expiry=this.#seen.get(id);if(expiry!==undefined&&Math.floor(expiry/1000)*1000+999===end)this.#seen.delete(id)}this.#buckets.delete(end)}}
 check(id,now){this.#prune(now);const old=this.#seen.get(id);if(old!==undefined&&old>=now)throw Error('Replay detectado.');if(old!==undefined)this.#seen.delete(id);if(this.#seen.size>=this.limit)throw Error('Cache de replay cheio; rejeição segura.')}
 commit(id,expiry,now){this.check(id,now);const end=Math.floor(expiry/1000)*1000+999;let b=this.#buckets.get(end);if(!b){b=[];this.#buckets.set(end,b)}b.push(id);this.#seen.set(id,expiry)}
 highWater(){return -1}
 close(){this.#seen.clear();this.#buckets.clear()}
}
