#!/usr/bin/env bash
# Reproduce the separate MDT-PQC v4.2 endurance research harness from the archived source.
set -euo pipefail
SOURCE=archives/MDT-PQC-v4.2.0-alpha.1
DEST=research/mdt42-endurance
mkdir -p "$DEST/scripts"
sha256sum -c <<'MDT_HASH'
66cdf0285936046423922705957b1222f0418e46adace04d7a2a763441846433  archives/MDT-PQC-v4.2.0-alpha.1/native/build.rs
236b8afd2a5ef8b4ebab0705c0d812248246c3f4ff57ef7cbd52643802aba857  archives/MDT-PQC-v4.2.0-alpha.1/native/Cargo.toml
de368f8cf691f75bfa8caac8790bb1ca6d3b6d5f5d9ef0b5f447317df886263e  archives/MDT-PQC-v4.2.0-alpha.1/native/src/factor.rs
842e408106611b3a89e323e231221d4347e20f8a7df9b9a85397013f0c4b18c7  archives/MDT-PQC-v4.2.0-alpha.1/native/src/crypto.rs
5c0581b9aa2f45c93e6b0c5a4e84447912c735aeab941ff1a1c818a317c6d55e  archives/MDT-PQC-v4.2.0-alpha.1/native/src/lib.rs
c50976316a90f05cb3b0bf91cca71c8d54b71a86a287e1bc019c547d68b39ccc  archives/MDT-PQC-v4.2.0-alpha.1/native/c/test_crypto.c
8f064826b3ca6513b505cb5a574364ee481e863ff7ceeb78a0aa854695f0adea  archives/MDT-PQC-v4.2.0-alpha.1/native/c/crypto.c
e8f06eb959c9e5c5a8ca1136682d67dc6064d2cf41fce4b67f645eee456f35bc  archives/MDT-PQC-v4.2.0-alpha.1/native/c/crypto.h
60ca33f9d5fbd7db1414996b99438e60c490d4d4c579d32e53778a18bbb90aba  archives/MDT-PQC-v4.2.0-alpha.1/factor/service.py
635d1884b6f5afa3f9f4d24b035782eddfd89036198d45cda9e07b5921d9913c  archives/MDT-PQC-v4.2.0-alpha.1/tests/test_factor.py
0a24c14cd24adca92035d5a0e2ab512219e671b60d0853db1c9def22235d6639  archives/MDT-PQC-v4.2.0-alpha.1/scripts/validate.sh
cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30  archives/MDT-PQC-v4.2.0-alpha.1/LICENSE
650dae889e33240b108294f488ede281cb5b07e74e6e198fcc042686be61ae78  archives/MDT-PQC-v4.2.0-alpha.1/NOTICE
MDT_HASH
cp -a "$SOURCE/native" "$DEST/"
cp -a "$SOURCE/factor" "$DEST/"
cp -a "$SOURCE/tests" "$DEST/"
cp -a "$SOURCE/LICENSE" "$DEST/"
cp -a "$SOURCE/NOTICE" "$DEST/"
cp "$SOURCE/scripts/validate.sh" "$DEST/scripts/validate.sh"
cat > "$DEST/native/src/lib.rs" <<'MDT_EOF_native_src_lib_rs'
#![forbid(unsafe_op_in_unsafe_fn)]
mod crypto;
pub mod factor;
use crypto::*;
pub use crypto::{Result,Secret};
use factor::Factor;
use std::{collections::BTreeMap,time::{Instant,Duration,SystemTime,UNIX_EPOCH}};
const DOMAIN:&[u8]=b"MDT-PQC/4.2-alpha";
const HEAD:usize=73;
const CAP:u32=256;
const SKIP:u32=32;
const STEP:u64=30_000;
const AGE:u64=60_000;
pub fn now_ms()->Result<u64>{SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|"clock")?.as_millis().try_into().map_err(|_|"clock")}
fn frame(parts:&[&[u8]])->Vec<u8>{let mut v=Vec::new();for p in parts{v.extend_from_slice(&(p.len() as u32).to_be_bytes());v.extend_from_slice(p)}v}
fn h(parts:&[&[u8]])->Result<[u8;32]>{hash(&frame(parts))}
fn m(key:&Secret,parts:&[&[u8]])->Result<Secret>{let p=Sensitive(frame(parts));hmac(key,&p.0)}
fn k(ikm:&[u8],salt:&[u8],parts:&[&[u8]])->Result<Secret>{let info=frame(parts);hkdf(ikm,salt,&info)}
pub struct Roots{totp:Secret,epoch:Secret}
impl Roots{pub fn new(totp:Secret,epoch:Secret)->Result<Self>{if eq(&totp.0,&epoch.0){return Err("independent roots required")}Ok(Self{totp,epoch})}}
pub struct Identity{pq:Key,ec:Key}
pub struct PublicIdentity{pq:Key,ec:Key,id:[u8;32]}
impl Identity{
 pub fn generate()->Result<Self>{Ok(Self{pq:Key::generate(3)?,ec:Key::generate(4)?})}
 pub fn public(&self)->Result<PublicIdentity>{PublicIdentity::from_der(&self.pq.public()?,&self.ec.public()?)}
 fn sig(&self,b:&[u8])->Result<Vec<u8>>{let mut s=self.pq.sign(b,3309)?;s.extend(self.ec.sign(b,64)?);Ok(s)}
}
impl PublicIdentity{
 pub fn from_der(pq:&[u8],ec:&[u8])->Result<Self>{Ok(Self{pq:Key::import(3,pq)?,ec:Key::import(4,ec)?,id:h(&[b"identity",pq,ec])?})}
 pub fn der(&self)->Result<(Vec<u8>,Vec<u8>)>{Ok((self.pq.public()?,self.ec.public()?))}
 fn verify(&self,b:&[u8],s:&[u8])->Result<()>{if s.len()!=3373{return Err("signature size")}self.pq.verify(b,&s[..3309])?;self.ec.verify(b,&s[3309..])}
}
/// Context comes from trusted pairing; generations must be persisted or fresh pairing required.
#[derive(Clone,Copy)]
pub struct Context{pub channel:[u8;32],pub generation:u32}
impl Context{fn bytes(&self)->Result<Vec<u8>>{if self.generation==0{return Err("generation")}Ok(frame(&[DOMAIN,&self.channel,&self.generation.to_be_bytes()]))}}
pub struct Offer{pub nonce:[u8;32],pub created:u64,pub pq:Vec<u8>,pub ec:Vec<u8>,pub signature:Vec<u8>}
pub struct Response{pub pq:Vec<u8>,pub ec:Vec<u8>,pub signature:Vec<u8>}
fn offer_body(c:Context,r:&[u8;32],s:&[u8;32],o:&Offer)->Result<Vec<u8>>{Ok(frame(&[DOMAIN,b"offer",&c.bytes()?,r,s,&o.nonce,&o.created.to_be_bytes(),&o.pq,&o.ec]))}
fn response_body(c:Context,s:&[u8;32],r:&[u8;32],oh:&[u8;32],p:&[u8],e:&[u8])->Result<Vec<u8>>{Ok(frame(&[DOMAIN,b"response",&c.bytes()?,s,r,oh,p,e]))}
struct Material{chain:Secret,totp:Secret,epoch:Secret,ack:Secret,id:[u8;32],born:u64}
fn establish(c:Context,roots:&Roots,p:Secret,e:Secret,transcript:[u8;32],born:u64,f:&dyn Factor)->Result<Material>{
 let ikm=Sensitive(frame(&[&p.0,&e.0,&roots.totp.0,&roots.epoch.0]));let ctx=c.bytes()?;
 let ext=f.derive(1,&transcript,&h(&[&ctx])?,born/STEP)?;
 let a=Sensitive(frame(&[&ikm.0,&ext.0]));
 Ok(Material{chain:k(&ikm.0,&transcript,&[DOMAIN,b"chain",&ctx])?,totp:k(&ikm.0,&transcript,&[DOMAIN,b"totp",&ctx])?,epoch:k(&ikm.0,&transcript,&[DOMAIN,b"epoch",&ctx])?,ack:k(&a.0,&transcript,&[DOMAIN,b"ack",&ctx])?,id:transcript,born})
}
pub struct PendingOffer{pq:Key,ec:Key,hash:[u8;32],born:u64,mono:Instant,c:Context,r:[u8;32],s:[u8;32]}
pub fn offer(receiver:&Identity,sender:&PublicIdentity,c:Context,now:u64)->Result<(Offer,PendingOffer)>{
 let r=receiver.public()?.id;let s=sender.id;if eq(&r,&s){return Err("same peer")}
 let pq=Key::generate(1)?;let ec=Key::generate(2)?;
 let mut o=Offer{nonce:random()?,created:now,pq:pq.public()?,ec:ec.public()?,signature:vec![]};
 let b=offer_body(c,&r,&s,&o)?;o.signature=receiver.sig(&b)?;
 let hash=h(&[&b,&o.signature])?;Ok((o,PendingOffer{pq,ec,hash,born:now,mono:Instant::now(),c,r,s}))
}
pub struct PendingAnswer{material:Material,mono:Instant,started:u64}
pub fn answer(sender:&Identity,receiver:&PublicIdentity,c:Context,o:&Offer,roots:&Roots,f:&dyn Factor,now:u64)->Result<(Response,PendingAnswer)>{
 if o.created>now.saturating_add(5000)||now.saturating_sub(o.created)>15000{return Err("offer time")}
 if o.pq.len()!=1206||o.ec.len()!=44{return Err("offer key size")}
 let s=sender.public()?.id;let r=receiver.id;if eq(&s,&r){return Err("same peer")}
 let b=offer_body(c,&r,&s,o)?;receiver.verify(&b,&o.signature)?;let oh=h(&[&b,&o.signature])?;
 let (p,ps)=Key::import(1,&o.pq)?.encapsulate(1088)?;let (e,es)=Key::import(2,&o.ec)?.encapsulate(32)?;
 let rb=response_body(c,&s,&r,&oh,&p,&e)?;let sig=sender.sig(&rb)?;let id=h(&[&oh,&rb,&sig])?;
 let material=establish(c,roots,ps,es,id,o.created,f)?;
 Ok((Response{pq:p,ec:e,signature:sig},PendingAnswer{material,mono:Instant::now(),started:now}))
}
impl PendingOffer{
 pub fn accept(self,sender:&PublicIdentity,resp:&Response,roots:&Roots,f:&dyn Factor,now:u64)->Result<([u8;32],Session)>{
  if self.s!=sender.id||now<self.born||now-self.born>15000||self.mono.elapsed()>Duration::from_secs(15){return Err("pending expired")}
  if resp.pq.len()!=1088||resp.ec.len()!=32{return Err("response size")}
  let rb=response_body(self.c,&self.s,&self.r,&self.hash,&resp.pq,&resp.ec)?;sender.verify(&rb,&resp.signature)?;
  let id=h(&[&self.hash,&rb,&resp.signature])?;
  let p=self.pq.decapsulate(&resp.pq,1088)?;let e=self.ec.decapsulate(&resp.ec,32)?;
  let mat=establish(self.c,roots,p,e,id,self.born,f)?;
  let ack=m(&mat.ack,&[DOMAIN,b"accept",&id])?;
  Ok((ack.0,Session::new(mat,false,now)))
 }
}
impl PendingAnswer{
 pub fn confirm(self,ack:&[u8;32],now:u64)->Result<Session>{
  if now<self.started||now-self.started>10000||self.mono.elapsed()>Duration::from_secs(10){return Err("confirmation expired")}
  let expected=m(&self.material.ack,&[DOMAIN,b"accept",&self.material.id])?;
  if !eq(&expected.0,ack){return Err("confirmation")}
  Ok(Session::new(self.material,true,now))
 }
}
fn totp(key:&Secret,slot:u64)->Result<[u8;6]>{
 let mac=hmac(key,&slot.to_be_bytes())?;let off=(mac.0[31]&15) as usize;
 let n=(u32::from_be_bytes(mac.0[off..off+4].try_into().unwrap())&0x7fffffff)%1_000_000;
 let mut a=[b'0';6];let mut x=n;for i in (0..6).rev(){a[i]+= (x%10) as u8;x/=10}Ok(a)
}
fn next(chain:&Secret,seq:u32)->Result<(Secret,Secret)>{let i=seq.to_be_bytes();Ok((m(chain,&[DOMAIN,b"message",&i])?,m(chain,&[DOMAIN,b"next",&i])?))}
pub struct Session{chain:Option<Secret>,totp:Option<Secret>,epoch:Option<Secret>,id:[u8;32],born:u64,last:u64,deadline:Instant,send:bool,seq:u32,skipped:BTreeMap<u32,Secret>}
impl Session{
 fn new(mat:Material,send:bool,now:u64)->Self{let Material{chain,totp,epoch,ack:_,id,born}=mat;let left=AGE.saturating_sub(now.saturating_sub(born));Self{chain:Some(chain),totp:Some(totp),epoch:Some(epoch),id,born,last:now,deadline:Instant::now()+Duration::from_millis(left),send,seq:0,skipped:BTreeMap::new()}}
 pub fn close(&mut self){self.chain=None;self.totp=None;self.epoch=None;self.skipped.clear()}
 pub fn rekey_due(&self,now:u64)->bool{self.chain.is_none()||self.seq>=CAP||now.saturating_sub(self.born)>=45000||self.deadline.saturating_duration_since(Instant::now())<=Duration::from_secs(15)}
 fn check(&mut self,send:bool,now:u64)->Result<()> {if self.chain.is_none()||self.send!=send{return Err("closed or role")}if now<self.last||now.saturating_sub(self.born)>AGE||Instant::now()>=self.deadline{self.close();return Err("clock or expiry")}self.last=now;Ok(())}
 fn key(&self,msg:&Secret,head:&[u8],created:u64,f:&dyn Factor)->Result<Secret>{
  let slot=created/STEP;let b=slot.to_be_bytes();let t=self.totp.as_ref().ok_or("closed")?;
  // The ablation exists only in a test build and is never accessible in the library API.
  #[cfg(not(test))]
  let mut otp=totp(t,slot)?;
  #[cfg(test)]
  let mut otp=if endurance::WITHOUT_OTP.with(|x|x.get()) {*b"000000"} else {totp(t,slot)?};let binding=m(t,&[DOMAIN,b"totp-full",&self.id,&b])?;
  let epoch=m(self.epoch.as_ref().ok_or("closed")?,&[DOMAIN,b"epoch",&self.id,&b])?;
  let ext=f.derive(2,&self.id,&h(&[head,&b])?,slot)?;
  let input=Sensitive(frame(&[&msg.0,&otp,&binding.0,&epoch.0,&ext.0]));wipe(&mut otp);
  k(&input.0,&h(&[head])?,&[DOMAIN,b"AEAD",&self.id])
 }
 pub fn seal(&mut self,plain:&[u8],ttl:u64,f:&dyn Factor,now:u64)->Result<Vec<u8>>{
  self.check(true,now)?;if plain.len()>65536||!(1000..=AGE).contains(&ttl)||self.seq>=CAP{return Err("size or rekey")}
  let expires=now.checked_add(ttl).ok_or("clock")?.min(self.born.saturating_add(AGE)).min((now/STEP).saturating_add(2).saturating_mul(STEP).saturating_sub(1));
  if expires.saturating_sub(now)<1000{return Err("rekey due")}
  let seq=self.seq;let (msg,n)=next(self.chain.as_ref().ok_or("closed")?,seq)?;self.chain=Some(n);self.seq+=1;
  let result:Result<Vec<u8>>=(||{let iv=random::<12>()?;let mut head=Vec::with_capacity(HEAD);
   head.extend(b"MD42");head.push(1);head.extend(self.id);head.extend(seq.to_be_bytes());head.extend(now.to_be_bytes());head.extend(expires.to_be_bytes());head.extend((plain.len() as u32).to_be_bytes());head.extend(iv);
   let key=self.key(&msg,&head,now,f)?;let (ct,tag)=crypto::seal(&key,&iv,&head,plain)?;head.extend(ct);head.extend(tag);Ok(head)})();
  if result.is_err(){self.close()}result
 }
 pub fn open(&mut self,p:&[u8],f:&dyn Factor,now:u64)->Result<Vec<u8>>{
  self.check(false,now)?;
  if p.len()<HEAD+16||p.len()>HEAD+65536+16||&p[..4]!=b"MD42"||p[4]!=1||!eq(&p[5..37],&self.id){return Err("framing/session")}
  let seq=u32::from_be_bytes(p[37..41].try_into().unwrap());let created=u64::from_be_bytes(p[41..49].try_into().unwrap());let expiry=u64::from_be_bytes(p[49..57].try_into().unwrap());let n=u32::from_be_bytes(p[57..61].try_into().unwrap()) as usize;
  if seq>=CAP||n>65536||p.len()!=HEAD+n+16||created>now.saturating_add(5000)||expiry<now||expiry.saturating_sub(created)<1000||expiry>created.saturating_add(AGE)||expiry>self.born.saturating_add(AGE)||expiry>(created/STEP).saturating_add(2).saturating_mul(STEP).saturating_sub(1)||(created/STEP).abs_diff(now/STEP)>1{return Err("time or size")}
  let iv:[u8;12]=p[61..73].try_into().unwrap();let tag:[u8;16]=p[HEAD+n..].try_into().unwrap();
  if seq<self.seq{let m=self.skipped.get(&seq).ok_or("replay")?;let key=self.key(m,&p[..HEAD],created,f)?;let out=crypto::open(&key,&iv,&p[..HEAD],&p[HEAD..HEAD+n],&tag)?;self.skipped.remove(&seq);return Ok(out)}
  let gap=seq-self.seq;if gap>SKIP||self.skipped.len()+gap as usize>SKIP as usize{return Err("gap")}
  let mut chain=self.chain.as_ref().ok_or("closed")?.copy();let mut staged=BTreeMap::new();let mut target=None;
  for i in self.seq..=seq{let (m,c)=next(&chain,i)?;chain=c;if i==seq{target=Some(m)}else{staged.insert(i,m);}}
  let key=self.key(target.as_ref().ok_or("chain")?,&p[..HEAD],created,f)?;let out=crypto::open(&key,&iv,&p[..HEAD],&p[HEAD..HEAD+n],&tag)?;
  self.chain=Some(chain);self.seq=seq+1;self.skipped.append(&mut staged);Ok(out)
 }
}

#[cfg(test)]
mod tests {
 use super::*;
 struct Mock(Secret);
 impl Factor for Mock {fn derive(&self,p:u8,s:&[u8;32],c:&[u8;32],t:u64)->Result<Secret>{m(&self.0,&[&[p],s,c,&t.to_be_bytes()])}}
 fn roots()->Roots{Roots::new(Secret::from_bytes([1;32]),Secret::from_bytes([2;32])).unwrap()}
 fn pair(f:&dyn Factor,n:u64,g:u32)->(Session,Session){
  let a=Identity::generate().unwrap();let b=Identity::generate().unwrap();let ap=a.public().unwrap();let bp=b.public().unwrap();
  let c=Context{channel:[3;32],generation:g};
  let (o,p)=offer(&b,&ap,c,n).unwrap();let (r,q)=answer(&a,&bp,c,&o,&roots(),f,n).unwrap();
  let (ack,recv)=p.accept(&ap,&r,&roots(),f,n).unwrap();(q.confirm(&ack,n).unwrap(),recv)
 }
 #[test] fn rfc6238_sha256(){let s=Secret::from_bytes(*b"12345678901234567890123456789012");assert_eq!(totp(&s,1).unwrap(),*b"119246");}
 #[test] fn replay_tamper_order_expiry(){
  let f=Mock(Secret::from_bytes([4;32]));let n=3_000_000;let (mut a,mut b)=pair(&f,n,1);
  let p=a.seal(b"first",10000,&f,n).unwrap();let q=a.seal(b"second",10000,&f,n).unwrap();
  let mut bad=q.clone();*bad.last_mut().unwrap()^=1;assert!(b.open(&bad,&f,n).is_err());
  assert_eq!(b.open(&q,&f,n).unwrap(),b"second");assert_eq!(b.open(&p,&f,n).unwrap(),b"first");
  assert!(b.open(&p,&f,n).is_err());let z=a.seal(b"expiry",1000,&f,n).unwrap();assert!(b.open(&z,&f,n+1001).is_err());
 }
 #[test] fn wrong_factor_and_generation(){
  let f=Mock(Secret::from_bytes([4;32]));let wrong=Mock(Secret::from_bytes([5;32]));let n=3_000_000;let (mut a,mut b)=pair(&f,n,1);
  let p=a.seal(b"data",10000,&f,n).unwrap();assert!(b.open(&p,&wrong,n).is_err());assert_eq!(b.open(&p,&f,n).unwrap(),b"data");
  let (_,mut other)=pair(&f,n,2);assert!(other.open(&p,&f,n).is_err());
 }
}

#[cfg(test)]
mod endurance;
MDT_EOF_native_src_lib_rs
cat > "$DEST/native/src/endurance.rs" <<'MDT_EOF_native_src_endurance_rs'
// Research test harness only, compiled under cfg(test).
use super::*;
use std::{cell::Cell,fs::{self,File},io::{BufWriter,Write},path::PathBuf,thread};
thread_local! {pub(super) static WITHOUT_OTP: Cell<bool> = const {Cell::new(false)};}
const BINS:[u64;19]=[1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,u64::MAX];
struct LocalFactor(Secret);
impl Factor for LocalFactor {
 fn derive(&self,p:u8,s:&[u8;32],c:&[u8;32],t:u64)->Result<Secret>{
  // Same HMAC domain/framing as service.py, but no IPC or rate/capacity enforcement.
  m(&self.0,&[b"MDT-PQC/4.2/factor",&[p],s,c,&t.to_be_bytes()])
 }
}
fn pair(a:&Identity,b:&Identity,ap:&PublicIdentity,bp:&PublicIdentity,roots:&Roots,f:&dyn Factor,channel:[u8;32],g:u32)->(Session,Session){
 let n=now_ms().unwrap();let c=Context{channel,generation:g};
 let (o,p)=offer(b,ap,c,n).unwrap();
 let (r,q)=answer(a,bp,c,&o,roots,f,now_ms().unwrap()).unwrap();
 let (ack,recv)=p.accept(ap,&r,roots,f,now_ms().unwrap()).unwrap();
 (q.confirm(&ack,now_ms().unwrap()).unwrap(),recv)
}
#[derive(Default)]
struct Stats {count:u64,sessions:u64,tamper:u64,replay:u64,expiry:u64,sum_ns:u128,handshake_ns:u128,bins:[u64;19]}
impl Stats{
 fn latency(&mut self,d:Duration){let ns=d.as_nanos();let us=((ns+999)/1000).min(u64::MAX as u128) as u64;self.sum_ns+=ns;let i=BINS.iter().position(|x|us<=*x).unwrap();self.bins[i]+=1;}
 fn snapshot(&self,w:&mut BufWriter<File>,start:Instant,done:bool){
  write!(w,"{:.6},{},{},{},{},{},{},{},{}",start.elapsed().as_secs_f64(),self.count,self.sessions,self.tamper,self.replay,self.expiry,self.sum_ns,self.handshake_ns,if done{1}else{0}).unwrap();
  for bin in self.bins{write!(w,",{}",bin).unwrap()}writeln!(w).unwrap();w.flush().unwrap();
 }
}
fn worker(index:usize,without:bool,start:Instant,duration:Duration,path:PathBuf,payload_size:usize){
 WITHOUT_OTP.with(|x|x.set(without));
 let mut w=BufWriter::new(File::create(path.join(format!("worker-{index}.csv"))).unwrap());
 write!(w,"elapsed_s,messages,sessions,tamper_rejected,replay_rejected,expiry_rejected,latency_sum_ns,handshake_sum_ns,complete").unwrap();
 for i in BINS{write!(w,",le_{i}_us").unwrap()}writeln!(w).unwrap();w.flush().unwrap();
 let mut st=Stats::default();let mut last=Instant::now();let f=LocalFactor(Secret::random().unwrap());
 let roots=Roots::new(Secret::random().unwrap(),Secret::random().unwrap()).unwrap();
 let a=Identity::generate().unwrap();let b=Identity::generate().unwrap();let ap=a.public().unwrap();let bp=b.public().unwrap();let channel=random::<32>().unwrap();
 let mut payload=vec![0u8;payload_size];let mut g=0u32;
 while start.elapsed()<duration {
  g=g.checked_add(1).expect("generation overflow");let hs=Instant::now();
  let (mut tx,mut rx)=pair(&a,&b,&ap,&bp,&roots,&f,channel,g);st.handshake_ns+=hs.elapsed().as_nanos();st.sessions+=1;
  for _ in 0..CAP {
   if start.elapsed()>=duration{break}
   payload[..8].copy_from_slice(&st.count.to_be_bytes());
   let check=st.count%4096==0;
   let begin=Instant::now();let p=tx.seal(&payload,10000,&f,now_ms().unwrap()).unwrap();
   if check {let mut bad=p.clone();*bad.last_mut().unwrap()^=1;assert!(rx.open(&bad,&f,now_ms().unwrap()).is_err(),"tamper accepted");st.tamper+=1;}
   assert_eq!(p.len(),payload.len()+89);let read=rx.open(&p,&f,now_ms().unwrap()).unwrap();assert_eq!(read,payload,"payload mismatch");
   st.latency(begin.elapsed());st.count+=1;
   if check {assert!(rx.open(&p,&f,now_ms().unwrap()).is_err(),"replay accepted");st.replay+=1;}
   if last.elapsed()>=Duration::from_secs(30){st.snapshot(&mut w,start,false);last=Instant::now();}
  }
  // Test expiry at controlled future timestamp in a disposable fresh session.
  if g%128==1 && start.elapsed()<duration {
   g=g.checked_add(1).unwrap();let hs=Instant::now();
   let (mut s,mut r)=pair(&a,&b,&ap,&bp,&roots,&f,channel,g);st.handshake_ns+=hs.elapsed().as_nanos();st.sessions+=1;
   let n=now_ms().unwrap();let p=s.seal(b"expiry",1000,&f,n).unwrap();
   assert!(r.open(&p,&f,n+1001).is_err(),"expired packet accepted");st.expiry+=1;
  }
 }
 st.snapshot(&mut w,start,true);
}
#[test]
#[ignore]
fn endurance(){
 let mode=std::env::var("MDT_MODE").unwrap();
 assert!(mode=="with-totp"||mode=="without-otp");
 let without=mode=="without-otp";
 let seconds:u64=std::env::var("MDT_SECONDS").unwrap().parse().unwrap();
 let workers:usize=std::env::var("MDT_WORKERS").unwrap().parse().unwrap();
 let payload:usize=std::env::var("MDT_PAYLOAD").unwrap().parse().unwrap();
 assert!((1..=8100).contains(&seconds)&&(1..=4).contains(&workers)&&(8..=65536).contains(&payload));
 let path=PathBuf::from(std::env::var("MDT_OUTPUT").unwrap());fs::create_dir_all(&path).unwrap();
 let start=Instant::now();let dur=Duration::from_secs(seconds);
 let handles:Vec<_>=(0..workers).map(|i|{let path=path.clone();thread::spawn(move||worker(i,without,start,dur,path,payload))}).collect();
 for h in handles{h.join().expect("worker failed")}
}
MDT_EOF_native_src_endurance_rs
cat > "$DEST/scripts/run_phase.py" <<'MDT_EOF_scripts_run_phase_py'
#!/usr/bin/env python3
"""Compile and monitor the actual test binary (not the cargo wrapper)."""
import argparse,csv,json,os,pathlib,platform,subprocess,time,resource
P=pathlib.Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser();p.add_argument('--stage',type=int,required=True)
    p.add_argument('--seconds',type=int,required=True);p.add_argument('--workers',type=int,default=2)
    p.add_argument('--payload',type=int,default=256);p.add_argument('--output',type=pathlib.Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    build=subprocess.run(['cargo','test','--offline','--release','--no-run','--message-format=json','--manifest-path',str(P/'native/Cargo.toml')],text=True,capture_output=True)
    (out/'build.log').write_text(build.stdout+build.stderr);build.check_returncode()
    exe=[x['executable'] for l in build.stdout.splitlines() if l.startswith('{') for x in [json.loads(l)] if x.get('reason')=='compiler-artifact' and x.get('executable') and x.get('profile',{}).get('test') and 'lib' in x.get('target',{}).get('kind',[])]
    if len(exe)!=1: raise RuntimeError(f'expected one test executable, got {exe}')
    info={'stage':a.stage,'seconds':a.seconds,'workers':a.workers,'payload':a.payload,'platform':platform.platform(),'cpu':next((l.split(':',1)[1].strip() for l in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),'unknown'),'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),'rust':subprocess.check_output(['rustc','--version'],text=True).strip(),'sha':os.environ.get('GITHUB_SHA'),'run_id':os.environ.get('GITHUB_RUN_ID')}
    (out/'environment.json').write_text(json.dumps(info,indent=2))
    modes=['with-totp','without-otp'] if a.stage%2 else ['without-otp','with-totp']
    failed=False
    for mode in modes:
        d=out/mode;d.mkdir(exist_ok=True)
        env={**os.environ,'MDT_MODE':mode,'MDT_SECONDS':str(a.seconds),'MDT_WORKERS':str(a.workers),'MDT_PAYLOAD':str(a.payload),'MDT_OUTPUT':str(d)}
        with (d/'test.log').open('w') as log,(d/'resources.csv').open('w',newline='') as res:
            wr=csv.writer(res);wr.writerow(['elapsed_s','cpu_seconds','rss_kib','highwater_kib'])
            before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.monotonic();proc=subprocess.Popen([exe[0],'--ignored','--exact','endurance::endurance','--nocapture','--test-threads=1'],env=env,stdout=log,stderr=subprocess.STDOUT)
            hz=os.sysconf('SC_CLK_TCK')
            while proc.poll() is None:
                try:
                    stat=pathlib.Path(f'/proc/{proc.pid}/stat').read_text().rsplit(')',1)[1].split()
                    status=pathlib.Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    get=lambda key:next((int(l.split()[1]) for l in status if l.startswith(key+':')),0)
                    wr.writerow([round(time.monotonic()-start,3),(int(stat[11])+int(stat[12]))/hz,get('VmRSS'),get('VmHWM')]);res.flush()
                except (FileNotFoundError,ProcessLookupError): pass
                try: proc.wait(timeout=2)
                except subprocess.TimeoutExpired: pass
            elapsed=time.monotonic()-start;after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result={'mode':mode,'returncode':proc.returncode,'process_elapsed_s':elapsed,'cpu_seconds':(after.ru_utime-before.ru_utime)+(after.ru_stime-before.ru_stime)}
        (d/'status.json').write_text(json.dumps(result,indent=2));print(result,flush=True)
        failed|=proc.returncode!=0
    return int(failed)
if __name__=='__main__': raise SystemExit(main())
MDT_EOF_scripts_run_phase_py
cat > "$DEST/scripts/aggregate.py" <<'MDT_EOF_scripts_aggregate_py'
#!/usr/bin/env python3
"""Public summary with fail-closed acceptance; never interpret missing phases as success."""
import argparse,csv,json,math,pathlib,statistics
MODES=('with-totp','without-otp')
BINS=[1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384,32768,65536,131072,18446744073709551615]
def percentile(h,p):
    n=sum(h)
    if not n:return None
    k=math.ceil(n*p);acc=0
    for edge,count in zip(BINS,h):
        acc+=count
        if acc>=k:return edge if edge!=BINS[-1] else '>131072'
def phase(d,mode,stage,seconds,workers):
    obj={'stage':stage,'mode':mode,'complete':False,'messages':0,'sessions':0,'tamper_rejected':0,'replay_rejected':0,'expiry_rejected':0,'latency_sum_ns':0,'handshake_sum_ns':0,'hist':[0]*len(BINS),'seconds':0,'cpu_seconds':0,'rss_max_kib':0,'rss_first_kib':None,'rss_last_kib':None,'error':None,'worker_samples':[]}
    try:
        root=d/mode;meta=json.loads((d/'environment.json').read_text());st=json.loads((root/'status.json').read_text())
        assert meta['stage']==stage and meta['seconds']==seconds and meta['workers']==workers and meta['payload']==256
        obj['seconds']=st['process_elapsed_s'];obj['cpu_seconds']=st['cpu_seconds']
        with (root/'resources.csv').open() as f: rs=list(csv.DictReader(f))
        if rs:
            obj['rss_max_kib']=max(int(r['highwater_kib']) for r in rs)
            obj['rss_first_kib']=int(rs[0]['rss_kib']);obj['rss_last_kib']=int(rs[-1]['rss_kib'])
        paths=list(root.glob('worker-*.csv'));assert len(paths)==workers
        for path in paths:
            with path.open() as f: rows=list(csv.DictReader(f))
            assert rows
            row=rows[-1]
            for key in ('messages','sessions','tamper_rejected','replay_rejected','expiry_rejected','latency_sum_ns','handshake_sum_ns'):obj[key]+=int(row[key])
            hist=[int(row[f'le_{b}_us']) for b in BINS]
            assert sum(hist)==int(row['messages'])
            obj['hist']=[a+b for a,b in zip(obj['hist'],hist)]
            obj['worker_samples'].append({'file':path.name,'elapsed_s':float(row['elapsed_s']),'complete':int(row['complete'])})
        obj['complete']=(st['returncode']==0 and len(rs)>0 and obj['messages']>0 and obj['tamper_rejected']>0 and obj['replay_rejected']>0 and obj['expiry_rejected']>0 and all(w['complete']==1 and w['elapsed_s']>=seconds for w in obj['worker_samples']) and obj['seconds']>=seconds)
        if not obj['complete']:obj['error']='incomplete test, failed process or insufficient evidence'
    except Exception as exc: obj['error']=f'{type(exc).__name__}: {exc}'
    return obj
def main():
    p=argparse.ArgumentParser();p.add_argument('--input',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--stages',type=int,required=True);p.add_argument('--seconds',type=int,required=True);p.add_argument('--workers',type=int,default=2);p.add_argument('--target-per-mode',type=int,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    stages=[phase(a.input/f'endurance-phase-{i}',m,i,a.seconds,a.workers) for i in range(1,a.stages+1) for m in MODES]
    overview={}
    for m in MODES:
        rows=[r for r in stages if r['mode']==m];h=[sum(r['hist'][i] for r in rows) for i in range(len(BINS))]
        count=sum(r['messages'] for r in rows);dur=sum(r['seconds'] for r in rows);cpu=sum(r['cpu_seconds'] for r in rows)
        overview[m]={'messages':count,'sessions':sum(r['sessions'] for r in rows),'completed_stages':sum(r['complete'] for r in rows),'wall_seconds':dur,'cpu_seconds':cpu,'mean_cpu_cores':cpu/dur if dur else None,'throughput':count/dur if dur else None,'max_rss_kib':max(r['rss_max_kib'] for r in rows),'latency_mean_us':sum(r['latency_sum_ns'] for r in rows)/count/1000 if count else None,'p50_upper_us':percentile(h,.5),'p95_upper_us':percentile(h,.95),'p99_upper_us':percentile(h,.99),'tamper_rejected':sum(r['tamper_rejected'] for r in rows),'replay_rejected':sum(r['replay_rejected'] for r in rows),'expiry_rejected':sum(r['expiry_rejected'] for r in rows),'pass':all(r['complete'] for r in rows) and count>=a.target_per_mode and dur>=a.stages*a.seconds}
    passed=all(v['pass'] for v in overview.values())
    result={'status':'PASS' if passed else 'INCOMPLETE_OR_FAIL','target_per_mode':a.target_per_mode,'planned_seconds_per_mode':a.stages*a.seconds,'overview':overview,'stages':stages}
    (a.output/'results.json').write_text(json.dumps(result,indent=2))
    lines=['# MDT-PQC 4.2 research endurance',f"**Status: {result['status']}**",f"Planned: {a.stages} stages × {a.seconds}s per mode, {a.target_per_mode:,} verified messages minimum per mode.",'','| Metric | With TOTP | Without six-digit OTP |','|---|---:|---:|']
    for k in overview[MODES[0]]:
        vals=[overview[m][k] for m in MODES]
        lines.append('| '+k+' | '+' | '.join(f'{v:,.3f}' if isinstance(v,float) else str(v) for v in vals)+' |')
    lines+=['','| Stage | Mode | Verified messages | Complete | Error |','|---:|---|---:|---|---|']
    for r in stages:lines.append(f"| {r['stage']} | {r['mode']} | {r['messages']} | {r['complete']} | {(r['error'] or '').replace('|','/')} |")
    lines+=['','Scope: two independent native workers, in-process HMAC factor; no daemon IPC, no network transport. TOTP ablation replaces only six-digit OTP with a constant; full HMAC/epoch/expiry retained. Percentiles are histogram upper bounds. Wall/CPU include process setup and session handshakes; message latency excludes handshake and includes occasional tamper checks. Peak RSS sampled, not proof of erasure or absence of leaks. A fresh process is used for each phase; 72h accumulated, not uptime of one process. Missing data fails closed. No claim of production security.']
    (a.output/'REPORT.md').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines))
    return 0 if passed else 1
if __name__=='__main__':raise SystemExit(main())
MDT_EOF_scripts_aggregate_py
cat > "$DEST/README.md" <<'MDT_EOF_README_md'
# MDT-PQC 4.2 Endurance Research — 72h / 100 million messages
Fernando Bueno / SkylineNando — Apache-2.0. Research only.
This separate copy of the 4.2.0-alpha.1 native library preserves the production
TOTP logic: the ablation is available only in a Rust test build (cfg(test)).
No changes to the official archive or tag. The test uses actual ML-KEM-768,
X25519, ML-DSA-65, Ed25519, HKDF and AES-256-GCM through OpenSSL 3.5+.
Two independent native worker threads per process. Each sends and receives
matching 256-byte messages, with a fresh signed session every 256 packets.
Each worker reuses its identities and roots; generates fresh ephemeral keys per
session; asserts decrypted bytes match. Real time for normal messages, controlled
future timestamp for periodic expiry check. Periodic tamper and replay assertions.
The factor is a real HMAC in-process using the factor daemon domain and framing,
but not a separate daemon: no IPC, service rate limits, seed isolation or network
are measured in endurance. The ordinary preflight regression covers the existing
daemon policy/socket test (some environments may skip the socket test).
A/B control replaces the 6-byte TOTP with 000000 without computing it; retains
full HMAC, independent epoch/factor and clock/expiry policy. This isolates the
cost of the six-digit computation, not the cost of removing all temporal controls.
Both variants use identical workloads and two workers; order alternates by stage.
The 72 hours are accumulated across 16 runner jobs × 2 × 8,100 s; each mode
runs for 36 hours. The jobs are serialized, but runner allocation and job
order are not guaranteed. Fresh process each phase. Job setup adds wall time.
Minimum target 50 million valid encrypt/decrypt roundtrips per mode, 100 million
combined; continue until scheduled duration even if target is met earlier.
If target is not met, report fails; do not fabricate completion or extend
unboundedly. CPU and resources are measured for the test process; latency
histogram uses upper-bound buckets, includes occasional tamper attempt but
excludes session setup. Count of successful security checks is separate; any
unexpected acceptance or decryption failure causes process failure.
The summary includes all phase status, counts, CPU, peak sampled RSS,
throughput, latency mean/P50/P95/P99, adversarial counters, and raw
per-worker 30-second checkpoints + process resources samples.
No guarantees of 72h continuous process uptime, memory erasure or formal proof.
A/B comparison must not be interpreted as a difference in cryptographic security.
This new Rust harness has not been compiled locally (Rust is unavailable).
The Python aggregation was tested using synthetic complete/missing-data fixtures;
workflow YAML was parsed locally, not executed by GitHub. Preflight must pass
before long phases begin. Never report synthetic fixtures as benchmark results.

## Installation in GitHub
1. Extract the ZIP. Add directory research/mdt42-endurance to your repository,
   without changing archives or tags.
2. Create .github/workflows/mdt42-endurance.yml in the repository ROOT using
   the supplied visible mdt42-endurance.yml (the same workflow is also in .github).
3. Open Actions > MDT-PQC 4.2 endurance - 72h - TOTP A/B > Run workflow.
   full_run=true selects 72 hours, after a mandatory short preflight.
   full_run=false selects only short smoke stages. Standard public runners.
4. Review run summary and artifacts; raw phase artifacts and final report are
   available for up to 90 days (repository retention rules apply).
   For permanent publication, review final REPORT.md/results.json and commit
   to a separate research-results directory; this workflow deliberately has
   read-only repository permissions. Failure/incomplete is reported, not hidden.
5. Cancellation is safe for repository content; cancelled runs may lose the
   current stage's local checkpoints before upload. Completed stage artifacts remain.
MDT_EOF_README_md
echo "Endurance research harness prepared from verified archive."
