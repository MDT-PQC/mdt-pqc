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
  let mut otp=totp(t,slot)?;let binding=m(t,&[DOMAIN,b"totp-full",&self.id,&b])?;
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
