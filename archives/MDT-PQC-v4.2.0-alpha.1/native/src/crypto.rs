use std::{ffi::c_void,ptr::NonNull};
pub type Result<T> = std::result::Result<T,&'static str>;
extern "C" {
 fn mdt_zero(p:*mut c_void,n:usize);
 fn mdt_rng(p:*mut u8,n:usize)->i32;
 fn mdt_hash(p:*const u8,n:usize,o:*mut u8)->i32;
 fn mdt_hmac(k:*const u8,kn:usize,p:*const u8,n:usize,o:*mut u8)->i32;
 fn mdt_hkdf(k:*const u8,kn:usize,s:*const u8,sn:usize,i:*const u8,in_:usize,o:*mut u8)->i32;
 fn mdt_eq(a:*const u8,b:*const u8,n:usize)->i32;
 fn mdt_keygen(a:i32)->*mut c_void; fn mdt_keyfree(k:*mut c_void);
 fn mdt_public(k:*mut c_void,o:*mut u8,n:*mut usize)->i32;
 fn mdt_import(a:i32,p:*const u8,n:usize)->*mut c_void;
 fn mdt_encap(k:*mut c_void,c:*mut u8,n:*mut usize,s:*mut u8)->i32;
 fn mdt_decap(k:*mut c_void,c:*const u8,n:usize,s:*mut u8)->i32;
 fn mdt_sign(k:*mut c_void,p:*const u8,n:usize,s:*mut u8,sn:*mut usize)->i32;
 fn mdt_verify(k:*mut c_void,p:*const u8,n:usize,s:*const u8,sn:usize)->i32;
 fn mdt_seal(k:*const u8,iv:*const u8,a:*const u8,an:usize,p:*const u8,n:usize,o:*mut u8,t:*mut u8)->i32;
 fn mdt_open(k:*const u8,iv:*const u8,a:*const u8,an:usize,p:*const u8,n:usize,t:*const u8,o:*mut u8)->i32;
}
fn ok(x:i32)->Result<()> {if x==1{Ok(())}else{Err("OpenSSL operation rejected")}}
pub fn wipe(a:&mut[u8]){unsafe{mdt_zero(a.as_mut_ptr().cast(),a.len())}}
pub struct Secret(pub(crate) [u8;32]);
impl Secret {pub fn random()->Result<Self>{Ok(Self(random()?))} pub fn from_bytes(mut a:[u8;32])->Self{let s=Self(a);wipe(&mut a);s} pub(crate) fn copy(&self)->Self{Self(self.0)}}
impl Drop for Secret{fn drop(&mut self){wipe(&mut self.0)}}
pub(crate) struct Sensitive(pub Vec<u8>);
impl Drop for Sensitive{fn drop(&mut self){wipe(&mut self.0)}}
pub fn random<const N:usize>()->Result<[u8;N]>{let mut x=[0;N];ok(unsafe{mdt_rng(x.as_mut_ptr(),N)})?;Ok(x)}
pub(crate) fn hash(p:&[u8])->Result<[u8;32]>{let mut x=[0;32];ok(unsafe{mdt_hash(p.as_ptr(),p.len(),x.as_mut_ptr())})?;Ok(x)}
pub(crate) fn hmac(k:&Secret,p:&[u8])->Result<Secret>{let mut x=Secret([0;32]);ok(unsafe{mdt_hmac(k.0.as_ptr(),32,p.as_ptr(),p.len(),x.0.as_mut_ptr())})?;Ok(x)}
pub(crate) fn hkdf(ikm:&[u8],salt:&[u8],info:&[u8])->Result<Secret>{let mut x=Secret([0;32]);ok(unsafe{mdt_hkdf(ikm.as_ptr(),ikm.len(),salt.as_ptr(),salt.len(),info.as_ptr(),info.len(),x.0.as_mut_ptr())})?;Ok(x)}
pub(crate) fn eq(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&unsafe{mdt_eq(a.as_ptr(),b.as_ptr(),a.len())==1}}
pub(crate) struct Key(NonNull<c_void>);
impl Drop for Key{fn drop(&mut self){unsafe{mdt_keyfree(self.0.as_ptr())}}}
impl Key{
 pub fn generate(alg:i32)->Result<Self>{NonNull::new(unsafe{mdt_keygen(alg)}).map(Self).ok_or("keygen")}
 pub fn import(alg:i32,der:&[u8])->Result<Self>{NonNull::new(unsafe{mdt_import(alg,der.as_ptr(),der.len())}).map(Self).ok_or("invalid canonical key")}
 pub fn public(&self)->Result<Vec<u8>>{let mut v=vec![0;4096];let mut n=v.len();ok(unsafe{mdt_public(self.0.as_ptr(),v.as_mut_ptr(),&mut n)})?;v.truncate(n);Ok(v)}
 pub fn encapsulate(&self,len:usize)->Result<(Vec<u8>,Secret)>{let mut c=vec![0;len];let mut n=len;let mut s=Secret([0;32]);ok(unsafe{mdt_encap(self.0.as_ptr(),c.as_mut_ptr(),&mut n,s.0.as_mut_ptr())})?;if n!=len{return Err("KEM size")}Ok((c,s))}
 pub fn decapsulate(&self,c:&[u8],len:usize)->Result<Secret>{if c.len()!=len{return Err("KEM size")}let mut s=Secret([0;32]);ok(unsafe{mdt_decap(self.0.as_ptr(),c.as_ptr(),c.len(),s.0.as_mut_ptr())})?;Ok(s)}
 pub fn sign(&self,p:&[u8],len:usize)->Result<Vec<u8>>{let mut s=vec![0;len];let mut n=len;ok(unsafe{mdt_sign(self.0.as_ptr(),p.as_ptr(),p.len(),s.as_mut_ptr(),&mut n)})?;if n!=len{return Err("signature size")}Ok(s)}
 pub fn verify(&self,p:&[u8],s:&[u8])->Result<()>{ok(unsafe{mdt_verify(self.0.as_ptr(),p.as_ptr(),p.len(),s.as_ptr(),s.len())})}
}
pub(crate) fn seal(k:&Secret,iv:&[u8;12],a:&[u8],p:&[u8])->Result<(Vec<u8>,[u8;16])>{let mut o=vec![0;p.len()+16];let mut t=[0;16];ok(unsafe{mdt_seal(k.0.as_ptr(),iv.as_ptr(),a.as_ptr(),a.len(),p.as_ptr(),p.len(),o.as_mut_ptr(),t.as_mut_ptr())})?;o.truncate(p.len());Ok((o,t))}
pub(crate) fn open(k:&Secret,iv:&[u8;12],a:&[u8],p:&[u8],t:&[u8;16])->Result<Vec<u8>>{let mut o=Sensitive(vec![0;p.len()+16]);ok(unsafe{mdt_open(k.0.as_ptr(),iv.as_ptr(),a.as_ptr(),a.len(),p.as_ptr(),p.len(),t.as_ptr(),o.0.as_mut_ptr())})?;o.0.truncate(p.len());Ok(std::mem::take(&mut o.0))}
