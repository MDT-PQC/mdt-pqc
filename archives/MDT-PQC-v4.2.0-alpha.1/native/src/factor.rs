use crate::crypto::{Result,Secret};
use std::{io::{Read,Write},os::unix::net::UnixStream,path::PathBuf,time::Duration};
pub trait Factor {fn derive(&self,purpose:u8,session:&[u8;32],scope:&[u8;32],slot:u64)->Result<Secret>;}
/// Unix socket to process running under independently provisioned identity.
/// No seed or export operation. The client can request authorized in-window outputs.
pub struct UnixFactor{socket:PathBuf}
impl UnixFactor{pub fn new(socket:PathBuf)->Self{Self{socket}}}
impl Factor for UnixFactor{
 fn derive(&self,purpose:u8,session:&[u8;32],scope:&[u8;32],slot:u64)->Result<Secret>{
  if purpose!=1&&purpose!=2{return Err("factor purpose")}
  let mut c=UnixStream::connect(&self.socket).map_err(|_|"factor unavailable")?;
  let t=Some(Duration::from_secs(2));c.set_read_timeout(t).map_err(|_|"factor timeout")?;c.set_write_timeout(t).map_err(|_|"factor timeout")?;
  let mut req=[0u8;77];req[..4].copy_from_slice(b"MDF2");req[4]=purpose;req[5..37].copy_from_slice(session);req[37..69].copy_from_slice(scope);req[69..].copy_from_slice(&slot.to_be_bytes());
  c.write_all(&req).map_err(|_|"factor transport")?;c.shutdown(std::net::Shutdown::Write).map_err(|_|"factor transport")?;
  let mut status=[0];c.read_exact(&mut status).map_err(|_|"factor transport")?;if status[0]!=0{return Err("factor denied")}
  let mut out=Secret([0;32]);c.read_exact(&mut out.0).map_err(|_|"factor transport")?;let mut end=[0];if c.read(&mut end).map_err(|_|"factor transport")?!=0{return Err("factor trailing bytes")}Ok(out)
 }
}
