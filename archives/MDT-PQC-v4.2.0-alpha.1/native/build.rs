use std::{env,path::PathBuf,process::Command};
fn run(c:&mut Command){assert!(c.status().expect("C toolchain").success(),"native build failed");}
fn main(){
 let out=PathBuf::from(env::var_os("OUT_DIR").unwrap());
 let o=out.join("mdt_crypto.o"); let a=out.join("libmdtshim.a");
 run(Command::new(env::var("CC").unwrap_or_else(|_|"cc".into())).args(["-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-c","c/crypto.c","-o"]).arg(&o));
 run(Command::new(env::var("AR").unwrap_or_else(|_|"ar".into())).arg("crs").arg(&a).arg(&o));
 println!("cargo:rustc-link-search=native={}",out.display());
 println!("cargo:rustc-link-lib=static=mdtshim");println!("cargo:rustc-link-lib=crypto");
 println!("cargo:rerun-if-changed=c/crypto.c");println!("cargo:rerun-if-changed=c/crypto.h");
}
