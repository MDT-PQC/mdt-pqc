#!/usr/bin/env python3
"""Linux research factor daemon. Dedicated OS UID recommended. No seed export."""
import argparse, hashlib, hmac, os, socket, stat, struct, time
from collections import deque
DOMAIN=b"MDT-PQC/4.2/factor"
def frame(*parts): return b"".join(struct.pack(">I",len(p))+p for p in parts)
class Policy:
    def __init__(self,seed,clock=time.time,mono=time.monotonic,rate=20000,capacity=64):
        if len(seed)!=32 or not 1<=rate<=100000 or not 1<=capacity<=256: raise ValueError("configuration")
        self.seed=seed; self.clock=clock; self.mono=mono; self.rate=rate; self.capacity=capacity
        self.last_slot=-1; self.sessions={}; self.calls=deque()
    def derive(self,req):
        if len(req)!=77 or req[:4]!=b"MDF2" or req[4] not in (1,2): raise ValueError("request")
        purpose=req[4:5];sid=req[5:37];scope=req[37:69];slot=int.from_bytes(req[69:77],"big")
        current=int(self.clock()//30); m=self.mono()
        if current<self.last_slot: raise ValueError("clock rollback")
        self.last_slot=current
        if abs(current-slot)>1: raise ValueError("slot")
        while self.calls and self.calls[0]<=m-1: self.calls.popleft()
        if len(self.calls)>=self.rate: raise ValueError("rate")
        self.calls.append(m)
        for key,(_,deadline) in list(self.sessions.items()):
            if deadline<=m: del self.sessions[key]
        if purpose==b"\x01":
            existing=self.sessions.get(sid)
            if existing and existing[0]!=scope: raise ValueError("scope mismatch")
            if not existing:
                if len(self.sessions)>=self.capacity: raise ValueError("capacity")
                self.sessions[sid]=(scope,m+60)
        elif sid not in self.sessions: raise ValueError("unknown session")
        return hmac.digest(self.seed,frame(DOMAIN,purpose,sid,scope,req[69:77]),"sha256")
def load_seed(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077: raise ValueError("seed must be service-owned, mode 0600")
        b=os.read(fd,33)
        if len(b)!=32: raise ValueError("seed size")
        return b
    finally: os.close(fd)
def read_req(s):
    data=bytearray()
    while len(data)<78:
        b=s.recv(78-len(data))
        if not b: break
        data.extend(b)
    return bytes(data)
def serve(path,policy,allowed_uid,gid=None):
    # Existing path is not unlinked: avoid replacing arbitrary filesystem objects.
    old=os.umask(0o117)
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as server:
            server.bind(path)
            os.chmod(path,0o660)
            if gid is not None: os.chown(path,-1,gid)
            server.listen(16)
            try:
                while True:
                    cli,_=server.accept()
                    with cli:
                        cli.settimeout(2)
                        try:
                            pid,uid,pgid=struct.unpack("3i",cli.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                            req=read_req(cli)
                            if uid!=allowed_uid: raise ValueError("peer")
                            result=policy.derive(req);cli.sendall(b"\x00"+result)
                        except (ValueError,OSError,OverflowError):
                            try: cli.sendall(b"\x01")
                            except OSError: pass
            finally:
                os.unlink(path)
    finally: os.umask(old)
if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--socket",required=True);p.add_argument("--seed-file",required=True)
    p.add_argument("--allow-uid",required=True,type=int);p.add_argument("--socket-gid",type=int);p.add_argument("--rate",type=int,default=20000)
    a=p.parse_args();serve(a.socket,Policy(load_seed(a.seed_file),rate=a.rate),a.allow_uid,a.socket_gid)
