import os,sys,unittest,tempfile,subprocess,socket,time,struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"factor"))
from service import Policy,load_seed
def request(p,s=b"s"*32,c=b"c"*32,t=0):return b"MDF2"+bytes([p])+s+c+struct.pack(">Q",t)
class FactorTests(unittest.TestCase):
 def setUp(self):
  self.t=3000;self.m=0;self.p=Policy(b"k"*32,lambda:self.t,lambda:self.m,rate=5,capacity=2)
 def test_scoped(self):
  a=self.p.derive(request(1,t=100));b=self.p.derive(request(2,t=100));self.assertNotEqual(a,b);self.assertEqual(b,self.p.derive(request(2,t=100)))
 def test_no_packet_without_session(self):
  with self.assertRaises(ValueError):self.p.derive(request(2,t=100))
 def test_expired(self):
  self.p.derive(request(1,t=100));self.t+=60;self.m+=60
  with self.assertRaises(ValueError):self.p.derive(request(2,t=100))
  with self.assertRaises(ValueError):self.p.derive(request(2,t=102))
 def test_clock_rollback(self):
  self.p.derive(request(1,t=100));self.t-=30
  with self.assertRaises(ValueError):self.p.derive(request(1,t=99))
 def test_bound_capacity(self):
  self.p.derive(request(1,t=100));self.p.derive(request(1,s=b"x"*32,t=100))
  with self.assertRaises(ValueError):self.p.derive(request(1,s=b"y"*32,t=100))
 def test_rate(self):
  for _ in range(5):self.p.derive(request(1,t=100))
  with self.assertRaises(ValueError):self.p.derive(request(1,t=100))
 def test_bad_scope(self):
  self.p.derive(request(1,t=100))
  with self.assertRaises(ValueError):self.p.derive(request(1,c=b"x"*32,t=100))
 def test_invalid_command(self):
  for x in [b"",request(3,t=100),request(1,t=100)+b"x"]:
   with self.assertRaises(ValueError):self.p.derive(x)
 def test_seed_permissions(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"secret";p.write_bytes(b"k"*32);p.chmod(0o644)
   with self.assertRaises(ValueError):load_seed(p)
   p.chmod(0o600);self.assertEqual(load_seed(p),b"k"*32)
 def test_real_separate_process_and_uid_denial(self):
  try:
   probe=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);probe.close()
  except PermissionError:self.skipTest("AF_UNIX blocked by execution sandbox")
  with tempfile.TemporaryDirectory() as d:
   root=Path(d);seed=root/"seed";seed.write_bytes(os.urandom(32));seed.chmod(0o600)
   for allowed in (os.getuid(),os.getuid()+1):
    sock=root/("p"+str(allowed));p=subprocess.Popen([sys.executable,str(ROOT/"factor/service.py"),"--socket",str(sock),"--seed-file",str(seed),"--allow-uid",str(allowed)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    try:
     for _ in range(100):
      if sock.exists():break
      if p.poll() is not None:self.fail("daemon exit: "+p.stderr.read().decode())
      time.sleep(.01)
     def call(req):
      with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as c:
       c.settimeout(2);c.connect(str(sock));c.sendall(req);c.shutdown(socket.SHUT_WR)
       out=b""
       while True:
        b=c.recv(64)
        if not b:break
        out+=b
       return out
     slot=int(time.time()//30)
     resp=call(request(1,t=slot))
     if allowed==os.getuid():
      self.assertEqual(len(resp),33);self.assertEqual(resp[0],0)
      self.assertEqual(call(request(2,t=slot))[0],0)
      self.assertEqual(call(request(3,t=slot)),b"\x01")
      self.assertEqual(call(request(2,t=slot-4)),b"\x01")
     else:self.assertEqual(resp,b"\x01")
    finally:
     p.terminate();p.wait(timeout=3);p.stderr.close()
if __name__=="__main__":unittest.main(verbosity=2)
