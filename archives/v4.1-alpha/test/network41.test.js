import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,createConnection} from 'node:net';
import {randomBytes} from 'node:crypto';
import {createIdentity} from '../src/session41.js';
import {Sender,Receiver} from '../src/ratchet.js';
import {createTemporalFactor} from '../src/factor.js';
const MAX=70000;
function encode(b){const n=Buffer.alloc(4);n.writeUInt32BE(b.length);return Buffer.concat([n,b])}
function read(socket,onMessage,onError){
 let acc=Buffer.alloc(0),expected=null,done=false;
 socket.on('data',chunk=>{if(done)return;if(acc.length+chunk.length>MAX+4){done=true;onError(Error('limit'));return}acc=Buffer.concat([acc,chunk]);if(expected===null&&acc.length>=4){expected=acc.readUInt32BE();if(expected>MAX||expected<1){done=true;onError(Error('framing'));return}}
 if(expected!==null&&acc.length>=expected+4){done=true;if(acc.length!==expected+4){onError(Error('trailing'));return}onMessage(acc.subarray(4))}});
 socket.on('error',onError);
}
test('real loopback TCP fragmented frames, lost ack, multiple rekeys',async()=>{
 const a=createIdentity(),b=createIdentity(),r={totp:randomBytes(32),epoch:randomBytes(32)},seed=randomBytes(32),fa=createTemporalFactor(seed),fb=createTemporalFactor(seed);
 const common={context:'tcp-loopback',roots:r,mode:'balanced'};
 const tx=new Sender({...common,identity:a,peer:b.public,factor:fa,rekeyEvery:8}),rx=new Receiver({...common,identity:b,peer:a.public,factor:fb});
 let drop=true,received=0;
 const sockets=new Set();
 const server=createServer(socket=>{sockets.add(socket);socket.setTimeout(1500,()=>socket.destroy());socket.on('close',()=>sockets.delete(socket));read(socket,wire=>{try{let out=rx.handle(wire);if(wire[4]===5){assert.equal(out.toString(),'tcp-'+received);received++;out.fill(0);out=Buffer.from('ok')}if(out[4]===4&&wire[4]===3&&drop){drop=false;socket.destroy();return}const b=encode(out);socket.write(b.subarray(0,3));socket.end(b.subarray(3))}catch{socket.destroy()}},()=>socket.destroy())});
 try{
  await new Promise((ok,fail)=>{server.once('error',fail);server.listen(0,'127.0.0.1',ok)});
  const port=server.address().port;
  const rpc=wire=>new Promise((ok,fail)=>{const socket=createConnection({host:'127.0.0.1',port});socket.setTimeout(1500,()=>socket.destroy(Error('timeout')));let done=false;const reject=e=>{if(!done){done=true;fail(e)}socket.destroy()};socket.on('close',()=>{if(!done)reject(Error('socket closed'))});read(socket,out=>{done=true;ok(out);socket.destroy()},reject);socket.on('connect',()=>{const b=encode(wire);socket.write(b.subarray(0,2));socket.write(b.subarray(2,13));socket.write(b.subarray(13))})});
  for(let i=0;i<40;i++){const p=Buffer.from('tcp-'+i);const w=await tx.seal(p,rpc);assert.equal((await rpc(w)).toString(),'ok')}
  assert.equal(received,40);assert.equal(tx.generation,5);assert.equal(rx.generation,5);assert.equal(drop,false);
 }finally{for(const s of sockets)s.destroy();await new Promise(ok=>server.close(ok));tx.close();rx.close();fa.close();fb.close();seed.fill(0);r.totp.fill(0);r.epoch.fill(0)}
});
