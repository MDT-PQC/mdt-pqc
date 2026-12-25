import {createTemporalSecrets,clearRoots} from './temporal.js';
import http from 'node:http';import {readFileSync} from 'node:fs';import {fileURLToPath} from 'node:url';
import {createIdentity,Sender,Receiver,inspectPacket,MAX_PLAINTEXT} from './protocol.js';
import {encodeAxiom,decodeAxiom} from './axiom.js';
const port=Number(process.env.PORT||8787);if(!Number.isInteger(port)||port<1024||port>65535)throw Error('PORT inválida.');
const host='127.0.0.1',expectedHost=host+':'+port,origin='http://'+expectedHost;
const files=new Map([['/',[readFileSync(new URL('../public/index.html',import.meta.url)),'text/html; charset=utf-8']],['/Axiom-Geometry.ttf',[readFileSync(new URL('../public/Axiom-Geometry.ttf',import.meta.url)),'font/ttf']]]);
const alice=createIdentity(),bob=createIdentity(),roots=createTemporalSecrets(),context='demo.alice-bob',opts={temporalSecrets:roots,context},receiver=new Receiver(bob,[alice.public],opts),sender=new Sender(alice,bob.public,opts);
const token=crypto.randomUUID();
let current=null,index=0;
function decodeBinaryText(x){if(typeof x!=='string'||x.length>95000||!/^[A-Za-z0-9_-]+$/.test(x))throw Error('Base64url inválido.');const b=Buffer.from(x,'base64url');if(b.toString('base64url')!==x)throw Error('Base64url inválido.');return b}
function reply(res,status,payload,type='application/json; charset=utf-8'){res.writeHead(status,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"});res.end(type.startsWith('application/json')?JSON.stringify(payload):payload)}
async function body(req){let size=0,chunks=[];for await(const b of req){size+=b.length;if(size>460000)throw Error('Requisição muito grande.');chunks.push(b)}return JSON.parse(Buffer.concat(chunks).toString('utf8'))}
const server=http.createServer(async(req,res)=>{
 if(req.headers.host!==expectedHost)return reply(res,403,{error:'Host inválido.'});
 if(req.method==='GET'&&files.has(req.url)){const [data,type]=files.get(req.url);return reply(res,200,req.url==='/'?data.toString('utf8').replace('__DEMO_TOKEN__',token):data,type)}
 if(req.method!=='POST'||!['/seal','/open'].includes(req.url))return reply(res,404,{error:'Rota inexistente.'});
 if(req.headers.origin!==origin||req.headers['x-demo-token']!==token||req.headers['content-type']!=='application/json')return reply(res,403,{error:'Requisição não autorizada.'});
 try{const x=await body(req);if(req.url==='/seal'){
  if(typeof x.text!=='string'||Buffer.byteLength(x.text)>MAX_PLAINTEXT)throw Error('Texto inválido.');
  let certBytes=0;if(!current||index>=current.count||Date.now()>current.expires-1500){const cert=receiver.issueBatch(alice.public.id,{count:32});current=sender.installBatch(cert);index=0;certBytes=cert.length}const raw=sender.seal(x.text,current.id,index++);const p=inspectPacket(raw);return reply(res,200,{binary:raw.toString('base64url'),axiom:encodeAxiom(raw),cipherDisplay:encodeAxiom(raw),bytes:raw.length,prekeyBytes:certBytes,created:p.created,expires:p.expires});
 }
 const raw=x.format==='axiom'?decodeAxiom(x.packet):decodeBinaryText(x.packet);const text=receiver.open(raw);return reply(res,200,{text});
 }catch(e){return reply(res,400,{error:e.message})}
});
server.listen(port,host,()=>console.log('Laboratório MDT-PQC 3.3: '+origin+' (somente computador local)'));

for(const sig of ['SIGINT','SIGTERM'])process.on(sig,()=>{receiver.close();sender.close();clearRoots(roots);server.close(()=>process.exit(0));});
