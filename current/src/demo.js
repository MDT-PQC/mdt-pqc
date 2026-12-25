import {createIdentity,Sender,Receiver,inspectPacket} from './protocol.js';
import {createTemporalSecrets,clearRoots} from './temporal.js';
import {encodeAxiom,decodeAxiom} from './axiom.js';
const alice=createIdentity(),bob=createIdentity(),roots=createTemporalSecrets(),opts={context:'demo',temporalSecrets:roots};
const r=new Receiver(bob,[alice.public],opts),s=new Sender(alice,bob.public,opts);
try{const cert=r.issueBatch(alice.public.id,{count:1}),b=s.installBatch(cert),p=s.seal(process.argv.slice(2).join(' ')||'Olá, MDT-PQC 3.3!',b.id,0),m=inspectPacket(p),w=encodeAxiom(p);console.log('MDT-PQC 3.3 · AXIOM:',w.slice(0,96)+'…');console.log('Certificado:',cert.length,'bytes; mensagem:',p.length,'bytes; geração:',m.generation);console.log('Mensagem recuperada:',r.open(decodeAxiom(w)));console.log('Prekeys pendentes:',r.pendingPrekeys)}
finally{r.close();s.close();clearRoots(roots)}
