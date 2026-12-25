import {readFileSync,writeFileSync} from 'node:fs';
const files=['src/temporal.js','src/replay.js','src/protocol.js','src/axiom.js','src/demo.js'];
let combined="/* MDT-PQC 3.3 — arquivo independente gerado dos módulos. Experimental, não auditado. */\nimport crypto from 'node:crypto';\nimport {DatabaseSync} from 'node:sqlite';\nimport {existsSync,openSync,closeSync} from 'node:fs';\nconst {createHmac}=crypto;\n";
for(const file of files){let s=readFileSync(new URL('../'+file,import.meta.url),'utf8');s=s.replace(/^import .*;\r?\n/gm,'').replace(/^export /gm,'');combined+='\n// '+file+'\n'+s}
writeFileSync(new URL('../protocolo-hibrido.mjs',import.meta.url),combined);
