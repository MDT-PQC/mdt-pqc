// Codificação visual reversível: NÃO adiciona segurança criptográfica.
// 0-9 ASCII e seis caracteres privados da fonte Axiom Geometry.
const alphabet='0123456789'+String.fromCharCode(0xe100,0xe101,0xe102,0xe103,0xe104,0xe105);
export function encodeAxiom(bytes){return Array.from(Buffer.from(bytes),b=>alphabet[b>>4]+alphabet[b&15]).join('')}
export function decodeAxiom(s,{maxBytes=110000}={}){
 if(typeof s!=='string'||s.length%2!==0||s.length>maxBytes*2)throw Error('Tamanho AXIOM inválido.');
 const result=Buffer.alloc(s.length/2);for(let i=0;i<s.length;i+=2){let hi=alphabet.indexOf(s[i]),lo=alphabet.indexOf(s[i+1]);if(hi<0||lo<0)throw Error('Símbolo AXIOM inválido.');result[i/2]=hi*16+lo}return result
}
