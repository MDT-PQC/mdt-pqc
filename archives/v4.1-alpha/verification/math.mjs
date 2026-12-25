import assert from 'node:assert/strict';
import {wireSizes} from '../src/ratchet.js';
const h=wireSizes.request+wireSizes.offer+wireSizes.response+wireSizes.ack;
const q=10**6;
const result={totpDigits:6,maximumUniformCodeEntropyBits:Math.log2(1e6),idealClassicalCodeGuess:{oneTry:1e-6,millionDistinctTries:1},idealIndependent256BitKeyGuess:{trials:q,upperBound:q/2**256},idealSingleTagGuessUnionBound:{trials:q,upperBound:q/2**128},handshakeBytes:h,amortizedHandshakeBytes:{balanced256:h/256,performance4096:h/4096},payload256:{noPadDataBytes:256+wireSizes.dataOverhead,pad512DataBytes:512+wireSizes.dataOverhead-4},scope:'Ideal uniform key/tag guessing, not total AEAD, KEM, HKDF or full-protocol security, no quantum resource claims. Conditional factor isolation must be real.'};
assert.equal(h,12733);assert.equal(result.payload256.noPadDataBytes,390);assert.equal(result.payload256.pad512DataBytes,642);
console.log(JSON.stringify(result,null,2));
