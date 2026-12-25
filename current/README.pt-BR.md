# MDT-PQC 3.3.0
**Multidimensional Temporal Post-Quantum Cryptography** — Fernando Bueno (@skylinenando).

Protótipo de pesquisa experimental, não auditado, sem certificação ou prova formal. Não usar para comunicação sensível. Formato incompatível com 3.2.

## Quatro pilares mantidos
1. ML-KEM-768 real + X25519, encapsulamento novo e par de prekeys de uso único por mensagem.
2. TOTP RFC 6238 de seis dígitos a cada 30 s, raiz secreta independente de 32 bytes e HMAC completo do mesmo segredo. Raiz de época separada.
3. HKDF-SHA256 com ambos segredos KEM, HMAC de época, HMAC TOTP e os seis dígitos, ligado ao cabeçalho, contexto e identificadores.
4. AES-256-GCM, assinaturas obrigatórias ML-DSA-65 e Ed25519 por pacote, validade e anti-replay em memória ou SQLite.

## Novidades
Lotes de até 32 pares de chaves de uso único autenticados por raiz de Merkle com duas assinaturas. O emissor valida uma vez o lote completo e reserva cada índice uma única vez. O receptor consome somente depois de autenticar a mensagem. Cache delimitado, bitmap, exclusão de referências e buckets de replay reduzem estruturas retidas; RSS total é uma métrica distinta. Pool de workers cifradores com autoridade central de reservas e fila limitada; recepção centralizada. Rotação coordenada apenas com pool ocioso. Não há reutilização de chaves KEM nem retirada de TOTP ou assinaturas.

## Executar
Node 24.7+ (testado 24.24.0), sem npm install.
```sh
npm test
npm run demo -- "Olá"
npm start
npm run bench
node benchmark/pool.mjs
node benchmark/memory-replay.mjs
npm run million
npm run million:bounded # perfil de memória opcional, 1 milhão
```
O modo standalone é síncrono. UI local: http://127.0.0.1:8787 (simulação). Limite 64 KiB de texto UTF-8. A gestão de identidades, segredos e gerações duráveis é responsabilidade da aplicação. Sigilo futuro condicional à eliminação efetiva de segredos usados; memória JS/OpenSSL não garante apagamento. Sem ratchet automático ou segurança pós-comprometimento.

[API](docs/API.md) · [Especificação](docs/SPECIFICATION.md) · [Ameaças](docs/MODELO-DE-AMEACAS.md) · [Medições](docs/BENCHMARKS.md) · [Publicação](docs/PUBLICATION.md).
