# MDT-PQC 4.1.0-alpha.1
Autor: Fernando Bueno (SkylineNando). Licença Apache 2.0.
Versão de pesquisa, não estável; não utilizar em produção.
 
- ML-KEM-768 real e X25519 renovados automaticamente por sessão direcional.
- TOTP RFC 6238 e HMAC completo continuam na derivação.
- HKDF-SHA256 individual, AES-256-GCM e proteção anti-replay.
- Handshake binário, solicitação assinada por ML-DSA-65 e Ed25519, confirmação autenticada, reenvio idempotente, limite de gerações e descarte.
- Fator adicional de 256 bits com interface separada e restrição de slots de 30 segundos. A referência em Node.js **não oferece isolamento físico**.
- Padding opcional em classes de tamanho, tolerância configurada de 5 s para relógio/demora, falha fechada. Não oculta todo metadado.
 
Em Node.js 24.24.0: `npm test`, `npm run verify`, `node demo.mjs`. Não há dependências externas. A pasta src/strict contém Ultra histórico; src/session.js é a referência 4.0 e não negocia downgrade.
 
O resultado matemático é condicional a um atacante com acesso parcial e sem acesso ao fator: não prova superioridade sobre Signal ou Apple. Veja docs/MATHEMATICAL-ANALYSIS.md. Auditoria independente, Tamarin/ProVerif completos, Rust compilado, fator isolado real, registro/revogação de identidade, redes distribuídas e 72 h permanecem pendentes.
