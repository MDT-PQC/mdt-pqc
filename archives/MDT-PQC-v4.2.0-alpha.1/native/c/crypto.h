#ifndef MDT_CRYPTO_H
#define MDT_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
void mdt_zero(void *p,size_t n);
int mdt_rng(uint8_t *p,size_t n);
int mdt_hash(const uint8_t *p,size_t n,uint8_t out[32]);
int mdt_hmac(const uint8_t *k,size_t kn,const uint8_t *p,size_t n,uint8_t out[32]);
int mdt_hkdf(const uint8_t *ikm,size_t n,const uint8_t *salt,size_t sn,const uint8_t *info,size_t in,uint8_t out[32]);
int mdt_eq(const uint8_t *a,const uint8_t *b,size_t n);
void *mdt_keygen(int alg);
void mdt_keyfree(void *k);
int mdt_public(void *k,uint8_t *out,size_t *n);
void *mdt_import(int alg,const uint8_t *der,size_t n);
int mdt_encap(void *pub,uint8_t *ct,size_t *cn,uint8_t secret[32]);
int mdt_decap(void *priv,const uint8_t *ct,size_t cn,uint8_t secret[32]);
int mdt_sign(void *priv,const uint8_t *msg,size_t n,uint8_t *sig,size_t *sn);
int mdt_verify(void *pub,const uint8_t *msg,size_t n,const uint8_t *sig,size_t sn);
int mdt_seal(const uint8_t k[32],const uint8_t iv[12],const uint8_t *aad,size_t an,const uint8_t *in,size_t n,uint8_t *out,uint8_t tag[16]);
int mdt_open(const uint8_t k[32],const uint8_t iv[12],const uint8_t *aad,size_t an,const uint8_t *in,size_t n,const uint8_t tag[16],uint8_t *out);
#endif
