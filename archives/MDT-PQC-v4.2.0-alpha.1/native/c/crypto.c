#include "crypto.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <openssl/opensslv.h>
#include <limits.h>
#include <string.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error OpenSSL 3.5 or newer is required for real ML-KEM and ML-DSA
#endif
void mdt_zero(void *p,size_t n){OPENSSL_cleanse(p,n);}
int mdt_rng(uint8_t *p,size_t n){return n<=INT_MAX && RAND_bytes(p,(int)n)==1;}
int mdt_hash(const uint8_t *p,size_t n,uint8_t out[32]){unsigned int l=0;return EVP_Digest(p,n,out,&l,EVP_sha256(),NULL)==1&&l==32;}
int mdt_hmac(const uint8_t *k,size_t kn,const uint8_t *p,size_t n,uint8_t out[32]){unsigned int l=0;return kn<=INT_MAX&&HMAC(EVP_sha256(),k,(int)kn,p,n,out,&l)!=NULL&&l==32;}
int mdt_hkdf(const uint8_t *ikm,size_t n,const uint8_t *salt,size_t sn,const uint8_t *info,size_t in,uint8_t out[32]){
 EVP_KDF *k=EVP_KDF_fetch(NULL,"HKDF",NULL);if(!k)return 0;
 EVP_KDF_CTX *c=EVP_KDF_CTX_new(k);EVP_KDF_free(k);if(!c)return 0;
 char digest[]="SHA256",mode[]="EXTRACT_AND_EXPAND";
 OSSL_PARAM p[]={OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,digest,0),OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,mode,0),OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,(void*)ikm,n),OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,(void*)salt,sn),OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,(void*)info,in),OSSL_PARAM_construct_end()};
 int ok=EVP_KDF_derive(c,out,32,p)==1;EVP_KDF_CTX_free(c);if(!ok)mdt_zero(out,32);return ok;
}
int mdt_eq(const uint8_t *a,const uint8_t *b,size_t n){return CRYPTO_memcmp(a,b,n)==0;}
static const char *name(int a){switch(a){case 1:return "ML-KEM-768";case 2:return "X25519";case 3:return "ML-DSA-65";case 4:return "ED25519";default:return NULL;}}
void *mdt_keygen(int a){const char *s=name(a);if(!s)return NULL;EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_from_name(NULL,s,NULL);if(!c)return NULL;EVP_PKEY *k=NULL;if(EVP_PKEY_keygen_init(c)!=1||EVP_PKEY_generate(c,&k)!=1){EVP_PKEY_free(k);k=NULL;}EVP_PKEY_CTX_free(c);return k;}
void mdt_keyfree(void *k){EVP_PKEY_free(k);}
int mdt_public(void *k,uint8_t *out,size_t *n){int l=i2d_PUBKEY(k,NULL);if(l<=0||(size_t)l>*n)return 0;unsigned char *p=out;if(i2d_PUBKEY(k,&p)!=l)return 0;*n=(size_t)l;return 1;}
void *mdt_import(int alg,const uint8_t *der,size_t n){const char *s=name(alg);if(!s||n==0||n>4096)return NULL;const unsigned char *p=der;EVP_PKEY *k=d2i_PUBKEY(NULL,&p,(long)n);if(!k||p!=der+n||!EVP_PKEY_is_a(k,s)){EVP_PKEY_free(k);return NULL;}
 uint8_t tmp[4096];size_t l=sizeof(tmp);if(!mdt_public(k,tmp,&l)||l!=n||!mdt_eq(tmp,der,n)){EVP_PKEY_free(k);return NULL;}return k;}
int mdt_encap(void *pub,uint8_t *ct,size_t *cn,uint8_t secret[32]){EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_from_pkey(NULL,pub,NULL);if(!c)return 0;size_t cl=0,sl=0;int ok=EVP_PKEY_encapsulate_init(c,NULL)==1&&EVP_PKEY_encapsulate(c,NULL,&cl,NULL,&sl)==1&&cl<=*cn&&sl==32&&EVP_PKEY_encapsulate(c,ct,&cl,secret,&sl)==1&&sl==32;EVP_PKEY_CTX_free(c);if(ok)*cn=cl;else mdt_zero(secret,32);return ok;}
int mdt_decap(void *priv,const uint8_t *ct,size_t cn,uint8_t secret[32]){EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_from_pkey(NULL,priv,NULL);if(!c)return 0;size_t sl=32;int ok=EVP_PKEY_decapsulate_init(c,NULL)==1&&EVP_PKEY_decapsulate(c,secret,&sl,ct,cn)==1&&sl==32;EVP_PKEY_CTX_free(c);if(!ok)mdt_zero(secret,32);return ok;}
int mdt_sign(void *priv,const uint8_t *msg,size_t n,uint8_t *sig,size_t *sn){EVP_MD_CTX *c=EVP_MD_CTX_new();if(!c)return 0;size_t l=0;int ok=EVP_DigestSignInit(c,NULL,NULL,NULL,priv)==1&&EVP_DigestSign(c,NULL,&l,msg,n)==1&&l<=*sn&&EVP_DigestSign(c,sig,&l,msg,n)==1;EVP_MD_CTX_free(c);if(ok)*sn=l;return ok;}
int mdt_verify(void *pub,const uint8_t *msg,size_t n,const uint8_t *sig,size_t sn){EVP_MD_CTX *c=EVP_MD_CTX_new();if(!c)return 0;int ok=EVP_DigestVerifyInit(c,NULL,NULL,NULL,pub)==1&&EVP_DigestVerify(c,sig,sn,msg,n)==1;EVP_MD_CTX_free(c);return ok;}
int mdt_seal(const uint8_t k[32],const uint8_t iv[12],const uint8_t *aad,size_t an,const uint8_t *in,size_t n,uint8_t *out,uint8_t tag[16]){
 if(n>65536||an>4096)return 0;
 EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();if(!c)return 0;int l=0,m=0,ok=EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,k,iv)==1&&EVP_EncryptUpdate(c,NULL,&l,aad,(int)an)==1&&EVP_EncryptUpdate(c,out,&l,in,(int)n)==1&&EVP_EncryptFinal_ex(c,out+l,&m)==1&&(size_t)(l+m)==n&&EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag)==1;EVP_CIPHER_CTX_free(c);if(!ok)mdt_zero(out,n);return ok;
}
int mdt_open(const uint8_t k[32],const uint8_t iv[12],const uint8_t *aad,size_t an,const uint8_t *in,size_t n,const uint8_t tag[16],uint8_t *out){
 if(n>65536||an>4096)return 0;
 EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();if(!c)return 0;int l=0,m=0,ok=EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,k,iv)==1&&EVP_DecryptUpdate(c,NULL,&l,aad,(int)an)==1&&EVP_DecryptUpdate(c,out,&l,in,(int)n)==1&&EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,(void*)tag)==1&&EVP_DecryptFinal_ex(c,out+l,&m)==1&&(size_t)(l+m)==n;EVP_CIPHER_CTX_free(c);if(!ok)mdt_zero(out,n);return ok;
}
