#include "crypto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void kem(int alg,size_t expected){void *a=mdt_keygen(alg);assert(a);uint8_t der[4096],ct[2048],s[32],d[32];size_t n=sizeof(der),cn=sizeof(ct);assert(mdt_public(a,der,&n));printf("KEM %d DER: %zu bytes\n",alg,n);void*b=mdt_import(alg,der,n);assert(b);assert(mdt_encap(b,ct,&cn,s));assert(cn==expected);assert(mdt_decap(a,ct,cn,d)&&mdt_eq(s,d,32));mdt_keyfree(a);mdt_keyfree(b);mdt_zero(s,32);mdt_zero(d,32);printf("KEM %d passed (%zu-byte ciphertext)\n",alg,cn);}
static void sig(int alg,size_t exp){void*a=mdt_keygen(alg);assert(a);uint8_t der[4096],s[4096],m[]={1,2,3};size_t n=sizeof(der),sn=sizeof(s);assert(mdt_public(a,der,&n));void*b=mdt_import(alg,der,n);assert(b);assert(mdt_sign(a,m,sizeof(m),s,&sn)&&sn==exp);assert(mdt_verify(b,m,sizeof(m),s,sn));m[0]^=1;assert(!mdt_verify(b,m,sizeof(m),s,sn));mdt_keyfree(a);mdt_keyfree(b);printf("signature %d passed (%zu bytes)\n",alg,sn);}
int main(void){uint8_t k[32]={0},iv[12]={0},tag[16],p[32]={1},c[32],d[32],aad[3]={1,2,3},out[32];const uint8_t expected[16]={0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b};
 assert(mdt_seal(k,iv,aad,0,p,0,c,tag)&&mdt_eq(tag,expected,16));
 assert(mdt_seal(k,iv,aad,3,p,32,c,tag)&&mdt_open(k,iv,aad,3,c,32,tag,d)&&mdt_eq(p,d,32));tag[0]^=1;assert(!mdt_open(k,iv,aad,3,c,32,tag,d));for(int i=0;i<32;i++)assert(d[i]==0);puts("AES-256-GCM known-answer and tamper passed");
 uint8_t ikm[22],salt[13],info[10]; memset(ikm,0x0b,22);for(int i=0;i<13;i++)salt[i]=(uint8_t)i;for(int i=0;i<10;i++)info[i]=(uint8_t)(0xf0+i);
 const uint8_t hk[32]={0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf};
 assert(mdt_hkdf(ikm,22,salt,13,info,10,out)&&mdt_eq(out,hk,32));puts("HKDF RFC5869 vector passed");
 kem(1,1088);kem(2,32);sig(3,3309);sig(4,64);puts("all C primitive checks passed");return 0;}
