#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
int main(int c, char **v) {
  RSA *r = RSA_new(); BIGNUM *e = BN_new(); BN_set_word(e, 65537);
  RSA_generate_key_ex(r, 1024, e, NULL);
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);
  const EVP_MD *m = EVP_md5();
  EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_CIPHER *f = EVP_CIPHER_fetch(NULL, "AES-128-ECB", NULL);
  printf("%p%p%p%p%p hello RSA world\n", r, k, m, x, f); return 0; }
