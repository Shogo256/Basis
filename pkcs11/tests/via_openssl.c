// SPDX-License-Identifier: AGPL-3.0-only
// An OpenSSL application using Basis through pkcs11-provider: keys made on
// the token, the private operations there, the public ones in OpenSSL's
// default provider from the exported public key.
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(c, ...) do { int ok_ = (c); printf ("%s  ", ok_ ? "ok  " : "FAIL"); printf (__VA_ARGS__); printf ("\n"); if (!ok_) { failures++; ERR_print_errors_fp (stdout); } } while (0)

static EVP_PKEY *on_token (const char *alg, const char *label)
{
  EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name (NULL, alg, "provider=pkcs11");
  EVP_PKEY *k = NULL;
  char uri[128];
  snprintf (uri, sizeof uri, "pkcs11:object=%s", label);
  OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string ("pkcs11_uri", uri, 0), OSSL_PARAM_construct_end () };
  if (c && EVP_PKEY_keygen_init (c) > 0 && EVP_PKEY_CTX_set_params (c, p) > 0)
    EVP_PKEY_keygen (c, &k);
  EVP_PKEY_CTX_free (c);
  return k;
}

// The public key, moved to the default provider through its SPKI encoding.
static EVP_PKEY *public_copy (EVP_PKEY *k)
{
  unsigned char *der = NULL;
  int n = i2d_PUBKEY (k, &der);
  const unsigned char *q = der;
  EVP_PKEY *pub = n > 0 ? d2i_PUBKEY_ex (NULL, &q, n, NULL, "provider=default") : NULL;
  OPENSSL_free (der);
  return pub;
}

static void dsa (const char *alg)
{
  EVP_PKEY *k = on_token (alg, alg);
  CHECK (k != NULL, "%s: key pair on the token", alg);
  if (!k) return;
  EVP_PKEY *pub = public_copy (k);
  CHECK (pub != NULL, "%s: public key exported", alg);
  const unsigned char msg[] = "signed by Basis through OpenSSL";
  unsigned char sig[5000];
  size_t siglen = sizeof sig;
  EVP_PKEY_CTX *s = EVP_PKEY_CTX_new_from_pkey (NULL, k, NULL);
  EVP_SIGNATURE *alg_s = EVP_SIGNATURE_fetch (NULL, alg, "provider=pkcs11");
  int ok = s && alg_s && EVP_PKEY_sign_message_init (s, alg_s, NULL) > 0
           && EVP_PKEY_sign (s, sig, &siglen, msg, sizeof msg) > 0;
  CHECK (ok, "%s: signed on the token, %zu bytes", alg, siglen);
  EVP_PKEY_CTX *v = EVP_PKEY_CTX_new_from_pkey (NULL, pub, "provider=default");
  EVP_SIGNATURE *alg_v = EVP_SIGNATURE_fetch (NULL, alg, "provider=default");
  CHECK (v && alg_v && EVP_PKEY_verify_message_init (v, alg_v, NULL) > 0
         && EVP_PKEY_verify (v, sig, siglen, msg, sizeof msg) == 1, "%s: OpenSSL's own ML-DSA verifies it", alg);
  sig[10] ^= 1;
  EVP_PKEY_CTX *v2 = EVP_PKEY_CTX_new_from_pkey (NULL, pub, "provider=default");
  CHECK (v2 && EVP_PKEY_verify_message_init (v2, alg_v, NULL) > 0
         && EVP_PKEY_verify (v2, sig, siglen, msg, sizeof msg) != 1, "%s: and refuses a flipped bit", alg);
  EVP_PKEY_CTX_free (s); EVP_PKEY_CTX_free (v); EVP_PKEY_CTX_free (v2);
  EVP_SIGNATURE_free (alg_s); EVP_SIGNATURE_free (alg_v);
  EVP_PKEY_free (pub); EVP_PKEY_free (k);
}

static void kem (const char *alg)
{
  EVP_PKEY *k = on_token (alg, alg);
  CHECK (k != NULL, "%s: key pair on the token", alg);
  if (!k) return;
  EVP_PKEY *pub = public_copy (k);
  CHECK (pub != NULL, "%s: public key exported", alg);
  unsigned char ct[2000], s1[32], s2[32];
  size_t ctlen = sizeof ct, s1len = sizeof s1, s2len = sizeof s2;
  EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_pkey (NULL, pub, "provider=default");
  CHECK (e && EVP_PKEY_encapsulate_init (e, NULL) > 0
         && EVP_PKEY_encapsulate (e, ct, &ctlen, s1, &s1len) > 0, "%s: OpenSSL encapsulates, %zu bytes", alg, ctlen);
  EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_from_pkey (NULL, k, NULL);
  CHECK (d && EVP_PKEY_decapsulate_init (d, NULL) > 0
         && EVP_PKEY_decapsulate (d, s2, &s2len, ct, ctlen) > 0, "%s: decapsulated on the token", alg);
  CHECK (s1len == 32 && s2len == 32 && memcmp (s1, s2, 32) == 0, "%s: the shared secrets agree", alg);
  EVP_PKEY_CTX_free (e); EVP_PKEY_CTX_free (d);
  EVP_PKEY_free (pub); EVP_PKEY_free (k);
}

int main (void)
{
  setvbuf (stdout, NULL, _IONBF, 0);
  CHECK (OSSL_PROVIDER_available (NULL, "pkcs11"), "pkcs11-provider loaded");
  for (const char **a = (const char *[]) { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", NULL }; *a; a++) dsa (*a);
  for (const char **a = (const char *[]) { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", NULL }; *a; a++) kem (*a);
  printf ("%d failures\n", failures);
  return failures != 0;
}
