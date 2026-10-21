/* SPDX-License-Identifier: AGPL-3.0-only */
/* A PKCS#11 application, written against p11-kit's 3.2 header alone and
   loading the module by dlopen, as any application would: every ML-KEM
   and ML-DSA parameter set through the module's functions, with OpenSSL
   3.5 on the other side (it encapsulates to the token's public key, the
   token decapsulates; the token signs, OpenSSL verifies).

     client MODULE.so WORKDIR

   Prints one line per check and exits 1 if any fails. */
#define CRYPTOKI_GNU 1
#include <p11-kit/pkcs11.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct ck_function_list_3_2 *f;
static int failures;
static const char *work;

#define CHECK(cond, ...) do { if (cond) { printf ("ok    "); } else { printf ("FAIL  "); failures++; } \
  printf (__VA_ARGS__); printf ("\n"); } while (0)
#define RV(call) ((rv = (call)) == CKR_OK)

static unsigned char yes = 1, no = 0;

static void write_file (const char *name, const unsigned char *b, size_t n)
{
  char path[512]; snprintf (path, sizeof path, "%s/%s", work, name);
  FILE *fp = fopen (path, "wb"); fwrite (b, 1, n, fp); fclose (fp);
}

static size_t read_file (const char *name, unsigned char *b, size_t max)
{
  char path[512]; snprintf (path, sizeof path, "%s/%s", work, name);
  FILE *fp = fopen (path, "rb"); if (!fp) return 0;
  size_t n = fread (b, 1, max, fp); fclose (fp); return n;
}

/* DER of a SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID }, BIT STRING }. */
static size_t der_len (unsigned char *out, size_t n)
{
  if (n < 128) { out[0] = n; return 1; }
  if (n < 256) { out[0] = 0x81; out[1] = n; return 2; }
  out[0] = 0x82; out[1] = n >> 8; out[2] = n & 0xff; return 3;
}

static size_t spki (unsigned char *out, unsigned char oid_last2, unsigned char oid_last, const unsigned char *pk, size_t n)
{
  unsigned char alg[13] = { 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0, 0 };
  alg[11] = oid_last2; alg[12] = oid_last;
  unsigned char bit[8]; size_t bl = der_len (bit + 1, n + 1); bit[0] = 0x03;
  size_t body = sizeof alg + 1 + bl + 1 + n;
  size_t at = 0; out[at++] = 0x30; at += der_len (out + at, body);
  memcpy (out + at, alg, sizeof alg); at += sizeof alg;
  memcpy (out + at, bit, 1 + bl); at += 1 + bl;
  out[at++] = 0; memcpy (out + at, pk, n); return at + n;
}

static int sh (const char *cmd)
{
  char full[2048]; snprintf (full, sizeof full, "cd %s && %s >/dev/null 2>&1", work, cmd);
  return system (full);
}

static unsigned long get_ulong_attr (ck_session_handle_t s, ck_object_handle_t o, ck_attribute_type_t t)
{
  unsigned long v = 0; struct ck_attribute a = { t, &v, sizeof v };
  f->C_GetAttributeValue (s, o, &a, 1); return v;
}

static size_t get_value (ck_session_handle_t s, ck_object_handle_t o, unsigned char *buf, size_t max, ck_rv_t *rv_out)
{
  struct ck_attribute a = { CKA_VALUE, buf, max };
  *rv_out = f->C_GetAttributeValue (s, o, &a, 1);
  return *rv_out == CKR_OK ? a.value_len : 0;
}

static void kem (ck_session_handle_t s, unsigned long set, const char *name, size_t ek_len, size_t ct_len, unsigned char oid)
{
  ck_rv_t rv;
  struct ck_mechanism gen = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
  struct ck_attribute pub_t[] = { { CKA_PARAMETER_SET, &set, sizeof set }, { CKA_LABEL, (void *) name, strlen (name) } };
  struct ck_attribute priv_t[] = { { CKA_LABEL, (void *) name, strlen (name) } };
  ck_object_handle_t pub, priv;
  CHECK (RV (f->C_GenerateKeyPair (s, &gen, pub_t, 2, priv_t, 1, &pub, &priv)), "%s: key pair (rv 0x%lx)", name, rv);
  CHECK (get_ulong_attr (s, pub, CKA_KEY_TYPE) == CKK_ML_KEM && get_ulong_attr (s, priv, CKA_PARAMETER_SET) == set,
         "%s: key type and parameter set", name);

  unsigned char ek[1600], dkbuf[3200]; size_t n = get_value (s, pub, ek, sizeof ek, &rv);
  CHECK (rv == CKR_OK && n == ek_len, "%s: public key, %zu bytes", name, n);
  get_value (s, priv, dkbuf, sizeof dkbuf, &rv);
  CHECK (rv == CKR_ATTRIBUTE_SENSITIVE, "%s: private key is sensitive (rv 0x%lx)", name, rv);

  struct ck_mechanism m = { CKM_ML_KEM, NULL, 0 };
  struct ck_attribute sec_t[] = { { CKA_EXTRACTABLE, &yes, 1 }, { CKA_SENSITIVE, &no, 1 } };
  unsigned long clen = 0;
  CHECK (RV (f->C_EncapsulateKey (s, &m, pub, sec_t, 2, NULL, &clen, NULL)) && clen == ct_len, "%s: ciphertext length %lu", name, clen);
  unsigned char ct[1600]; ck_object_handle_t k1, k2, k3;
  CHECK (RV (f->C_EncapsulateKey (s, &m, pub, sec_t, 2, ct, &clen, &k1)), "%s: encapsulate (rv 0x%lx)", name, rv);
  unsigned long clen2 = clen;
  CHECK (RV (f->C_DecapsulateKey (s, &m, priv, sec_t, 2, ct, &clen2, &k2)), "%s: decapsulate (rv 0x%lx)", name, rv);
  unsigned char s1[64], s2[64], s3[64]; size_t l1 = get_value (s, k1, s1, 64, &rv), l2 = get_value (s, k2, s2, 64, &rv);
  CHECK (l1 == 32 && l2 == 32 && memcmp (s1, s2, 32) == 0, "%s: both sides have the same 32-byte secret", name);
  ct[7] ^= 1;
  CHECK (RV (f->C_DecapsulateKey (s, &m, priv, sec_t, 2, ct, &clen2, &k3)), "%s: decapsulate a tampered ciphertext", name);
  get_value (s, k3, s3, 64, &rv);
  CHECK (memcmp (s1, s3, 32) != 0, "%s: implicit rejection, another secret", name);

  /* The public key imported as an object of its own. */
  unsigned long cls = CKO_PUBLIC_KEY, kt = CKK_ML_KEM; ck_object_handle_t imported = 0, k4 = 0, k5 = 0;
  struct ck_attribute imp_t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
                                  { CKA_PARAMETER_SET, &set, sizeof set }, { CKA_VALUE, ek, ek_len } };
  CHECK (RV (f->C_CreateObject (s, imp_t, 4, &imported)), "%s: import the public key", name);
  CHECK (RV (f->C_EncapsulateKey (s, &m, imported, sec_t, 2, ct, &clen, &k4)) &&
         RV (f->C_DecapsulateKey (s, &m, priv, sec_t, 2, ct, &clen2, &k5)), "%s: encapsulate to the imported key", name);
  get_value (s, k4, s1, 64, &rv); get_value (s, k5, s2, 64, &rv);
  CHECK (memcmp (s1, s2, 32) == 0, "%s: the same secret again", name);

  /* OpenSSL encapsulates to the token's public key. */
  unsigned char der[1700]; size_t dl = spki (der, 0x04, oid, ek, ek_len);
  write_file ("ek.der", der, dl);
  int ok = sh ("openssl pkeyutl -encap -inkey ek.der -keyform DER -pubin -out ct.bin -secret ss.bin") == 0;
  unsigned char oct[1600], oss[64]; size_t ol = read_file ("ct.bin", oct, sizeof oct), sl = read_file ("ss.bin", oss, sizeof oss);
  unsigned long ocl = ol; ck_object_handle_t k6 = 0;
  CHECK (ok && ol == ct_len && sl == 32 && RV (f->C_DecapsulateKey (s, &m, priv, sec_t, 2, oct, &ocl, &k6)),
         "%s: OpenSSL encapsulates to the token's key", name);
  get_value (s, k6, s3, 64, &rv);
  CHECK (memcmp (s3, oss, 32) == 0, "%s: the token decapsulates OpenSSL's ciphertext to OpenSSL's secret", name);
}

static void dsa (ck_session_handle_t s, unsigned long set, const char *name, size_t pk_len, size_t sig_len, unsigned char oid)
{
  ck_rv_t rv;
  struct ck_mechanism gen = { CKM_ML_DSA_KEY_PAIR_GEN, NULL, 0 };
  struct ck_attribute pub_t[] = { { CKA_PARAMETER_SET, &set, sizeof set } };
  ck_object_handle_t pub, priv;
  CHECK (RV (f->C_GenerateKeyPair (s, &gen, pub_t, 1, NULL, 0, &pub, &priv)), "%s: key pair (rv 0x%lx)", name, rv);
  unsigned char pk[2700]; size_t n = get_value (s, pub, pk, sizeof pk, &rv);
  CHECK (rv == CKR_OK && n == pk_len, "%s: public key, %zu bytes", name, n);

  const char *msg = "a message to sign"; const char *ctx = "ctx";
  struct ck_sign_additional_context hedged = { CKH_HEDGE_PREFERRED, (unsigned char *) ctx, 3 };
  struct ck_sign_additional_context det = { CKH_DETERMINISTIC_REQUIRED, (unsigned char *) ctx, 3 };
  struct ck_mechanism mh = { CKM_ML_DSA, &hedged, sizeof hedged }, md = { CKM_ML_DSA, &det, sizeof det };
  unsigned char sig[4700], sig2[4700]; unsigned long sl = 0, sl2;
  CHECK (RV (f->C_SignInit (s, &mh, priv)) && RV (f->C_Sign (s, (unsigned char *) msg, strlen (msg), NULL, &sl)) && sl == sig_len,
         "%s: signature length %lu", name, sl);
  CHECK (RV (f->C_Sign (s, (unsigned char *) msg, strlen (msg), sig, &sl)), "%s: sign, hedged, with a context", name);
  CHECK (RV (f->C_VerifyInit (s, &mh, pub)) && RV (f->C_Verify (s, (unsigned char *) msg, strlen (msg), sig, sl)), "%s: verify", name);
  sig[10] ^= 1;
  f->C_VerifyInit (s, &mh, pub);
  rv = f->C_Verify (s, (unsigned char *) msg, strlen (msg), sig, sl);
  CHECK (rv == CKR_SIGNATURE_INVALID, "%s: a flipped bit fails (rv 0x%lx)", name, rv);
  sig[10] ^= 1;
  struct ck_sign_additional_context other = { CKH_HEDGE_PREFERRED, (unsigned char *) "xyz", 3 };
  struct ck_mechanism mo = { CKM_ML_DSA, &other, sizeof other };
  f->C_VerifyInit (s, &mo, pub);
  rv = f->C_Verify (s, (unsigned char *) msg, strlen (msg), sig, sl);
  CHECK (rv == CKR_SIGNATURE_INVALID, "%s: another context fails", name);
  sl2 = sizeof sig2; sl = sizeof sig;
  f->C_SignInit (s, &md, priv); f->C_Sign (s, (unsigned char *) msg, strlen (msg), sig, &sl);
  f->C_SignInit (s, &md, priv); f->C_Sign (s, (unsigned char *) msg, strlen (msg), sig2, &sl2);
  CHECK (sl == sl2 && memcmp (sig, sig2, sl) == 0, "%s: deterministic signing twice gives one signature", name);
  sl2 = sizeof sig2;
  f->C_SignInit (s, &mh, priv); f->C_Sign (s, (unsigned char *) msg, strlen (msg), sig2, &sl2);
  CHECK (memcmp (sig, sig2, sl) != 0, "%s: hedged signing gives another", name);

  /* OpenSSL verifies the token's signature. */
  unsigned char der[2800]; size_t dl = spki (der, 0x03, oid, pk, pk_len);
  write_file ("pk.der", der, dl); write_file ("msg.bin", (const unsigned char *) msg, strlen (msg)); write_file ("sig.bin", sig2, sl2);
  CHECK (sh ("openssl pkeyutl -verify -pubin -inkey pk.der -keyform DER -rawin -in msg.bin -sigfile sig.bin -pkeyopt context-string:ctx") == 0,
         "%s: OpenSSL verifies the token's signature", name);
  sig2[5] ^= 1; write_file ("sig.bin", sig2, sl2);
  CHECK (sh ("openssl pkeyutl -verify -pubin -inkey pk.der -keyform DER -rawin -in msg.bin -sigfile sig.bin -pkeyopt context-string:ctx") != 0,
         "%s: and refuses it with a flipped bit", name);
}

int main (int argc, char **argv)
{
  if (argc != 3) { fprintf (stderr, "client MODULE.so WORKDIR\n"); return 2; }
  setvbuf (stdout, NULL, _IONBF, 0);
  work = argv[2];
  void *lib = dlopen (argv[1], RTLD_NOW);
  if (!lib) { fprintf (stderr, "%s\n", dlerror ()); return 2; }
  ck_rv_t (*get_interface) (unsigned char *, struct ck_version *, struct ck_interface **, ck_flags_t) = dlsym (lib, "C_GetInterface");
  struct ck_version want = { 3, 2 }; struct ck_interface *iface = NULL; ck_rv_t rv;
  CHECK (get_interface && RV (get_interface ((unsigned char *) "PKCS 11", &want, &iface, 0)), "C_GetInterface: PKCS 11 3.2");
  if (!iface) { printf ("%d failures\n", ++failures); return 1; }
  f = iface->function_list_ptr;
  CHECK (f->version.major == 3 && f->version.minor == 2, "function list version %d.%d", f->version.major, f->version.minor);
  CHECK (RV (f->C_Initialize (NULL)), "C_Initialize");
  struct ck_info info; CHECK (RV (f->C_GetInfo (&info)) && info.cryptoki_version.major == 3, "C_GetInfo: %.32s", info.library_description);
  ck_slot_id_t slots[4]; unsigned long ns = 4;
  CHECK (RV (f->C_GetSlotList (1, slots, &ns)) && ns == 1, "one slot");
  struct ck_token_info ti; CHECK (RV (f->C_GetTokenInfo (slots[0], &ti)), "token: %.32s", ti.label);
  ck_mechanism_type_t mechs[8]; unsigned long nm = 8;
  CHECK (RV (f->C_GetMechanismList (slots[0], mechs, &nm)) && nm == 4, "four mechanisms");
  struct ck_mechanism_info mi;
  CHECK (RV (f->C_GetMechanismInfo (slots[0], CKM_ML_KEM, &mi)) && (mi.flags & CKF_ENCAPSULATE) && (mi.flags & CKF_DECAPSULATE),
         "CKM_ML_KEM encapsulates and decapsulates");
  ck_session_handle_t s;
  CHECK (RV (f->C_OpenSession (slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &s)), "C_OpenSession");
  unsigned char rnd[32] = { 0 };
  CHECK (RV (f->C_GenerateRandom (s, rnd, sizeof rnd)), "C_GenerateRandom");

  kem (s, CKP_ML_KEM_512, "ML-KEM-512", 800, 768, 0x01);
  kem (s, CKP_ML_KEM_768, "ML-KEM-768", 1184, 1088, 0x02);
  kem (s, CKP_ML_KEM_1024, "ML-KEM-1024", 1568, 1568, 0x03);
  dsa (s, CKP_ML_DSA_44, "ML-DSA-44", 1312, 2420, 0x11);
  dsa (s, CKP_ML_DSA_65, "ML-DSA-65", 1952, 3309, 0x12);
  dsa (s, CKP_ML_DSA_87, "ML-DSA-87", 2592, 4627, 0x13);

  /* Finding by label, and session objects gone with their session. */
  const char *label = "ML-KEM-768"; ck_object_handle_t found[8]; unsigned long nf = 0;
  struct ck_attribute find_t[] = { { CKA_LABEL, (void *) label, strlen (label) } };
  CHECK (RV (f->C_FindObjectsInit (s, find_t, 1)) && RV (f->C_FindObjects (s, found, 8, &nf)) && RV (f->C_FindObjectsFinal (s)) && nf == 2,
         "find the ML-KEM-768 pair by label (%lu objects)", nf);
  CHECK (RV (f->C_CloseSession (s)), "C_CloseSession");
  ck_session_handle_t s2; f->C_OpenSession (slots[0], CKF_SERIAL_SESSION, NULL, NULL, &s2);
  f->C_FindObjectsInit (s2, NULL, 0); f->C_FindObjects (s2, found, 8, &nf); f->C_FindObjectsFinal (s2);
  CHECK (nf == 0, "session objects are gone with their session");
  CHECK (RV (f->C_Finalize (NULL)), "C_Finalize");
  printf ("%d failures\n", failures);
  return failures ? 1 : 0;
}
