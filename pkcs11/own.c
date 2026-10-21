/* SPDX-License-Identifier: AGPL-3.0-only */
/* The Basis PKCS#11 soft token's constant information and entry points.
   One slot, 1, always holding the token; four mechanisms, ML-KEM's and
   ML-DSA's key generation, encapsulation and signature. The keys and the
   operations are in Rust (src/lib.rs). */
#include <string.h>
#include "shim_own.h"

#define SLOT 1UL

extern struct ck_function_list *basis_list_2_40;
extern struct ck_function_list_3_2 *basis_list_3_2;

static void pad (unsigned char *dst, size_t n, const char *s)
{
  memset (dst, ' ', n);
  memcpy (dst, s, strlen (s) < n ? strlen (s) : n);
}

ck_rv_t own_C_GetInfo (struct ck_info *info)
{
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (!info) return CKR_ARGUMENTS_BAD;
  info->cryptoki_version.major = 3;
  info->cryptoki_version.minor = 2;
  pad (info->manufacturer_id, 32, "Basis");
  info->flags = 0;
  pad (info->library_description, 32, "Basis ML-KEM and ML-DSA");
  info->library_version.major = 0;
  info->library_version.minor = 1;
  return CKR_OK;
}

ck_rv_t own_C_GetSlotList (unsigned char token_present, ck_slot_id_t *slot_list, unsigned long *count)
{
  (void) token_present;
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (!count) return CKR_ARGUMENTS_BAD;
  if (slot_list) {
    if (*count < 1) { *count = 1; return CKR_BUFFER_TOO_SMALL; }
    slot_list[0] = SLOT;
  }
  *count = 1;
  return CKR_OK;
}

ck_rv_t own_C_GetSlotInfo (ck_slot_id_t slot_id, struct ck_slot_info *info)
{
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (slot_id != SLOT) return CKR_SLOT_ID_INVALID;
  if (!info) return CKR_ARGUMENTS_BAD;
  pad (info->slot_description, 64, "Basis soft token");
  pad (info->manufacturer_id, 32, "Basis");
  info->flags = CKF_TOKEN_PRESENT;
  info->hardware_version.major = 0; info->hardware_version.minor = 0;
  info->firmware_version.major = 0; info->firmware_version.minor = 1;
  return CKR_OK;
}

ck_rv_t own_C_GetTokenInfo (ck_slot_id_t slot_id, struct ck_token_info *info)
{
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (slot_id != SLOT) return CKR_SLOT_ID_INVALID;
  if (!info) return CKR_ARGUMENTS_BAD;
  pad (info->label, 32, "Basis");
  pad (info->manufacturer_id, 32, "Basis");
  pad (info->model, 16, "soft token");
  pad (info->serial_number, 16, "0");
  /* No PIN: the token is the process's own memory, nothing is stored. */
  info->flags = CKF_RNG | CKF_TOKEN_INITIALIZED;
  info->max_session_count = CK_EFFECTIVELY_INFINITE;
  info->session_count = CK_UNAVAILABLE_INFORMATION;
  info->max_rw_session_count = CK_EFFECTIVELY_INFINITE;
  info->rw_session_count = CK_UNAVAILABLE_INFORMATION;
  info->max_pin_len = 0;
  info->min_pin_len = 0;
  info->total_public_memory = CK_UNAVAILABLE_INFORMATION;
  info->free_public_memory = CK_UNAVAILABLE_INFORMATION;
  info->total_private_memory = CK_UNAVAILABLE_INFORMATION;
  info->free_private_memory = CK_UNAVAILABLE_INFORMATION;
  info->hardware_version.major = 0; info->hardware_version.minor = 0;
  info->firmware_version.major = 0; info->firmware_version.minor = 1;
  memset (info->utc_time, ' ', 16);
  return CKR_OK;
}

static const ck_mechanism_type_t MECHANISMS[] = {
  CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA,
};
#define N_MECHANISMS (sizeof MECHANISMS / sizeof MECHANISMS[0])

ck_rv_t own_C_GetMechanismList (ck_slot_id_t slot_id, ck_mechanism_type_t *mechanism_list, unsigned long *count)
{
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (slot_id != SLOT) return CKR_SLOT_ID_INVALID;
  if (!count) return CKR_ARGUMENTS_BAD;
  if (mechanism_list) {
    if (*count < N_MECHANISMS) { *count = N_MECHANISMS; return CKR_BUFFER_TOO_SMALL; }
    memcpy (mechanism_list, MECHANISMS, sizeof MECHANISMS);
  }
  *count = N_MECHANISMS;
  return CKR_OK;
}

ck_rv_t own_C_GetMechanismInfo (ck_slot_id_t slot_id, ck_mechanism_type_t type, struct ck_mechanism_info *info)
{
  if (!basis_p11_initialized ()) return CKR_CRYPTOKI_NOT_INITIALIZED;
  if (slot_id != SLOT) return CKR_SLOT_ID_INVALID;
  if (!info) return CKR_ARGUMENTS_BAD;
  /* The key sizes are the parameter sets' numbers, CKP_ML_KEM_512 ..
     CKP_ML_KEM_1024 and CKP_ML_DSA_44 .. CKP_ML_DSA_87. */
  switch (type) {
  case CKM_ML_KEM_KEY_PAIR_GEN:
    info->min_key_size = CKP_ML_KEM_512; info->max_key_size = CKP_ML_KEM_1024;
    info->flags = CKF_GENERATE_KEY_PAIR; return CKR_OK;
  case CKM_ML_KEM:
    info->min_key_size = CKP_ML_KEM_512; info->max_key_size = CKP_ML_KEM_1024;
    info->flags = CKF_ENCAPSULATE | CKF_DECAPSULATE; return CKR_OK;
  case CKM_ML_DSA_KEY_PAIR_GEN:
    info->min_key_size = CKP_ML_DSA_44; info->max_key_size = CKP_ML_DSA_87;
    info->flags = CKF_GENERATE_KEY_PAIR; return CKR_OK;
  case CKM_ML_DSA:
    info->min_key_size = CKP_ML_DSA_44; info->max_key_size = CKP_ML_DSA_87;
    info->flags = CKF_SIGN | CKF_VERIFY; return CKR_OK;
  default:
    return CKR_MECHANISM_INVALID;
  }
}

ck_rv_t own_C_GetFunctionList (struct ck_function_list **list)
{
  if (!list) return CKR_ARGUMENTS_BAD;
  *list = basis_list_2_40;
  return CKR_OK;
}

static struct ck_interface INTERFACES[] = {
  { (char *) "PKCS 11", NULL, 0 },
  { (char *) "PKCS 11", NULL, 0 },
};

static void fill_interfaces (void)
{
  INTERFACES[0].function_list_ptr = basis_list_3_2;
  INTERFACES[1].function_list_ptr = basis_list_2_40;
}

ck_rv_t own_C_GetInterfaceList (struct ck_interface *interfaces_list, unsigned long *count)
{
  if (!count) return CKR_ARGUMENTS_BAD;
  fill_interfaces ();
  if (interfaces_list) {
    if (*count < 2) { *count = 2; return CKR_BUFFER_TOO_SMALL; }
    memcpy (interfaces_list, INTERFACES, sizeof INTERFACES);
  }
  *count = 2;
  return CKR_OK;
}

ck_rv_t own_C_GetInterface (unsigned char *interface_name, struct ck_version *version, struct ck_interface **interface_, ck_flags_t flags)
{
  if (!interface_) return CKR_ARGUMENTS_BAD;
  if (flags) return CKR_FUNCTION_NOT_SUPPORTED;
  if (interface_name && strcmp ((const char *) interface_name, "PKCS 11") != 0) return CKR_FUNCTION_NOT_SUPPORTED;
  fill_interfaces ();
  if (!version || (version->major == 3 && version->minor == 2)) { *interface_ = &INTERFACES[0]; return CKR_OK; }
  if (version->major == 2 && version->minor == 40) { *interface_ = &INTERFACES[1]; return CKR_OK; }
  return CKR_FUNCTION_NOT_SUPPORTED;
}

/* The module's exported entry points, C_GetFunctionList, C_GetInterfaceList
   and C_GetInterface, are defined in Rust (src/lib.rs), which a cdylib
   exports, and call the three above. */
