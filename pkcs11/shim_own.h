/* SPDX-License-Identifier: AGPL-3.0-only */
/* The functions own.c implements: the module's constant information, and
   its entry points. */
#ifndef BASIS_SHIM_OWN_H
#define BASIS_SHIM_OWN_H
/* The header's own lower-case names (struct ck_info, ck_slot_id_t, ...). */
#define CRYPTOKI_GNU 1
#include <p11-kit/pkcs11.h>
ck_rv_t own_C_GetInfo (struct ck_info *info);
ck_rv_t own_C_GetSlotList (unsigned char token_present, ck_slot_id_t *slot_list, unsigned long *count);
ck_rv_t own_C_GetSlotInfo (ck_slot_id_t slot_id, struct ck_slot_info *info);
ck_rv_t own_C_GetTokenInfo (ck_slot_id_t slot_id, struct ck_token_info *info);
ck_rv_t own_C_GetMechanismList (ck_slot_id_t slot_id, ck_mechanism_type_t *mechanism_list, unsigned long *count);
ck_rv_t own_C_GetMechanismInfo (ck_slot_id_t slot_id, ck_mechanism_type_t type, struct ck_mechanism_info *info);
ck_rv_t own_C_GetFunctionList (struct ck_function_list **list);
ck_rv_t own_C_GetInterfaceList (struct ck_interface *interfaces_list, unsigned long *count);
ck_rv_t own_C_GetInterface (unsigned char *interface_name, struct ck_version *version, struct ck_interface **interface_, ck_flags_t flags);
/* In Rust: whether C_Initialize has run. */
int basis_p11_initialized (void);
/* The token's flags; its label, 32 bytes, written to LABEL. */
unsigned long basis_p11_token_info (unsigned char *label);
#endif
