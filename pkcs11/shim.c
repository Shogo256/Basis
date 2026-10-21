/* Written by pkcs11/gen_shim.py from /usr/include/p11-kit-1/p11-kit/pkcs11.h. Not to be edited. */
#include "shim_own.h"

ck_rv_t basis_p11_Initialize (void *init_args);
ck_rv_t basis_p11_Finalize (void *reserved);
static ck_rv_t stub_C_InitToken (ck_slot_id_t slot_id, unsigned char *pin, unsigned long pin_len, unsigned char *label) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_InitPIN (ck_session_handle_t session, unsigned char *pin, unsigned long pin_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SetPIN (ck_session_handle_t session, unsigned char *old_pin, unsigned long old_len, unsigned char *new_pin, unsigned long new_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_OpenSession (ck_slot_id_t slot_id, ck_flags_t flags, void *application, ck_notify_t notify, ck_session_handle_t *session);
ck_rv_t basis_p11_CloseSession (ck_session_handle_t session);
ck_rv_t basis_p11_CloseAllSessions (ck_slot_id_t slot_id);
ck_rv_t basis_p11_GetSessionInfo (ck_session_handle_t session, struct ck_session_info *info);
static ck_rv_t stub_C_GetOperationState (ck_session_handle_t session, unsigned char *operation_state, unsigned long *operation_state_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SetOperationState (ck_session_handle_t session, unsigned char *operation_state, unsigned long operation_state_len, ck_object_handle_t encryption_key, ck_object_handle_t authentication_key) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_Login (ck_session_handle_t session, ck_user_type_t user_type, unsigned char *pin, unsigned long pin_len);
ck_rv_t basis_p11_Logout (ck_session_handle_t session);
ck_rv_t basis_p11_CreateObject (ck_session_handle_t session, struct ck_attribute *templ, unsigned long count, ck_object_handle_t *object);
static ck_rv_t stub_C_CopyObject (ck_session_handle_t session, ck_object_handle_t object, struct ck_attribute *templ, unsigned long count, ck_object_handle_t *new_object) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_DestroyObject (ck_session_handle_t session, ck_object_handle_t object);
static ck_rv_t stub_C_GetObjectSize (ck_session_handle_t session, ck_object_handle_t object, unsigned long *size) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_GetAttributeValue (ck_session_handle_t session, ck_object_handle_t object, struct ck_attribute *templ, unsigned long count);
static ck_rv_t stub_C_SetAttributeValue (ck_session_handle_t session, ck_object_handle_t object, struct ck_attribute *templ, unsigned long count) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_FindObjectsInit (ck_session_handle_t session, struct ck_attribute *templ, unsigned long count);
ck_rv_t basis_p11_FindObjects (ck_session_handle_t session, ck_object_handle_t *object, unsigned long max_object_count, unsigned long *object_count);
ck_rv_t basis_p11_FindObjectsFinal (ck_session_handle_t session);
static ck_rv_t stub_C_EncryptInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_Encrypt (ck_session_handle_t session, unsigned char *data, unsigned long data_len, unsigned char *encrypted_data, unsigned long *encrypted_data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_EncryptUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len, unsigned char *encrypted_part, unsigned long *encrypted_part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_EncryptFinal (ck_session_handle_t session, unsigned char *last_encrypted_part, unsigned long *last_encrypted_part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_Decrypt (ck_session_handle_t session, unsigned char *encrypted_data, unsigned long encrypted_data_len, unsigned char *data, unsigned long *data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptUpdate (ck_session_handle_t session, unsigned char *encrypted_part, unsigned long encrypted_part_len, unsigned char *part, unsigned long *part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptFinal (ck_session_handle_t session, unsigned char *last_part, unsigned long *last_part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DigestInit (ck_session_handle_t session, struct ck_mechanism *mechanism) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_Digest (ck_session_handle_t session, unsigned char *data, unsigned long data_len, unsigned char *digest, unsigned long *digest_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DigestUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DigestKey (ck_session_handle_t session, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DigestFinal (ck_session_handle_t session, unsigned char *digest, unsigned long *digest_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_SignInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key);
ck_rv_t basis_p11_Sign (ck_session_handle_t session, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long *signature_len);
static ck_rv_t stub_C_SignUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignFinal (ck_session_handle_t session, unsigned char *signature, unsigned long *signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignRecoverInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignRecover (ck_session_handle_t session, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long *signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_VerifyInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key);
ck_rv_t basis_p11_Verify (ck_session_handle_t session, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long signature_len);
static ck_rv_t stub_C_VerifyUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyFinal (ck_session_handle_t session, unsigned char *signature, unsigned long signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyRecoverInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyRecover (ck_session_handle_t session, unsigned char *signature, unsigned long signature_len, unsigned char *data, unsigned long *data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DigestEncryptUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len, unsigned char *encrypted_part, unsigned long *encrypted_part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptDigestUpdate (ck_session_handle_t session, unsigned char *encrypted_part, unsigned long encrypted_part_len, unsigned char *part, unsigned long *part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignEncryptUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len, unsigned char *encrypted_part, unsigned long *encrypted_part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptVerifyUpdate (ck_session_handle_t session, unsigned char *encrypted_part, unsigned long encrypted_part_len, unsigned char *part, unsigned long *part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_GenerateKey (ck_session_handle_t session, struct ck_mechanism *mechanism, struct ck_attribute *templ, unsigned long count, ck_object_handle_t *key) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_GenerateKeyPair (ck_session_handle_t session, struct ck_mechanism *mechanism, struct ck_attribute *public_key_template, unsigned long public_key_attribute_count, struct ck_attribute *private_key_template, unsigned long private_key_attribute_count, ck_object_handle_t *public_key, ck_object_handle_t *private_key);
static ck_rv_t stub_C_WrapKey (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t wrapping_key, ck_object_handle_t key, unsigned char *wrapped_key, unsigned long *wrapped_key_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_UnwrapKey (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t unwrapping_key, unsigned char *wrapped_key, unsigned long wrapped_key_len, struct ck_attribute *templ, unsigned long attribute_count, ck_object_handle_t *key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DeriveKey (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t base_key, struct ck_attribute *templ, unsigned long attribute_count, ck_object_handle_t *key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SeedRandom (ck_session_handle_t session, unsigned char *seed, unsigned long seed_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_GenerateRandom (ck_session_handle_t session, unsigned char *random_data, unsigned long random_len);
static ck_rv_t stub_C_GetFunctionStatus (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_CancelFunction (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_WaitForSlotEvent (ck_flags_t flags, ck_slot_id_t *slot, void *reserved) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_LoginUser (ck_session_handle_t session, ck_user_type_t user_type, unsigned char *pin, unsigned long pin_len, unsigned char *username, unsigned long username_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SessionCancel (ck_session_handle_t session, ck_flags_t flags) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageEncryptInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_EncryptMessage (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *associated_data, unsigned long associated_data_len, unsigned char *plaintext, unsigned long plaintext_len, unsigned char *ciphertext, unsigned long *ciphertext_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_EncryptMessageBegin (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *associated_data, unsigned long associated_data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_EncryptMessageNext (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *plaintext_part, unsigned long plaintext_part_len, unsigned char *ciphertext_part, unsigned long *ciphertext_part_len, ck_flags_t flags) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageEncryptFinal (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageDecryptInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptMessage (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *associated_data, unsigned long associated_data_len, unsigned char *ciphertext, unsigned long ciphertext_len, unsigned char *plaintext, unsigned long *plaintext_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptMessageBegin (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *associated_data, unsigned long associated_data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_DecryptMessageNext (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *ciphertext_part, unsigned long ciphertext_part_len, unsigned char *plaintext_part, unsigned long *plaintext_part_len, ck_flags_t flags) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageDecryptFinal (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageSignInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignMessage (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long *signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignMessageBegin (ck_session_handle_t session, void *parameter, unsigned long parameter_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_SignMessageNext (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long *signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageSignFinal (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageVerifyInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyMessage (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyMessageBegin (ck_session_handle_t session, void *parameter, unsigned long parameter_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifyMessageNext (ck_session_handle_t session, void *parameter, unsigned long parameter_len, unsigned char *data, unsigned long data_len, unsigned char *signature, unsigned long signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_MessageVerifyFinal (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
ck_rv_t basis_p11_EncapsulateKey (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t public_key, struct ck_attribute *templ, unsigned long attribute_count, unsigned char *ciphertext, unsigned long *ciphertext_len, ck_object_handle_t *key_ptr);
ck_rv_t basis_p11_DecapsulateKey (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t private_key, struct ck_attribute *templ, unsigned long attribute_count, unsigned char *ciphertext, unsigned long *ciphertext_len, ck_object_handle_t *key_ptr);
static ck_rv_t stub_C_VerifySignatureInit (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t key, unsigned char *signature, unsigned long signature_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifySignature (ck_session_handle_t session, unsigned char *data, unsigned long data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifySignatureUpdate (ck_session_handle_t session, unsigned char *part, unsigned long part_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_VerifySignatureFinal (ck_session_handle_t session) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_GetSessionValidationFlags (ck_session_handle_t session, ck_session_validation_flags_type_t type, ck_flags_t *flags_ptr) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_AsyncComplete (ck_session_handle_t session, unsigned char *function_name, struct ck_async_data *result) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_AsyncGetID (ck_session_handle_t session, unsigned char *function_name, unsigned long *id_ptr) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_AsyncJoin (ck_session_handle_t session, unsigned char *function_name, unsigned long id, unsigned char *data, unsigned long data_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_WrapKeyAuthenticated (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t wrapping_key, ck_object_handle_t key, unsigned char *associated_data, unsigned long associated_data_len, unsigned char *wrapped_key, unsigned long *wrapped_key_len) { return CKR_FUNCTION_NOT_SUPPORTED; }
static ck_rv_t stub_C_UnwrapKeyAuthenticated (ck_session_handle_t session, struct ck_mechanism *mechanism, ck_object_handle_t unwrapping_key, unsigned char *wrapped_key, unsigned long wrapped_key_len, struct ck_attribute *templ, unsigned long attribute_count, unsigned char *associated_data, unsigned long associated_data_len, ck_object_handle_t *key_ptr) { return CKR_FUNCTION_NOT_SUPPORTED; }

static struct ck_function_list list_2_40 = {
  { 2, 40 },
  basis_p11_Initialize,
  basis_p11_Finalize,
  own_C_GetInfo,
  own_C_GetFunctionList,
  own_C_GetSlotList,
  own_C_GetSlotInfo,
  own_C_GetTokenInfo,
  own_C_GetMechanismList,
  own_C_GetMechanismInfo,
  stub_C_InitToken,
  stub_C_InitPIN,
  stub_C_SetPIN,
  basis_p11_OpenSession,
  basis_p11_CloseSession,
  basis_p11_CloseAllSessions,
  basis_p11_GetSessionInfo,
  stub_C_GetOperationState,
  stub_C_SetOperationState,
  basis_p11_Login,
  basis_p11_Logout,
  basis_p11_CreateObject,
  stub_C_CopyObject,
  basis_p11_DestroyObject,
  stub_C_GetObjectSize,
  basis_p11_GetAttributeValue,
  stub_C_SetAttributeValue,
  basis_p11_FindObjectsInit,
  basis_p11_FindObjects,
  basis_p11_FindObjectsFinal,
  stub_C_EncryptInit,
  stub_C_Encrypt,
  stub_C_EncryptUpdate,
  stub_C_EncryptFinal,
  stub_C_DecryptInit,
  stub_C_Decrypt,
  stub_C_DecryptUpdate,
  stub_C_DecryptFinal,
  stub_C_DigestInit,
  stub_C_Digest,
  stub_C_DigestUpdate,
  stub_C_DigestKey,
  stub_C_DigestFinal,
  basis_p11_SignInit,
  basis_p11_Sign,
  stub_C_SignUpdate,
  stub_C_SignFinal,
  stub_C_SignRecoverInit,
  stub_C_SignRecover,
  basis_p11_VerifyInit,
  basis_p11_Verify,
  stub_C_VerifyUpdate,
  stub_C_VerifyFinal,
  stub_C_VerifyRecoverInit,
  stub_C_VerifyRecover,
  stub_C_DigestEncryptUpdate,
  stub_C_DecryptDigestUpdate,
  stub_C_SignEncryptUpdate,
  stub_C_DecryptVerifyUpdate,
  stub_C_GenerateKey,
  basis_p11_GenerateKeyPair,
  stub_C_WrapKey,
  stub_C_UnwrapKey,
  stub_C_DeriveKey,
  stub_C_SeedRandom,
  basis_p11_GenerateRandom,
  stub_C_GetFunctionStatus,
  stub_C_CancelFunction,
  stub_C_WaitForSlotEvent,
};

static struct ck_function_list_3_2 list_3_2 = {
  { 3, 2 },
  basis_p11_Initialize,
  basis_p11_Finalize,
  own_C_GetInfo,
  own_C_GetFunctionList,
  own_C_GetSlotList,
  own_C_GetSlotInfo,
  own_C_GetTokenInfo,
  own_C_GetMechanismList,
  own_C_GetMechanismInfo,
  stub_C_InitToken,
  stub_C_InitPIN,
  stub_C_SetPIN,
  basis_p11_OpenSession,
  basis_p11_CloseSession,
  basis_p11_CloseAllSessions,
  basis_p11_GetSessionInfo,
  stub_C_GetOperationState,
  stub_C_SetOperationState,
  basis_p11_Login,
  basis_p11_Logout,
  basis_p11_CreateObject,
  stub_C_CopyObject,
  basis_p11_DestroyObject,
  stub_C_GetObjectSize,
  basis_p11_GetAttributeValue,
  stub_C_SetAttributeValue,
  basis_p11_FindObjectsInit,
  basis_p11_FindObjects,
  basis_p11_FindObjectsFinal,
  stub_C_EncryptInit,
  stub_C_Encrypt,
  stub_C_EncryptUpdate,
  stub_C_EncryptFinal,
  stub_C_DecryptInit,
  stub_C_Decrypt,
  stub_C_DecryptUpdate,
  stub_C_DecryptFinal,
  stub_C_DigestInit,
  stub_C_Digest,
  stub_C_DigestUpdate,
  stub_C_DigestKey,
  stub_C_DigestFinal,
  basis_p11_SignInit,
  basis_p11_Sign,
  stub_C_SignUpdate,
  stub_C_SignFinal,
  stub_C_SignRecoverInit,
  stub_C_SignRecover,
  basis_p11_VerifyInit,
  basis_p11_Verify,
  stub_C_VerifyUpdate,
  stub_C_VerifyFinal,
  stub_C_VerifyRecoverInit,
  stub_C_VerifyRecover,
  stub_C_DigestEncryptUpdate,
  stub_C_DecryptDigestUpdate,
  stub_C_SignEncryptUpdate,
  stub_C_DecryptVerifyUpdate,
  stub_C_GenerateKey,
  basis_p11_GenerateKeyPair,
  stub_C_WrapKey,
  stub_C_UnwrapKey,
  stub_C_DeriveKey,
  stub_C_SeedRandom,
  basis_p11_GenerateRandom,
  stub_C_GetFunctionStatus,
  stub_C_CancelFunction,
  stub_C_WaitForSlotEvent,
  own_C_GetInterfaceList,
  own_C_GetInterface,
  stub_C_LoginUser,
  stub_C_SessionCancel,
  stub_C_MessageEncryptInit,
  stub_C_EncryptMessage,
  stub_C_EncryptMessageBegin,
  stub_C_EncryptMessageNext,
  stub_C_MessageEncryptFinal,
  stub_C_MessageDecryptInit,
  stub_C_DecryptMessage,
  stub_C_DecryptMessageBegin,
  stub_C_DecryptMessageNext,
  stub_C_MessageDecryptFinal,
  stub_C_MessageSignInit,
  stub_C_SignMessage,
  stub_C_SignMessageBegin,
  stub_C_SignMessageNext,
  stub_C_MessageSignFinal,
  stub_C_MessageVerifyInit,
  stub_C_VerifyMessage,
  stub_C_VerifyMessageBegin,
  stub_C_VerifyMessageNext,
  stub_C_MessageVerifyFinal,
  basis_p11_EncapsulateKey,
  basis_p11_DecapsulateKey,
  stub_C_VerifySignatureInit,
  stub_C_VerifySignature,
  stub_C_VerifySignatureUpdate,
  stub_C_VerifySignatureFinal,
  stub_C_GetSessionValidationFlags,
  stub_C_AsyncComplete,
  stub_C_AsyncGetID,
  stub_C_AsyncJoin,
  stub_C_WrapKeyAuthenticated,
  stub_C_UnwrapKeyAuthenticated,
};

struct ck_function_list *basis_list_2_40 = &list_2_40;
struct ck_function_list_3_2 *basis_list_3_2 = &list_3_2;
