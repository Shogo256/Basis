# SPDX-License-Identifier: AGPL-3.0-only
"""Write shim.c, the module's C face, from the PKCS#11 3.2 header itself:
the function list with every entry the header declares, each either one
of the functions implemented in Rust (src/lib.rs, `basis_p11_NAME`) or
in C below (constant information), or a stub returning
CKR_FUNCTION_NOT_SUPPORTED, every one with the header's own prototype, so
no entry can have the wrong type or the wrong place.

    python3 pkcs11/gen_shim.py [HEADER]
"""

import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
HEADER = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/usr/include/p11-kit-1/p11-kit/pkcs11.h")

# Implemented in Rust.
RUST = [
    "C_Initialize", "C_Finalize", "C_OpenSession", "C_CloseSession", "C_CloseAllSessions",
    "C_GetSessionInfo", "C_Login", "C_Logout", "C_CreateObject", "C_DestroyObject",
    "C_GetAttributeValue", "C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal",
    "C_GenerateKeyPair", "C_SignInit", "C_Sign", "C_SignUpdate", "C_SignFinal",
    "C_VerifyInit", "C_Verify", "C_VerifyUpdate", "C_VerifyFinal",
    "C_EncapsulateKey", "C_DecapsulateKey", "C_GenerateRandom",
    "C_InitToken", "C_InitPIN", "C_SetPIN",
]
# Implemented in C here (constants), or the module's entry points.
C_OWN = ["C_GetInfo", "C_GetSlotList", "C_GetSlotInfo", "C_GetTokenInfo", "C_GetMechanismList",
         "C_GetMechanismInfo", "C_GetFunctionList", "C_GetInterfaceList", "C_GetInterface"]


def declarations(text):
    out = {}
    for m in re.finditer(r"_CK_DECLARE_FUNCTION\s*\((\w+),\s*\((.*?)\)\);", text, re.S):
        out[m.group(1)] = " ".join(m.group(2).split())
    return out


def fields(text, macro):
    m = re.search(r"#define " + macro + r" \\\n(.*?)\n\n", text, re.S)
    return re.findall(r"CK_C_(\w+) C_\w+;", m.group(1))


def main():
    text = HEADER.read_text()
    decl = declarations(text)
    order = fields(text, "CK_FUNCTION_LIST_") + fields(text, "CK_FUNCTION_LIST_3_0_") + fields(text, "CK_FUNCTION_LIST_3_2_")
    names = ["C_" + n for n in order]
    assert len(names) == 104, len(names)
    for n in RUST + C_OWN:
        assert n in names, n
    lines = [
        "/* Written by pkcs11/gen_shim.py from " + str(HEADER) + ". Not to be edited. */",
        "#include \"shim_own.h\"",
        "",
    ]
    for n in names:
        if n in RUST:
            lines.append(f"ck_rv_t basis_p11_{n[2:]} ({decl[n]});")
        elif n not in C_OWN:
            lines.append(f"static ck_rv_t stub_{n} ({decl[n]}) {{ return CKR_FUNCTION_NOT_SUPPORTED; }}")
    def entry(n):
        if n in RUST:
            return f"basis_p11_{n[2:]}"
        if n in C_OWN:
            return f"own_{n}"
        return f"stub_{n}"
    v2 = fields(text, "CK_FUNCTION_LIST_")
    lines += ["", "static struct ck_function_list list_2_40 = {", "  { 2, 40 },"]
    lines += [f"  {entry('C_' + n)}," for n in v2]
    lines += ["};", "", "static struct ck_function_list_3_2 list_3_2 = {", "  { 3, 2 },"]
    lines += [f"  {entry(n)}," for n in names]
    lines += ["};", "", "struct ck_function_list *basis_list_2_40 = &list_2_40;",
              "struct ck_function_list_3_2 *basis_list_3_2 = &list_3_2;", ""]
    (HERE / "shim.c").write_text("\n".join(lines))
    print(f"shim.c: {len(names)} entries, {len(RUST)} in Rust, {len(C_OWN)} in C, "
          f"{len(names) - len(RUST) - len(C_OWN)} not supported")


# The constants src/lib.rs uses, by name, from the same header.
CONSTS = """CKR_OK CKR_ARGUMENTS_BAD CKR_ATTRIBUTE_SENSITIVE CKR_ATTRIBUTE_TYPE_INVALID
CKR_ATTRIBUTE_VALUE_INVALID CKR_BUFFER_TOO_SMALL CKR_CRYPTOKI_ALREADY_INITIALIZED
CKR_CRYPTOKI_NOT_INITIALIZED CKR_DATA_LEN_RANGE CKR_ENCRYPTED_DATA_LEN_RANGE CKR_FUNCTION_FAILED
CKR_GENERAL_ERROR CKR_KEY_FUNCTION_NOT_PERMITTED CKR_KEY_HANDLE_INVALID CKR_KEY_TYPE_INCONSISTENT
CKR_MECHANISM_INVALID CKR_MECHANISM_PARAM_INVALID CKR_OBJECT_HANDLE_INVALID CKR_OPERATION_ACTIVE
CKR_OPERATION_NOT_INITIALIZED CKR_SESSION_HANDLE_INVALID CKR_SESSION_PARALLEL_NOT_SUPPORTED
CKR_SIGNATURE_INVALID CKR_SIGNATURE_LEN_RANGE CKR_SLOT_ID_INVALID CKR_TEMPLATE_INCOMPLETE
CKR_TEMPLATE_INCONSISTENT CKR_USER_ALREADY_LOGGED_IN CKR_USER_NOT_LOGGED_IN
CKR_PIN_INCORRECT CKR_PIN_LEN_RANGE CKR_USER_PIN_NOT_INITIALIZED CKR_USER_TYPE_INVALID
CKR_SESSION_EXISTS CKR_SESSION_READ_ONLY CKR_TOKEN_NOT_RECOGNIZED CKR_USER_ANOTHER_ALREADY_LOGGED_IN
CKR_DEVICE_ERROR
CKU_SO CKU_USER CKS_RW_USER_FUNCTIONS CKS_RW_SO_FUNCTIONS CKS_RO_USER_FUNCTIONS
CKF_RNG CKF_LOGIN_REQUIRED CKF_USER_PIN_INITIALIZED CKF_TOKEN_INITIALIZED
CKR_PIN_LOCKED CKF_USER_PIN_COUNT_LOW CKF_USER_PIN_FINAL_TRY CKF_USER_PIN_LOCKED
CKF_SO_PIN_COUNT_LOW CKF_SO_PIN_FINAL_TRY CKF_SO_PIN_LOCKED
CKA_CLASS CKA_TOKEN CKA_PRIVATE CKA_LABEL CKA_VALUE CKA_VALUE_LEN CKA_KEY_TYPE CKA_ID CKA_SENSITIVE
CKA_SIGN CKA_VERIFY CKA_EXTRACTABLE CKA_LOCAL CKA_NEVER_EXTRACTABLE CKA_ALWAYS_SENSITIVE
CKA_MODIFIABLE CKA_PARAMETER_SET CKA_ENCAPSULATE CKA_DECAPSULATE
CKO_PUBLIC_KEY CKO_PRIVATE_KEY CKO_SECRET_KEY
CKK_ML_KEM CKK_ML_DSA CKK_GENERIC_SECRET
CKM_ML_KEM_KEY_PAIR_GEN CKM_ML_KEM CKM_ML_DSA_KEY_PAIR_GEN CKM_ML_DSA
CKP_ML_KEM_512 CKP_ML_KEM_768 CKP_ML_KEM_1024 CKP_ML_DSA_44 CKP_ML_DSA_65 CKP_ML_DSA_87
CKH_HEDGE_PREFERRED CKH_HEDGE_REQUIRED CKH_DETERMINISTIC_REQUIRED
CKF_SERIAL_SESSION CKF_RW_SESSION CKS_RW_PUBLIC_SESSION CKS_RO_PUBLIC_SESSION
CK_UNAVAILABLE_INFORMATION""".split()


def constants(text):
    out = []
    for name in CONSTS:
        shift = re.search(r"#define " + name + r"\s+\(1UL << (\d+)\)", text)
        if shift:
            out.append(f"pub const {name}: c_ulong = 1 << {shift.group(1)};")
            continue
        m = re.search(r"#define " + name + r"\s+\(?\(?(?:\(unsigned long\)\s*)?(-?(?:0x[0-9a-fA-F]+|\d+))UL?\)?", text)
        if m is None:
            m2 = re.search(r"#define " + name + r"\s+\(\(unsigned long\)\s*-1L\)", text)
            assert m2, name
            out.append(f"pub const {name}: c_ulong = c_ulong::MAX;")
            continue
        out.append(f"pub const {name}: c_ulong = {m.group(1)};")
    return out


def write_consts(text):
    lines = ["// Written by pkcs11/gen_shim.py from " + str(HEADER) + ". Not to be edited.",
             "#![allow(dead_code)]", "use std::ffi::c_ulong;", ""] + constants(text) + [""]
    (HERE / "src" / "consts.rs").write_text("\n".join(lines))
    # Each value held to the header when the module is built.
    checks = ["/* Written by pkcs11/gen_shim.py. Not to be edited. */", "#define CRYPTOKI_GNU 1", "#include <p11-kit/pkcs11.h>"]
    for line in lines:
        m = re.match(r"pub const (\w+): c_ulong = (.*);", line)
        if m:
            v = m.group(2)
            value = "((unsigned long) -1L)" if v == "c_ulong::MAX" else ("(" + v.replace("1 <<", "1UL <<") + ")" if "<<" in v else v + "UL")
            checks.append(f"_Static_assert ({m.group(1)} == {value}, \"{m.group(1)}\");")
    (HERE / "consts_check.c").write_text("\n".join(checks) + "\n")
    print(f"src/consts.rs: {len(CONSTS)} constants, each checked against the header in consts_check.c")


if __name__ == "__main__":
    write_consts(HEADER.read_text())
    main()
