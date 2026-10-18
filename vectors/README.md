# Test vectors

`acvp/` holds NIST's ACVP vectors for FIPS 203, the `internalProjection.json`
of each test set, which carries inputs and expected results together:

| File | Source (github.com/usnistgov/ACVP-Server, `gen-val/json-files/`) | SHA-256 |
|---|---|---|
| `ML-KEM-keyGen-FIPS203.json` | `ML-KEM-keyGen-FIPS203/internalProjection.json` | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` |
| `ML-KEM-encapDecap-FIPS203.json` | `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` |

Fetched 2026-10-18 from the `master` branch. 75 key generations, 75
encapsulations, 30 decapsulations and 60 key checks over ML-KEM-512, -768
and -1024.
