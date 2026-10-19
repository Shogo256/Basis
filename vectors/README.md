# Test vectors

`acvp/` holds NIST's ACVP vectors for FIPS 203 and FIPS 204, the
`internalProjection.json` of each test set, which carries inputs and expected
results together:

| File | Source (github.com/usnistgov/ACVP-Server, `gen-val/json-files/`) | SHA-256 |
|---|---|---|
| `ML-KEM-keyGen-FIPS203.json` | `ML-KEM-keyGen-FIPS203/internalProjection.json` | `d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b` |
| `ML-KEM-encapDecap-FIPS203.json` | `ML-KEM-encapDecap-FIPS203/internalProjection.json` | `a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f` |
| `ML-DSA-keyGen-FIPS204.json` | `ML-DSA-keyGen-FIPS204/internalProjection.json` | `e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf` |
| `ML-DSA-sigGen-FIPS204.json` | `ML-DSA-sigGen-FIPS204/internalProjection.json` | `72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22` |
| `ML-DSA-sigVer-FIPS204.json` | `ML-DSA-sigVer-FIPS204/internalProjection.json` | `47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437` |

FIPS 203's fetched 2026-10-18 from the `master` branch: 75 key generations,
75 encapsulations, 30 decapsulations and 60 key checks over ML-KEM-512, -768
and -1024. FIPS 204's fetched 2026-10-19, the same way: 75 key generations,
360 signatures and 180 verifications over ML-DSA-44, -65 and -87, through
the external interface (pure and pre-hashed, with a context) and the
internal one (with the message, or with μ given), deterministic and hedged.
