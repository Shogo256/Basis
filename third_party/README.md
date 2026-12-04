# Third-party test vectors

Nothing in this directory is part of Basis or under its license. `acvp/` is
NIST's, under the notice in `acvp/LICENSE`; `wycheproof/` is Wycheproof's,
under the Apache License 2.0 in `wycheproof/LICENSE`. The files are as
their sources publish them, unmodified: the SHA-256 of each is below.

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

`wycheproof/` holds Wycheproof's vectors for the algorithms Basis
implements: ChaCha20-Poly1305 and every parameter set of ML-KEM and ML-DSA.
Each case is marked valid or invalid, and an invalid one is to be refused:
modified tags and nonces of other sizes; encapsulation keys whose
coefficients overflow q; seeds, keys and ciphertexts of other lengths;
decapsulation keys whose hash is wrong; ML-DSA secret keys with s1 or s2
out of range; signatures with modified bits, malformed hints or norms past
their bound; contexts over 255 bytes. Valid cases include ciphertexts that
catch a strcmp() in implicit rejection, and signatures whose signing loop
takes many steps. `host/tests/wycheproof.rs` runs every case.

| File | Source (github.com/C2SP/wycheproof, `testvectors_v1/`) | SHA-256 |
|---|---|---|
| `chacha20_poly1305_test.json` | `testvectors_v1/chacha20_poly1305_test.json` | `fe61d25f90e1bde4461d00eafe61049e5f29bd999f36b766df9cda90906ad53d` |
| `mldsa_44_sign_noseed_test.json` | `testvectors_v1/mldsa_44_sign_noseed_test.json` | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` |
| `mldsa_44_sign_seed_test.json` | `testvectors_v1/mldsa_44_sign_seed_test.json` | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` |
| `mldsa_44_verify_test.json` | `testvectors_v1/mldsa_44_verify_test.json` | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| `mldsa_65_sign_noseed_test.json` | `testvectors_v1/mldsa_65_sign_noseed_test.json` | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |
| `mldsa_65_sign_seed_test.json` | `testvectors_v1/mldsa_65_sign_seed_test.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `mldsa_65_verify_test.json` | `testvectors_v1/mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `mldsa_87_sign_noseed_test.json` | `testvectors_v1/mldsa_87_sign_noseed_test.json` | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` |
| `mldsa_87_sign_seed_test.json` | `testvectors_v1/mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa_87_verify_test.json` | `testvectors_v1/mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `mlkem_1024_encaps_test.json` | `testvectors_v1/mlkem_1024_encaps_test.json` | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem_1024_keygen_seed_test.json` | `testvectors_v1/mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `testvectors_v1/mlkem_1024_semi_expanded_decaps_test.json` | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` |
| `mlkem_1024_test.json` | `testvectors_v1/mlkem_1024_test.json` | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |
| `mlkem_512_encaps_test.json` | `testvectors_v1/mlkem_512_encaps_test.json` | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` |
| `mlkem_512_keygen_seed_test.json` | `testvectors_v1/mlkem_512_keygen_seed_test.json` | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` |
| `mlkem_512_semi_expanded_decaps_test.json` | `testvectors_v1/mlkem_512_semi_expanded_decaps_test.json` | `bb90c7997dc3695e52882608b7c79675a012c031dd50dc08e76c4775a762ad14` |
| `mlkem_512_test.json` | `testvectors_v1/mlkem_512_test.json` | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` |
| `mlkem_768_encaps_test.json` | `testvectors_v1/mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_keygen_seed_test.json` | `testvectors_v1/mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_semi_expanded_decaps_test.json` | `testvectors_v1/mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mlkem_768_test.json` | `testvectors_v1/mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |

Fetched 2026-10-28 at commit `d17cc89fa5c8f4f4d378b5385ebf75da5d0926c9`:
3188 cases. ChaCha20-Poly1305, 325 (256 valid, 69 invalid); ML-KEM, 1725
(1191 and 534) across key generation from seeds, encapsulation,
decapsulation of keys from seeds and of expanded keys; ML-DSA, 1138 (707
and 431) across signing from seeds and with expanded keys, and
verification. `chacha20_counter_test.json`, of raw XChaCha20 with a
counter, is left out: Basis has no such interface.
