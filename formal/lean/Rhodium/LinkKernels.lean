import Rhodium.Gen.MldsaKernels
import Rhodium.Gen.MlkemKernels
import Rhodium.LinkDsa
import Rhodium.LinkKem

/-!
Every kernel whose program works cell by cell, as `rhoc --emit-lean` writes
it from the source `rhodium/kernels.py` and `dsa_kernels.py` generate
(`Gen/MldsaKernels.lean`, `Gen/MlkemKernels.lean`), computes its standard's
value at every cell, for every input in range. Written by a few lines of
Python from the list of kernels, one theorem each; the proofs go through
the links of `LinkDsa.lean` and `LinkKem.lean`.
-/

namespace Rhodium.Dsa

theorem kernel_dsa_add_r4 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_add_r4.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mldsa.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_dsa_add_r5 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_add_r5.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mldsa.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_dsa_add_r6 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_add_r6.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mldsa.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_dsa_add_r7 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_add_r7.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mldsa.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_dsa_add_r8 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_add_r8.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mldsa.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_dsa_high32_r6 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_high32_r6.«kernel» r = (decompose 523776 r).1 := (source_decompose r h).2.2.1

theorem kernel_dsa_high32_r8 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_high32_r8.«kernel» r = (decompose 523776 r).1 := (source_decompose r h).2.2.1

theorem kernel_dsa_high88_r4 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_high88_r4.«kernel» r = (decompose 190464 r).1 := (source_decompose r h).1

theorem kernel_dsa_low32_r6 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_low32_r6.«kernel» r = (decompose 523776 r).2 := (source_decompose r h).2.2.2

theorem kernel_dsa_low32_r8 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_low32_r8.«kernel» r = (decompose 523776 r).2 := (source_decompose r h).2.2.2

theorem kernel_dsa_low88_r4 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_low88_r4.«kernel» r = (decompose 190464 r).2 := (source_decompose r h).2.1

theorem kernel_dsa_makehint32_r6 (w c : Nat) (hw : w < q) (hc : c < q) :
    Gen.Mldsa.dsa_makehint32_r6.«kernel» w c = (if makeHint 523776 ((q - c) % q) ((w + c) % q) then 1 else 0) := (source_makehint w c hw hc).2

theorem kernel_dsa_makehint32_r8 (w c : Nat) (hw : w < q) (hc : c < q) :
    Gen.Mldsa.dsa_makehint32_r8.«kernel» w c = (if makeHint 523776 ((q - c) % q) ((w + c) % q) then 1 else 0) := (source_makehint w c hw hc).2

theorem kernel_dsa_makehint88_r4 (w c : Nat) (hw : w < q) (hc : c < q) :
    Gen.Mldsa.dsa_makehint88_r4.«kernel» w c = (if makeHint 190464 ((q - c) % q) ((w + c) % q) then 1 else 0) := (source_makehint w c hw hc).1

theorem kernel_dsa_matvec_k4_l4 (a0 a1 a2 a3 v0 v1 v2 v3 : Nat) (ha0 : a0 < q) (ha1 : a1 < q) (ha2 : a2 < q) (ha3 : a3 < q) (hv0 : v0 < q) (hv1 : v1 < q) (hv2 : v2 < q) (hv3 : v3 < q) :
    Gen.Mldsa.dsa_matvec_k4_l4.«kernel» a0 a1 a2 a3 v0 v1 v2 v3 = (((a0 * v0 + a1 * v1 + a2 * v2 + a3 * v3) % q : Nat) : Int) := by
  unfold Gen.Mldsa.dsa_matvec_k4_l4.«kernel»
  simp only [← Int.natCast_mul, gen_red46, ← Int.natCast_add, gen_red27]
  congr 1
  rw [red46_mod _ (product_lt _ _ ha0 hv0), red46_mod _ (product_lt _ _ ha1 hv1), red46_mod _ (product_lt _ _ ha2 hv2), red46_mod _ (product_lt _ _ ha3 hv3)]
  rw [red27_mod _ (by unfold q at *; omega)]
  unfold q at *
  omega


theorem kernel_dsa_matvec_k6_l5 (a0 a1 a2 a3 a4 v0 v1 v2 v3 v4 : Nat) (ha0 : a0 < q) (ha1 : a1 < q) (ha2 : a2 < q) (ha3 : a3 < q) (ha4 : a4 < q) (hv0 : v0 < q) (hv1 : v1 < q) (hv2 : v2 < q) (hv3 : v3 < q) (hv4 : v4 < q) :
    Gen.Mldsa.dsa_matvec_k6_l5.«kernel» a0 a1 a2 a3 a4 v0 v1 v2 v3 v4 = (((a0 * v0 + a1 * v1 + a2 * v2 + a3 * v3 + a4 * v4) % q : Nat) : Int) := by
  unfold Gen.Mldsa.dsa_matvec_k6_l5.«kernel»
  simp only [← Int.natCast_mul, gen_red46, ← Int.natCast_add, gen_red27]
  congr 1
  rw [red46_mod _ (product_lt _ _ ha0 hv0), red46_mod _ (product_lt _ _ ha1 hv1), red46_mod _ (product_lt _ _ ha2 hv2), red46_mod _ (product_lt _ _ ha3 hv3), red46_mod _ (product_lt _ _ ha4 hv4)]
  rw [red27_mod _ (by unfold q at *; omega)]
  unfold q at *
  omega


theorem kernel_dsa_matvec_k8_l7 (a0 a1 a2 a3 a4 a5 a6 v0 v1 v2 v3 v4 v5 v6 : Nat) (ha0 : a0 < q) (ha1 : a1 < q) (ha2 : a2 < q) (ha3 : a3 < q) (ha4 : a4 < q) (ha5 : a5 < q) (ha6 : a6 < q) (hv0 : v0 < q) (hv1 : v1 < q) (hv2 : v2 < q) (hv3 : v3 < q) (hv4 : v4 < q) (hv5 : v5 < q) (hv6 : v6 < q) :
    Gen.Mldsa.dsa_matvec_k8_l7.«kernel» a0 a1 a2 a3 a4 a5 a6 v0 v1 v2 v3 v4 v5 v6 = (((a0 * v0 + a1 * v1 + a2 * v2 + a3 * v3 + a4 * v4 + a5 * v5 + a6 * v6) % q : Nat) : Int) := by
  unfold Gen.Mldsa.dsa_matvec_k8_l7.«kernel»
  simp only [← Int.natCast_mul, gen_red46, ← Int.natCast_add, gen_red27]
  congr 1
  rw [red46_mod _ (product_lt _ _ ha0 hv0), red46_mod _ (product_lt _ _ ha1 hv1), red46_mod _ (product_lt _ _ ha2 hv2), red46_mod _ (product_lt _ _ ha3 hv3), red46_mod _ (product_lt _ _ ha4 hv4), red46_mod _ (product_lt _ _ ha5 hv5), red46_mod _ (product_lt _ _ ha6 hv6)]
  rw [red27_mod _ (by unfold q at *; omega)]
  unfold q at *
  omega


theorem kernel_dsa_p2rhigh_r4 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rhigh_r4.«kernel» r = (power2round r).1 := (source_power2round r h).1

theorem kernel_dsa_p2rhigh_r6 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rhigh_r6.«kernel» r = (power2round r).1 := (source_power2round r h).1

theorem kernel_dsa_p2rhigh_r8 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rhigh_r8.«kernel» r = (power2round r).1 := (source_power2round r h).1

theorem kernel_dsa_p2rlow_r4 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rlow_r4.«kernel» r = (power2round r).2 := (source_power2round r h).2

theorem kernel_dsa_p2rlow_r6 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rlow_r6.«kernel» r = (power2round r).2 := (source_power2round r h).2

theorem kernel_dsa_p2rlow_r8 (r : Nat) (h : r < q) : Gen.Mldsa.dsa_p2rlow_r8.«kernel» r = (power2round r).2 := (source_power2round r h).2

theorem kernel_dsa_pmul_r4 (c s : Nat) (hc : c < q) (hs : s < q) : Gen.Mldsa.dsa_pmul_r4.«kernel» c s = ((c * s % q : Nat) : Int) := by
  show Gen.Mldsa.«red46» ((c : Int) * s) = _
  rw [← Int.natCast_mul, gen_red46, pmul_eq c s hc hs]

theorem kernel_dsa_pmul_r5 (c s : Nat) (hc : c < q) (hs : s < q) : Gen.Mldsa.dsa_pmul_r5.«kernel» c s = ((c * s % q : Nat) : Int) := by
  show Gen.Mldsa.«red46» ((c : Int) * s) = _
  rw [← Int.natCast_mul, gen_red46, pmul_eq c s hc hs]

theorem kernel_dsa_pmul_r6 (c s : Nat) (hc : c < q) (hs : s < q) : Gen.Mldsa.dsa_pmul_r6.«kernel» c s = ((c * s % q : Nat) : Int) := by
  show Gen.Mldsa.«red46» ((c : Int) * s) = _
  rw [← Int.natCast_mul, gen_red46, pmul_eq c s hc hs]

theorem kernel_dsa_pmul_r7 (c s : Nat) (hc : c < q) (hs : s < q) : Gen.Mldsa.dsa_pmul_r7.«kernel» c s = ((c * s % q : Nat) : Int) := by
  show Gen.Mldsa.«red46» ((c : Int) * s) = _
  rw [← Int.natCast_mul, gen_red46, pmul_eq c s hc hs]

theorem kernel_dsa_pmul_r8 (c s : Nat) (hc : c < q) (hs : s < q) : Gen.Mldsa.dsa_pmul_r8.«kernel» c s = ((c * s % q : Nat) : Int) := by
  show Gen.Mldsa.«red46» ((c : Int) * s) = _
  rw [← Int.natCast_mul, gen_red46, pmul_eq c s hc hs]

theorem kernel_dsa_sub_r4 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_sub_r4.«kernel» a b = ((a : Int) - b) % q := by
  show Gen.Mldsa.«red_sub» ((a : Int) - b + 8380417) = _
  rw [show (a : Int) - b + 8380417 = ((a + q - b : Nat) : Int) by unfold q at *; omega, gen_red_sub, sub_eq a b ha hb]

theorem kernel_dsa_sub_r6 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_sub_r6.«kernel» a b = ((a : Int) - b) % q := by
  show Gen.Mldsa.«red_sub» ((a : Int) - b + 8380417) = _
  rw [show (a : Int) - b + 8380417 = ((a + q - b : Nat) : Int) by unfold q at *; omega, gen_red_sub, sub_eq a b ha hb]

theorem kernel_dsa_sub_r8 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mldsa.dsa_sub_r8.«kernel» a b = ((a : Int) - b) % q := by
  show Gen.Mldsa.«red_sub» ((a : Int) - b + 8380417) = _
  rw [show (a : Int) - b + 8380417 = ((a + q - b : Nat) : Int) by unfold q at *; omega, gen_red_sub, sub_eq a b ha hb]

theorem kernel_dsa_usehint32_r6 (h r : Nat) (hh : h ≤ 1) (hr : r < q) : Gen.Mldsa.dsa_usehint32_r6.«kernel» h r = useHint 523776 16 h r :=
  (source_usehint h r hh hr).2

theorem kernel_dsa_usehint32_r8 (h r : Nat) (hh : h ≤ 1) (hr : r < q) : Gen.Mldsa.dsa_usehint32_r8.«kernel» h r = useHint 523776 16 h r :=
  (source_usehint h r hh hr).2

theorem kernel_dsa_usehint88_r4 (h r : Nat) (hh : h ≤ 1) (hr : r < q) : Gen.Mldsa.dsa_usehint88_r4.«kernel» h r = useHint 190464 44 h r :=
  (source_usehint h r hh hr).1

end Rhodium.Dsa

namespace Rhodium.Kem

theorem kernel_add_k1 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mlkem.add_k1.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mlkem.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_add_k2 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mlkem.add_k2.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mlkem.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_add_k3 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mlkem.add_k3.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mlkem.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_add_k4 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mlkem.add_k4.«kernel» a b = (((a + b) % q : Nat) : Int) := by
  show Gen.Mlkem.«red_sub» ((a : Int) + b) = _
  rw [← Int.natCast_add, gen_red_sub, add_eq a b ha hb]

theorem kernel_compress_d10_k2 (x : Nat) : Gen.Mlkem.compress_d10_k2.«kernel» x = (compressSpec 10 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 1024 + 1664) / 3329 - ((x : Int) * 1024 + 1664) / 3329 / 1024 * 1024 =
    (((1024 * x + 1664) / 3329 - (1024 * x + 1664) / 3329 / 1024 * 1024 : Nat) : Int)
  have h : ((x : Int) * 1024 + 1664) / 3329 = (((1024 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_compress_d10_k3 (x : Nat) : Gen.Mlkem.compress_d10_k3.«kernel» x = (compressSpec 10 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 1024 + 1664) / 3329 - ((x : Int) * 1024 + 1664) / 3329 / 1024 * 1024 =
    (((1024 * x + 1664) / 3329 - (1024 * x + 1664) / 3329 / 1024 * 1024 : Nat) : Int)
  have h : ((x : Int) * 1024 + 1664) / 3329 = (((1024 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_compress_d11_k4 (x : Nat) : Gen.Mlkem.compress_d11_k4.«kernel» x = (compressSpec 11 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 2048 + 1664) / 3329 - ((x : Int) * 2048 + 1664) / 3329 / 2048 * 2048 =
    (((2048 * x + 1664) / 3329 - (2048 * x + 1664) / 3329 / 2048 * 2048 : Nat) : Int)
  have h : ((x : Int) * 2048 + 1664) / 3329 = (((2048 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_compress_d1_k1 (x : Nat) : Gen.Mlkem.compress_d1_k1.«kernel» x = (compressSpec 1 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 2 + 1664) / 3329 - ((x : Int) * 2 + 1664) / 3329 / 2 * 2 =
    (((2 * x + 1664) / 3329 - (2 * x + 1664) / 3329 / 2 * 2 : Nat) : Int)
  have h : ((x : Int) * 2 + 1664) / 3329 = (((2 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_compress_d4_k1 (x : Nat) : Gen.Mlkem.compress_d4_k1.«kernel» x = (compressSpec 4 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 16 + 1664) / 3329 - ((x : Int) * 16 + 1664) / 3329 / 16 * 16 =
    (((16 * x + 1664) / 3329 - (16 * x + 1664) / 3329 / 16 * 16 : Nat) : Int)
  have h : ((x : Int) * 16 + 1664) / 3329 = (((16 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_compress_d5_k1 (x : Nat) : Gen.Mlkem.compress_d5_k1.«kernel» x = (compressSpec 5 x : Int) := by
  rw [← compress_eq]
  show ((x : Int) * 32 + 1664) / 3329 - ((x : Int) * 32 + 1664) / 3329 / 32 * 32 =
    (((32 * x + 1664) / 3329 - (32 * x + 1664) / 3329 / 32 * 32 : Nat) : Int)
  have h : ((x : Int) * 32 + 1664) / 3329 = (((32 * x + 1664) / 3329 : Nat) : Int) := by
    rw [Int.natCast_ediv]; congr 1 <;> omega
  rw [h]
  omega

theorem kernel_decompress_d10_k2 (y : Nat) : Gen.Mlkem.decompress_d10_k2.«kernel» y = (decompressSpec 10 y : Int) := by
  rw [← decompress_eq 10 y (by decide)]
  show ((y : Int) * 3329 + 512) / 1024 = (((3329 * y + 512) / 1024 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_decompress_d10_k3 (y : Nat) : Gen.Mlkem.decompress_d10_k3.«kernel» y = (decompressSpec 10 y : Int) := by
  rw [← decompress_eq 10 y (by decide)]
  show ((y : Int) * 3329 + 512) / 1024 = (((3329 * y + 512) / 1024 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_decompress_d11_k4 (y : Nat) : Gen.Mlkem.decompress_d11_k4.«kernel» y = (decompressSpec 11 y : Int) := by
  rw [← decompress_eq 11 y (by decide)]
  show ((y : Int) * 3329 + 1024) / 2048 = (((3329 * y + 1024) / 2048 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_decompress_d1_k1 (y : Nat) : Gen.Mlkem.decompress_d1_k1.«kernel» y = (decompressSpec 1 y : Int) := by
  rw [← decompress_eq 1 y (by decide)]
  show ((y : Int) * 3329 + 1) / 2 = (((3329 * y + 1) / 2 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_decompress_d4_k1 (y : Nat) : Gen.Mlkem.decompress_d4_k1.«kernel» y = (decompressSpec 4 y : Int) := by
  rw [← decompress_eq 4 y (by decide)]
  show ((y : Int) * 3329 + 8) / 16 = (((3329 * y + 8) / 16 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_decompress_d5_k1 (y : Nat) : Gen.Mlkem.decompress_d5_k1.«kernel» y = (decompressSpec 5 y : Int) := by
  rw [← decompress_eq 5 y (by decide)]
  show ((y : Int) * 3329 + 16) / 32 = (((3329 * y + 16) / 32 : Nat) : Int)
  rw [Int.natCast_ediv]; congr 1 <;> omega

theorem kernel_sub_k1 (a b : Nat) (ha : a < q) (hb : b < q) : Gen.Mlkem.sub_k1.«kernel» a b = ((a : Int) - b) % q := by
  show Gen.Mlkem.«red_sub» ((a : Int) - b + 3329) = _
  rw [show (a : Int) - b + 3329 = ((a + q - b : Nat) : Int) by unfold q at *; omega, gen_red_sub, sub_eq a b ha hb]

end Rhodium.Kem
