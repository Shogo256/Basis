import Rhodium.KemNtt

/-!
ML-KEM's kernels that work cell by cell, as kernels/mlkem.rho and
rhodium/kernels.py write them, against FIPS 203, for every input in range:
the base-case product (Algorithms 11 and 12), the sums the matrix-vector
and inner products take, compression and decompression (§4.2.1) for every
d the parameter sets use, and the sum and difference.
-/

namespace Rhodium.Kem

/-! ### The base-case product -/

/-- `bsum` of mlkem.rho: even cells (OD = 0) AB + GAP, odd cells ABP + APB,
reduced once. -/
def bsum (ab gap abp apb od : Nat) : Nat :=
  redSub ((if od < 1 then 1 else 0) * (ab + gap) + (if od > 0 then 1 else 0) * (abp + apb))

/-- `bmul:{ A AP B BP OD GM ... (bsum AB (red24 (APBP × GM)) ABP APB OD) }` -/
def bmul (a ap b bp od gm : Nat) : Nat :=
  bsum (red24 (a * b)) (red24 (red24 (ap * bp) * gm)) (red24 (a * bp)) (red24 (ap * b)) od

theorem red24_prod (x y : Nat) (hx : x < q) (hy : y < q) : red24 (x * y) = x * y % q :=
  red24_mod _ (product_lt x y hx hy)

theorem mod_lt_q (x : Nat) : x % q < q := Nat.mod_lt _ (by unfold q; omega)

/-- The even cell: a0·b0 + a1·b1·γ (Algorithm 12, c0). -/
theorem bmul_even (a ap b bp gm : Nat) (ha : a < q) (hap : ap < q) (hb : b < q) (hbp : bp < q)
    (hg : gm < q) : bmul a ap b bp 0 gm = (a * b + ap * bp * gm) % q := by
  unfold bmul bsum
  rw [red24_prod a b ha hb, red24_prod ap bp hap hbp,
    red24_prod _ gm (mod_lt_q _) hg]
  have h1 := mod_lt_q (a * b)
  have h2 := mod_lt_q (ap * bp % q * gm)
  rw [show (a * b + ap * bp * gm) % q = (a * b % q + ap * bp % q * gm % q) % q by
    rw [Nat.mod_mul_mod, ← Nat.add_mod]]
  simp only [show (0 : Nat) < 1 from by decide, if_true, Nat.lt_irrefl, if_false, Nat.one_mul,
    Nat.zero_mul, Nat.add_zero]
  unfold redSub
  generalize a * b % q = x at *
  generalize ap * bp % q * gm % q = y at *
  unfold q at *
  split <;> omega

/-- The odd cell: a0·b1 + a1·b0 (Algorithm 12, c1). In an odd cell the
cell's own value is a1 and its partner's a0. -/
theorem bmul_odd (a ap b bp gm : Nat) (ha : a < q) (hap : ap < q) (hb : b < q) (hbp : bp < q) :
    bmul a ap b bp 1 gm = (ap * b + a * bp) % q := by
  unfold bmul bsum
  rw [red24_prod a bp ha hbp, red24_prod ap b hap hb]
  have h1 := mod_lt_q (a * bp)
  have h2 := mod_lt_q (ap * b)
  simp only [Nat.lt_irrefl, if_false, show (1 : Nat) > 0 from by decide, if_true, Nat.one_mul,
    Nat.zero_mul, Nat.zero_add]
  unfold redSub
  rw [Nat.add_comm (ap * b), Nat.add_mod (a * bp)]
  generalize a * bp % q = x at *
  generalize ap * b % q = y at *
  unfold q at *
  split <;> omega

/-- `γ` of Algorithm 11: ζ^(2·BitRev7(i)+1), which the GAMMA table holds for
both cells of pair i. -/
def gamma (i : Nat) : Nat := 17 ^ (2 * bitrev7 i + 1) % q

/-- Algorithm 11 (MultiplyNTTs), coefficient j: pair i = j / 2 by
Algorithm 12 (BaseCaseMultiply). -/
def alg11 (f g : List Nat) (j : Nat) : Nat :=
  let i := j / 2
  let a0 := f.getD (2 * i) 0
  let a1 := f.getD (2 * i + 1) 0
  let b0 := g.getD (2 * i) 0
  let b1 := g.getD (2 * i + 1) 0
  if j % 2 = 0 then (a0 * b0 + a1 * b1 * gamma i) % q else (a0 * b1 + a1 * b0) % q

/-- The `basemul` kernel at coefficient j: `bmul` of the cell, its partner
by PAIR (j xor 1), ODD (j mod 2) and GAMMA. -/
def rhoBasemul (f g : List Nat) (j : Nat) : Nat :=
  bmul (f.getD j 0) (f.getD (j ^^^ 1) 0) (g.getD j 0) (g.getD (j ^^^ 1) 0) (j % 2) (gamma (j / 2))

/-- PAIR's j xor 1, over the 256 coefficients. -/
theorem xor_one : ∀ j < 256, j ^^^ 1 = if j % 2 = 0 then j + 1 else j - 1 := by decide +kernel

/-- **The base-case product is Algorithms 11 and 12**, at every
coefficient, for every two polynomials with coefficients in [0, q). -/
theorem basemul_eq (f g : List Nat) (hf : Reduced f) (hg : Reduced g) (j : Nat) (hj : j < 256) :
    rhoBasemul f g j = alg11 f g j := by
  unfold rhoBasemul alg11
  have hγ : gamma (j / 2) < q := mod_lt_q _
  rw [xor_one j hj]
  have h := Nat.mod_two_eq_zero_or_one j
  rcases h with h | h
  · have e1 : 2 * (j / 2) = j := by omega
    have e2 : 2 * (j / 2) + 1 = j + 1 := by omega
    simp only [h, if_true, e1]
    exact bmul_even _ _ _ _ _ (getD_lt f hf _) (getD_lt f hf _) (getD_lt g hg _) (getD_lt g hg _) hγ
  · have e1 : 2 * (j / 2) = j - 1 := by omega
    have e2 : 2 * (j / 2) + 1 = j := by omega
    have e3 : j - 1 + 1 = j := by omega
    simp only [h, show (1 : Nat) ≠ 0 from by decide, if_false, e1, e3]
    exact bmul_odd _ _ _ _ _ (getD_lt f hf _) (getD_lt f hf _) (getD_lt g hg _) (getD_lt g hg _)

/-! ### The matrix-vector and inner products' sums -/

/-- `matvec`'s and `inner`'s last steps: `red24` of a sum of k ≤ 4 products
(each in [0, q)), then `red_sub` of it plus the error term. -/
def sumRho (ps : List Nat) (e : Nat) : Nat := redSub (red24 ps.sum + e)

theorem sum_le (ps : List Nat) (h : ∀ p ∈ ps, p < q) : ps.sum ≤ ps.length * (q - 1) := by
  induction ps with
  | nil => simp
  | cons p ps ih =>
    have hp := h p (by simp)
    have := ih (fun x hx => h x (by simp [hx]))
    simp only [List.sum_cons, List.length_cons, Nat.succ_mul]
    omega

/-- Σ products + e, in Z_q (`Â ∘ ŝ + ê` at one coefficient, or `t̂ᵀ ∘ r̂ + ...`). -/
theorem sum_eq (ps : List Nat) (e : Nat) (hl : ps.length ≤ 4) (h : ∀ p ∈ ps, p < q) (he : e < q) :
    sumRho ps e = (ps.sum + e) % q := by
  have hs := sum_le ps h
  unfold sumRho
  rw [red24_mod _ (by unfold q at hs; omega)]
  have := mod_lt_q ps.sum
  rw [Nat.add_mod ps.sum, Nat.mod_eq_of_lt he]
  unfold redSub
  generalize ps.sum % q = x at *
  unfold q at *
  split <;> omega

/-! ### Compression and decompression -/

/-- FIPS 203's Compress_d(x) = ⌈(2^d / q)·x⌋ mod 2^d, ⌈y⌋ = ⌊y + 1/2⌋:
⌊(2^(d+1)·x + q) / 2q⌋ mod 2^d. -/
def compressSpec (d x : Nat) : Nat := (2 ^ (d + 1) * x + q) / (2 * q) % 2 ^ d

/-- The kernel: C = ⌊(2^d·X + 1664) / 3329⌋, then C - ⌊C / 2^d⌋·2^d. -/
def compressRho (d x : Nat) : Nat :=
  let c := (2 ^ d * x + 1664) / 3329
  c - c / 2 ^ d * 2 ^ d

/-- q odd: rounding n / q half up is the floor of (n + (q - 1)/2) / q. -/
theorem round_half (n : Nat) : (2 * n + 3329) / (2 * 3329) = (n + 1664) / 3329 := by
  have h1 := Nat.div_add_mod (n + 1664) 3329
  have h2 := Nat.mod_lt (n + 1664) (by decide : 3329 > 0)
  apply Nat.div_eq_of_lt_le <;> omega

/-- Compression, for every d. -/
theorem compress_eq (d x : Nat) : compressRho d x = compressSpec d x := by
  unfold compressRho compressSpec q
  simp only
  rw [Nat.pow_succ, Nat.mul_comm (2 ^ d) 2, Nat.mul_assoc, round_half, Nat.mod_eq_sub_mul_div,
    Nat.mul_comm (2 ^ d)]
  congr 1; exact Nat.mul_comm _ _

/-- FIPS 203's Decompress_d(y) = ⌈(q / 2^d)·y⌋ = ⌊(2·q·y + 2^d) / 2^(d+1)⌋. -/
def decompressSpec (d y : Nat) : Nat := (2 * q * y + 2 ^ d) / 2 ^ (d + 1)

/-- The kernel: ⌊(3329·Y + 2^(d-1)) / 2^d⌋. -/
def decompressRho (d y : Nat) : Nat := (3329 * y + 2 ^ (d - 1)) / 2 ^ d

/-- Decompression, for every d ≥ 1. -/
theorem decompress_eq (d y : Nat) (hd : 1 ≤ d) : decompressRho d y = decompressSpec d y := by
  unfold decompressRho decompressSpec q
  obtain ⟨e, rfl⟩ : ∃ e, d = e + 1 := ⟨d - 1, by omega⟩
  simp only [Nat.add_sub_cancel]
  rw [show 2 * 3329 * y + 2 ^ (e + 1) = 2 * (3329 * y + 2 ^ e) by rw [Nat.pow_succ]; omega,
    show 2 ^ (e + 1 + 1) = 2 * 2 ^ (e + 1) by rw [Nat.pow_succ]; omega,
    Nat.mul_div_mul_left _ _ (by decide : 0 < 2)]

/-! ### Sum and difference -/

theorem add_eq (a b : Nat) (ha : a < q) (hb : b < q) : redSub (a + b) = (a + b) % q := by
  unfold redSub q at *; split <;> omega

/-- `sub_k1`: `(red_sub ((A - B) + q))`. -/
theorem sub_eq (a b : Nat) (ha : a < q) (hb : b < q) :
    (redSub (a + q - b) : Int) = ((a : Int) - b) % q := by
  unfold redSub q at *; split <;> omega

end Rhodium.Kem
