/-
ML-DSA's reduction, `red46` of kernels/mldsa.rho, proved for every input
under 2^46: what layer 4's solver did not finish in 30 minutes.

Each ρ function is written here over the naturals, as the kernel computes it:
every value is an integer under 2^53 (proved below, `fold23_le`,
`red46_product_lt`), so binary64
holds each exactly, a division by 2^23 is exact, and `⌊` of it is the natural
quotient; `ind (X >= q)` is 0 or 1. Lean 4 alone (no Mathlib): `omega`
decides the linear arithmetic, quotients by constants included.

    lake build   (in formal/lean)
-/

namespace Rhodium.Dsa

def q : Nat := 8380417

/-- `red_sub:{ X (X - (8380417.0 × (ind (X >= 8380417.0)))) }` -/
def redSub (x : Nat) : Nat := x - q * (if x ≥ q then 1 else 0)

/-- `fold23:{ X (((⌊(X / 2^23)) × 8191.0) + (X - ((⌊(X / 2^23)) × 2^23))) }` -/
def fold23 (x : Nat) : Nat := x / 8388608 * 8191 + (x - x / 8388608 * 8388608)

/-- `barrett39:{ Y (red_sub (Y - ((⌊((Y × 65600.0) / 549755813888.0)) × 8380417.0))) }`:
Barrett on [0, 2^36 + 2^23), m = ⌊2^39 / q⌋. -/
def barrett39 (y : Nat) : Nat := redSub (y - y * 65600 / 549755813888 * q)

/-- `red46:{ X (barrett39 (fold23 X)) }`: one fold, then Barrett. -/
def red46 (x : Nat) : Nat := barrett39 (fold23 x)

/-- `red27:{ X (red_sub (fold23 X)) }` -/
def red27 (x : Nat) : Nat := redSub (fold23 x)

/-- A fold subtracts a multiple of q: 2^23 - 8191 = q. -/
theorem fold23_eq (x : Nat) : fold23 x = x - x / 8388608 * q := by
  unfold fold23 q; omega

theorem fold23_mod (x : Nat) : fold23 x % q = x % q := by
  rw [fold23_eq]
  have h : q * (x / 8388608) ≤ x := by unfold q; omega
  rw [Nat.mul_comm]
  exact Nat.sub_mul_mod h

/-- No intermediate of a fold exceeds its input: the largest value the
kernel holds is X, and so under 2^53 when X is. -/
theorem fold23_le (x : Nat) :
    x / 8388608 * 8191 ≤ x ∧ x / 8388608 * 8388608 ≤ x ∧ fold23 x ≤ x := by
  unfold fold23; omega

/-- The bounds in mldsa.rho's comments: one fold takes [0, 2^46) under
2^36 + 2^23, a second under 2^27, a third under 2q. -/
theorem fold23_lt (x b : Nat) (h : x < b * 8388608) : fold23 x < 8388608 + b * 8191 := by
  unfold fold23; omega

theorem redSub_mod (x : Nat) (h : x < 2 * q) : redSub x = x % q := by
  unfold redSub q at *; split <;> omega

/-- The quotient is exact or one short on [0, 2^36 + 2^23), so one red_sub
finishes. -/
theorem barrett39_mod (y : Nat) (h : y < 2 ^ 36 + 2 ^ 23) : barrett39 y = y % q := by
  unfold barrett39 redSub q
  have h1 : y * 65600 / 549755813888 * 8380417 ≤ y := by omega
  have h2 : y - y * 65600 / 549755813888 * 8380417 < 2 * 8380417 := by omega
  have e : (y - y * 65600 / 549755813888 * 8380417) % 8380417 = y % 8380417 := by
    have := Nat.sub_mul_mod (n := 8380417) (k := y * 65600 / 549755813888) (x := y) (by omega)
    rwa [Nat.mul_comm 8380417] at this
  split <;> omega

/-- Its largest intermediate, Y·m, is under 2^53. -/
theorem red46_product_lt (y : Nat) (h : y < 2 ^ 36 + 2 ^ 23) : y * 65600 < 2 ^ 53 := by omega

theorem red46_mod (x : Nat) (h : x < 2 ^ 46) : red46 x = x % q := by
  have h1 : fold23 x < 2 ^ 36 + 2 ^ 23 := by
    have := fold23_lt x (2 ^ 23) (by omega); omega
  unfold red46
  rw [barrett39_mod _ h1, fold23_mod]

theorem red27_mod (x : Nat) (h : x < 2 ^ 27) : red27 x = x % q := by
  have h1 : fold23 x < 2 * q := by
    have := fold23_lt x 16 (by omega); unfold q; omega
  unfold red27
  rw [redSub_mod _ h1, fold23_mod]

/-- Where `butterfly` uses red46: ζ·w for ζ, w < q is under 2^46. -/
theorem product_lt (z w : Nat) (hz : z < q) (hw : w < q) : z * w < 2 ^ 46 :=
  calc z * w ≤ (q - 1) * (q - 1) := Nat.mul_le_mul (by omega) (by omega)
    _ < 2 ^ 46 := by decide

/-- Where `matvec` uses red27: a sum of seven residues is under 2^27. -/
theorem sum7_lt (a : Nat) (h : a ≤ 7 * (q - 1)) : a < 2 ^ 27 := by
  unfold q at h; omega

/-! What a cell of a layer computes. `combine` and `butterfly` are written in
the integers, where `FP - T` may fall below zero before `+ q` lifts it. U is
the cell's half, 0 or 1. -/

def ind (b : Bool) : Int := if b then 1 else 0

def redSubI (x : Int) : Int := x - q * ind (decide (x ≥ q))

/-- `combine:{ F FP T U (red_sub (((ind (U < 1)) × (F + T)) + ((ind (U > 0)) × ((FP - T) + q)))) }` -/
def combine (f fp t u : Int) : Int :=
  redSubI (ind (decide (u < 1)) * (f + t) + ind (decide (u > 0)) * ((fp - t) + q))

/-- `butterfly:{ F FP Z U (combine F FP (red46 (Z × (((ind (U > 0)) × F) + ((ind (U < 1)) × FP)))) U) }` -/
def butterfly (f fp z u : Nat) : Int :=
  combine f fp (red46 (z * (if u > 0 then f else fp))) u

/-- The lower half of Algorithm 41's butterfly: w + ζ·w' mod q. -/
theorem butterfly_lower (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    butterfly f fp z 0 = ((f + z * fp) % q : Nat) := by
  have ht := red46_mod (z * fp) (product_lt z fp hz hfp)
  have hd := Nat.div_add_mod (z * fp) q
  unfold butterfly combine redSubI ind
  simp only [ht, Nat.lt_irrefl, if_false]
  generalize z * fp = p at *
  unfold q at *
  simp
  split <;> omega

/-- The upper half: w - ζ·w' mod q, w the partner (lower) and w' the cell. -/
theorem butterfly_upper (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    butterfly f fp z 1 = ((fp : Int) - (z * f : Nat)) % q := by
  have ht := red46_mod (z * f) (product_lt z f hz hf)
  have hd := Nat.div_add_mod (z * f) q
  unfold butterfly combine redSubI ind
  rw [if_pos (by decide : (1 : Nat) > 0), ht]
  generalize z * f = p at *
  unfold q at *
  simp
  split <;> omega


/-! The inverse butterfly. -/

/-- `isum:{ F FP U (red_sub (((ind (U < 1)) × (F + FP)) + ((ind (U > 0)) × ((F - FP) + q)))) }` -/
def isum (f fp u : Int) : Int :=
  redSubI (ind (decide (u < 1)) * (f + fp) + ind (decide (u > 0)) * ((f - fp) + q))

/-- `ipick:{ R ZR U (((ind (U < 1)) × R) + ((ind (U > 0)) × ZR)) }` -/
def ipick (r zr u : Int) : Int := ind (decide (u < 1)) * r + ind (decide (u > 0)) * zr

/-- `ibutterfly:{ F FP Z U  (isum F FP U) → R  (ipick R (red46 (Z × R)) U) → = }` -/
def ibutterfly (f fp z u : Nat) : Int :=
  let r := isum f fp u
  ipick r (red46 (z * r.toNat)) u

/-- The lower half of Algorithm 42's butterfly: w + w' mod q. -/
theorem ibutterfly_lower (f fp z : Nat) (hf : f < q) (hfp : fp < q) :
    ibutterfly f fp z 0 = ((f + fp) % q : Nat) := by
  unfold ibutterfly ipick isum redSubI ind
  unfold q at *
  simp
  split <;> omega

/-- The isum of the upper half: w' - w mod q, w' the cell and w its partner. -/
theorem isum_upper (f fp : Nat) (hf : f < q) (hfp : fp < q) :
    isum f fp 1 = ((f : Int) - fp) % q := by
  unfold isum redSubI ind
  unfold q at *
  simp
  split <;> omega

/-- The upper half: ζ·(w' - w) mod q. -/
theorem ibutterfly_upper (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    ibutterfly f fp z 1 = ((z : Int) * ((f : Int) - fp)) % q := by
  have hr := isum_upper f fp hf hfp
  have h0 : (0 : Int) ≤ ((f : Int) - fp) % q := Int.emod_nonneg _ (by unfold q; omega)
  have h1 : ((f : Int) - fp) % q < q := Int.emod_lt_of_pos _ (by unfold q; omega)
  have hlt : (isum f fp 1).toNat < q := by omega
  have hp := red46_mod (z * (isum f fp 1).toNat) (product_lt z _ hz hlt)
  show (if decide ((1 : Int) < 1) = true then (1 : Int) else 0) * isum f fp 1 +
      (if decide ((1 : Int) > 0) = true then (1 : Int) else 0) *
        ((red46 (z * (isum f fp 1).toNat) : Nat) : Int) = _
  rw [hp]
  simp only [show decide ((1 : Int) < 1) = false from by decide,
    show decide ((1 : Int) > 0) = true from by decide, Bool.false_eq_true, if_false, if_true,
    Int.zero_mul, Int.one_mul, Int.zero_add]
  rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg (by omega), hr, Int.mul_emod,
    Int.emod_emod_of_dvd _ (Int.dvd_refl _), ← Int.mul_emod]

/-- The scaling that ends the inverse: x·256^-1 for x < q is under 2^46. -/
theorem scale_lt (x : Nat) (hx : x < q) : x * 8347681 < 2 ^ 46 := by
  unfold q at hx; omega

end Rhodium.Dsa
