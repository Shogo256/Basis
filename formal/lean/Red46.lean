/-
ML-DSA's reduction, `red46` of kernels/mldsa.rho, proved for every input
under 2^46: what layer 4's solver did not finish in 30 minutes.

Each ρ function is written here over the naturals, as the kernel computes it:
every value is an integer under 2^46 (proved below, `fold23_le`), so binary64
holds each exactly, a division by 2^23 is exact, and `⌊` of it is the natural
quotient; `ind (X >= q)` is 0 or 1. Lean 4 alone (no Mathlib): `omega`
decides the linear arithmetic, quotients by constants included.

    lean formal/lean/Red46.lean
-/

namespace Rhodium.Dsa

def q : Nat := 8380417

/-- `red_sub:{ X (X - (8380417.0 × (ind (X >= 8380417.0)))) }` -/
def redSub (x : Nat) : Nat := x - q * (if x ≥ q then 1 else 0)

/-- `fold23:{ X (((⌊(X / 2^23)) × 8191.0) + (X - ((⌊(X / 2^23)) × 2^23))) }` -/
def fold23 (x : Nat) : Nat := x / 8388608 * 8191 + (x - x / 8388608 * 8388608)

/-- `red46:{ X (red_sub (fold23 (fold23 (fold23 X)))) }` -/
def red46 (x : Nat) : Nat := redSub (fold23 (fold23 (fold23 x)))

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

theorem red46_mod (x : Nat) (h : x < 2 ^ 46) : red46 x = x % q := by
  have h1 : fold23 x < 2 ^ 36 := by
    have := fold23_lt x (2 ^ 23) (by omega); omega
  have h2 : fold23 (fold23 x) < 2 ^ 27 := by
    have := fold23_lt (fold23 x) (2 ^ 13) (by omega); omega
  have h3 : fold23 (fold23 (fold23 x)) < 2 * q := by
    have := fold23_lt (fold23 (fold23 x)) 16 (by omega); unfold q; omega
  unfold red46
  rw [redSub_mod _ h3, fold23_mod, fold23_mod, fold23_mod]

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

end Rhodium.Dsa
