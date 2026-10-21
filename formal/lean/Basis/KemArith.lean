/-
ML-KEM's arithmetic in kernels/mlkem.rho, over the naturals and integers,
for every input in range: both butterflies (Algorithm 9's and Algorithm 10's)
mod q, given red24's meaning (below). Every whole-number value is under
2^24, which single precision holds exactly, a division by a power of two is exact and `⌊` of it is the natural
quotient.
-/

namespace Basis.Kem

def q : Nat := 3329

/-- `red_sub:{ X (X - (3329.0 × (ind (X >= 3329.0)))) }` -/
def redSub (x : Nat) : Nat := x - q * (if x ≥ q then 1 else 0)

/-- What `red24` of mlkem.rho computes: X mod q, for X < 2^24.

The kernel computes it in single precision with the reciprocal of q,
`rfix (X - ⌊X·(1/q)⌋·q)`, whose rounding is the floating point's and not
modelled here: it is checked instead on every input, the compiled kernel
by tests/test_arith.py (`Red24EveryInput`) and the interpreter at both
precisions by check/src/bin/exhaust.rs, each against X mod q. The proofs
below rest on that check for red24, and on nothing else of it. -/
def red24 (x : Nat) : Nat := x % q

theorem red24_mod (x : Nat) (_ : x < 2 ^ 24) : red24 x = x % q := rfl

/-- `red24_int:{ X (red_sub (X - ((⌊((X × 20642678.0) / 68719476736.0)) × 3329.0))) }`:
the circuits' red24, Barrett with m = ⌊2^36 / q⌋, in whole numbers. -/
def red24Int (x : Nat) : Nat := redSub (x - x * 20642678 / 68719476736 * 3329)

/-- The quotient is exact or one short on [0, 2^24), so one red_sub
finishes: the circuits' red24 is the kernels' (both X mod q). -/
theorem red24Int_eq_red24 (x : Nat) (h : x < 2 ^ 24) : red24Int x = red24 x := by
  unfold red24Int red24 redSub q
  have h1 : x * 20642678 / 68719476736 * 3329 ≤ x := by omega
  have h2 : x - x * 20642678 / 68719476736 * 3329 < 2 * 3329 := by omega
  have e : (x - x * 20642678 / 68719476736 * 3329) % 3329 = x % 3329 := by
    have := Nat.sub_mul_mod (n := 3329) (k := x * 20642678 / 68719476736) (x := x) (by omega)
    rwa [Nat.mul_comm 3329] at this
  split <;> omega

/-- Its largest intermediate, X·m, is under 2^49: a 64-bit circuit holds it. -/
theorem red24Int_product_lt (x : Nat) (h : x < 2 ^ 24) : x * 20642678 < 2 ^ 49 := by omega

theorem product_lt (z w : Nat) (hz : z < q) (hw : w < q) : z * w < 2 ^ 24 :=
  calc z * w ≤ (q - 1) * (q - 1) := Nat.mul_le_mul (by omega) (by omega)
    _ < 2 ^ 24 := by decide

/-! The butterflies, in the integers. -/

def ind (b : Bool) : Int := if b then 1 else 0

def redSubI (x : Int) : Int := x - q * ind (decide (x ≥ q))

/-- `combine` of mlkem.rho. -/
def combine (f fp t u : Int) : Int :=
  redSubI (ind (decide (u < 1)) * (f + t) + ind (decide (u > 0)) * ((fp - t) + q))

/-- `butterfly:{ F FP Z U (combine F FP (red24 (Z × (((ind (U > 0)) × F) + ((ind (U < 1)) × FP)))) U) }` -/
def butterfly (f fp z u : Nat) : Int :=
  combine f fp (red24 (z * (if u > 0 then f else fp))) u

theorem butterfly_lower (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    butterfly f fp z 0 = ((f + z * fp) % q : Nat) := by
  have ht := red24_mod (z * fp) (product_lt z fp hz hfp)
  have hd := Nat.div_add_mod (z * fp) q
  unfold butterfly combine redSubI ind
  simp only [ht, Nat.lt_irrefl, if_false]
  generalize z * fp = p at *
  unfold q at *
  simp
  split <;> omega

theorem butterfly_upper (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    butterfly f fp z 1 = ((fp : Int) - (z * f : Nat)) % q := by
  have ht := red24_mod (z * f) (product_lt z f hz hf)
  have hd := Nat.div_add_mod (z * f) q
  unfold butterfly combine redSubI ind
  rw [if_pos (by decide : (1 : Nat) > 0), ht]
  generalize z * f = p at *
  unfold q at *
  simp
  split <;> omega

/-- `isum` of mlkem.rho. -/
def isum (f fp u : Int) : Int :=
  redSubI (ind (decide (u < 1)) * (f + fp) + ind (decide (u > 0)) * ((f - fp) + q))

/-- `ipick` of mlkem.rho. -/
def ipick (r zr u : Int) : Int := ind (decide (u < 1)) * r + ind (decide (u > 0)) * zr

/-- `ibutterfly:{ F FP Z U  (isum F FP U) → R  (ipick R (red24 (Z × R)) U) → = }` -/
def ibutterfly (f fp z u : Nat) : Int :=
  let r := isum f fp u
  ipick r (red24 (z * r.toNat)) u

theorem ibutterfly_lower (f fp z : Nat) (hf : f < q) (hfp : fp < q) :
    ibutterfly f fp z 0 = ((f + fp) % q : Nat) := by
  unfold ibutterfly ipick isum redSubI ind
  unfold q at *
  simp
  split <;> omega

theorem isum_upper (f fp : Nat) (hf : f < q) (hfp : fp < q) :
    isum f fp 1 = ((f : Int) - fp) % q := by
  unfold isum redSubI ind
  unfold q at *
  simp
  split <;> omega

/-- Algorithm 10's upper half: ζ·(w' - w) mod q, w' the cell, w its partner. -/
theorem ibutterfly_upper (f fp z : Nat) (hf : f < q) (hfp : fp < q) (hz : z < q) :
    ibutterfly f fp z 1 = ((z : Int) * ((f : Int) - fp)) % q := by
  have hr := isum_upper f fp hf hfp
  have h0 : (0 : Int) ≤ ((f : Int) - fp) % q := Int.emod_nonneg _ (by unfold q; omega)
  have h1 : ((f : Int) - fp) % q < q := Int.emod_lt_of_pos _ (by unfold q; omega)
  have hlt : (isum f fp 1).toNat < q := by omega
  have hp := red24_mod (z * (isum f fp 1).toNat) (product_lt z _ hz hlt)
  unfold ibutterfly ipick ind
  show (if decide ((1 : Int) < 1) = true then (1 : Int) else 0) * isum f fp 1 +
      (if decide ((1 : Int) > 0) = true then (1 : Int) else 0) *
        ((red24 (z * (isum f fp 1).toNat) : Nat) : Int) = _
  rw [hp]
  simp only [show decide ((1 : Int) < 1) = false from by decide,
    show decide ((1 : Int) > 0) = true from by decide, Bool.false_eq_true, if_false, if_true,
    Int.zero_mul, Int.one_mul, Int.zero_add]
  rw [Int.natCast_emod, Int.natCast_mul, Int.toNat_of_nonneg (by omega), hr, Int.mul_emod,
    Int.emod_emod_of_dvd _ (Int.dvd_refl _), ← Int.mul_emod]

/-- The scaling that ends the inverse: x·128^-1 = x·3303 for x < q is under
2^24. -/
theorem scale_lt (x : Nat) (hx : x < q) : x * 3303 < 2 ^ 24 := by
  unfold q at hx; omega

end Basis.Kem
