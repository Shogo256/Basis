import Rhodium.Red46

/-!
ML-DSA's kernels that work cell by cell, as kernels/mldsa.rho and
rhodium/dsa_kernels.py write them, against FIPS 204, for every input in
range: the products and sums, Power2Round (Algorithm 35), Decompose,
HighBits and LowBits (Algorithms 36-38) for both γ2, MakeHint as Sign calls
it (Algorithm 39), UseHint (Algorithm 40) and the centred value a norm
takes. Values that can be negative (r0, the low bits) are integers; the
kernels hold them in binary64, exactly, being under 2^53.
-/

namespace Rhodium.Dsa

/-- FIPS 204's r mod± α: the representative in (-α/2, α/2] (for odd α,
[-(α-1)/2, (α-1)/2]). -/
def modpm (r : Int) (α : Nat) : Int :=
  let m := r % α
  if m > (α / 2 : Nat) then m - α else m

/-! ### Products and sums -/

/-- `dsa_pmul`: `(red46 (C × S))`, ĉ ∘ ŝ in Z_q. -/
theorem pmul_eq (c s : Nat) (hc : c < q) (hs : s < q) : red46 (c * s) = c * s % q :=
  red46_mod _ (product_lt c s hc hs)

/-- `dsa_add`: `(red_sub (A + B))`. -/
theorem add_eq (a b : Nat) (ha : a < q) (hb : b < q) : redSub (a + b) = (a + b) % q :=
  redSub_mod _ (by omega)

/-- `dsa_sub`: `(red_sub ((A - B) + q))`, a - b in Z_q (A - B + q ≥ 1). -/
theorem sub_eq (a b : Nat) (ha : a < q) (hb : b < q) :
    (redSub (a + q - b) : Int) = ((a : Int) - b) % q := by
  rw [redSub_mod _ (by omega)]
  unfold q at *; omega

/-- `dsa_matvec`: `(red27 (red46 (A0 × V0) + ... + red46 (Al × Vl)))`, the
entry Σ_j Â[i][j]·v̂[j] of Algorithm 48 in Z_q, for l ≤ 7 terms. -/
def matvecRho (ps : List (Nat × Nat)) : Nat := red27 (ps.map fun p => red46 (p.1 * p.2)).sum

theorem sum_red46_lt (ps : List (Nat × Nat)) (h : ∀ p ∈ ps, p.1 < q ∧ p.2 < q) :
    (ps.map fun p => red46 (p.1 * p.2)).sum ≤ ps.length * (q - 1) := by
  induction ps with
  | nil => simp
  | cons p ps ih =>
    have hp := h p (by simp)
    have := ih (fun x hx => h x (by simp [hx]))
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    rw [red46_mod _ (product_lt _ _ hp.1 hp.2)]
    have : p.1 * p.2 % q < q := Nat.mod_lt _ (by unfold q; omega)
    rw [Nat.succ_mul]; omega

theorem sum_red46_mod (ps : List (Nat × Nat)) (h : ∀ p ∈ ps, p.1 < q ∧ p.2 < q) :
    (ps.map fun p => red46 (p.1 * p.2)).sum % q = (ps.map fun p => p.1 * p.2).sum % q := by
  induction ps with
  | nil => simp
  | cons p ps ih =>
    have hp := h p (by simp)
    simp only [List.map_cons, List.sum_cons]
    rw [red46_mod _ (product_lt _ _ hp.1 hp.2), Nat.add_mod, Nat.mod_mod,
      ih (fun x hx => h x (by simp [hx])), ← Nat.add_mod]

theorem matvec_eq (ps : List (Nat × Nat)) (hl : ps.length ≤ 7) (h : ∀ p ∈ ps, p.1 < q ∧ p.2 < q) :
    matvecRho ps = (ps.map fun p => p.1 * p.2).sum % q := by
  unfold matvecRho
  have hs := sum_red46_lt ps h
  rw [red27_mod _ (by unfold q at hs; omega), sum_red46_mod ps h]

/-! ### Power2Round (Algorithm 35), d = 13 -/

def power2round (r : Nat) : Int × Int :=
  let r0 := modpm ((r : Int) % q) 8192
  (((r : Int) % q - r0) / 8192, r0)

/-- `p2r_high:{ R (⌊((R + 4095) / 8192)) }` -/
def p2rHigh (r : Nat) : Nat := (r + 4095) / 8192

/-- `p2r_low:{ R (R - ((⌊((R + 4095) / 8192)) × 8192)) }` -/
def p2rLow (r : Nat) : Int := r - 8192 * ((r + 4095) / 8192 : Nat)

theorem p2r_eq (r : Nat) (h : r < q) :
    (p2rHigh r : Int) = (power2round r).1 ∧ p2rLow r = (power2round r).2 := by
  unfold p2rHigh p2rLow power2round modpm q at *
  simp only
  split <;> omega

/-! ### Decompose, HighBits, LowBits (Algorithms 36-38) -/

/-- Algorithm 36 for 2γ2 = g: r0 = r⁺ mod± 2γ2; where r⁺ - r0 = q - 1, r1 = 0
and r0 - 1; else r1 = (r⁺ - r0) / 2γ2. -/
def decompose (g : Nat) (r : Nat) : Int × Int :=
  let rp := (r : Int) % q
  let r0 := modpm rp g
  if rp - r0 = q - 1 then (0, r0 - 1) else ((rp - r0) / g, r0)

/-- `quot_88`: ⌊(R + γ2 - 1)·M / 2^47⌋, M = 738919104, corrected once. -/
def quot88 (r : Nat) : Nat :=
  let q0 := (r + 95231) * 738919104 / 140737488355328
  q0 + (if (r + 95231) - q0 * 190464 ≥ 190464 then 1 else 0)

/-- `quot_32`, M = 268697856. -/
def quot32 (r : Nat) : Nat :=
  let q0 := (r + 261887) * 268697856 / 140737488355328
  q0 + (if (r + 261887) - q0 * 523776 ≥ 523776 then 1 else 0)

/-- The product and shift is the quotient by 2γ2, for every r < q. -/
theorem quot88_eq (r : Nat) (h : r < q) : quot88 r = (r + 95231) / 190464 := by
  unfold quot88 q at *; simp only; split <;> omega

theorem quot32_eq (r : Nat) (h : r < q) : quot32 r = (r + 261887) / 523776 := by
  unfold quot32 q at *; simp only; split <;> omega

/-- `high_88`: Q1 - 44·[Q1 ≥ 44]. -/
def high88 (r : Nat) : Int := (quot88 r : Int) - 44 * (if quot88 r ≥ 44 then 1 else 0)
/-- `low_88`: (R - Q1·2γ2) - [Q1 ≥ 44]. -/
def low88 (r : Nat) : Int := ((r : Int) - quot88 r * 190464) - (if quot88 r ≥ 44 then 1 else 0)
def high32 (r : Nat) : Int := (quot32 r : Int) - 16 * (if quot32 r ≥ 16 then 1 else 0)
def low32 (r : Nat) : Int := ((r : Int) - quot32 r * 523776) - (if quot32 r ≥ 16 then 1 else 0)

theorem decompose88_eq (r : Nat) (h : r < q) :
    high88 r = (decompose 190464 r).1 ∧ low88 r = (decompose 190464 r).2 := by
  unfold high88 low88
  rw [quot88_eq r h]
  unfold decompose modpm q at *
  simp only
  repeat' split
  all_goals omega

theorem decompose32_eq (r : Nat) (h : r < q) :
    high32 r = (decompose 523776 r).1 ∧ low32 r = (decompose 523776 r).2 := by
  unfold high32 low32
  rw [quot32_eq r h]
  unfold decompose modpm q at *
  simp only
  repeat' split
  all_goals omega

/-! ### MakeHint (Algorithm 39) as Sign calls it -/

/-- Algorithm 39: whether HighBits(r) and HighBits(r + z) differ. -/
def makeHint (g : Nat) (z r : Nat) : Bool :=
  (decompose g r).1 != (decompose g ((r + z) % q)).1

/-- `makehint_88:{ W C (high_88 W) → H0  (high_88 (red_sub (W + C))) → H1
(ind (H1 > H0)) + (ind (H0 > H1)) }`: Sign's MakeHint(-ct0, w - cs2 + ct0)
with W = w - cs2 and C = ct0. -/
def makehint88 (w c : Nat) : Int :=
  let h0 := high88 w
  let h1 := high88 (redSub (w + c))
  (if h1 > h0 then 1 else 0) + (if h0 > h1 then 1 else 0)

def makehint32 (w c : Nat) : Int :=
  let h0 := high32 w
  let h1 := high32 (redSub (w + c))
  (if h1 > h0 then 1 else 0) + (if h0 > h1 then 1 else 0)

theorem shift_back (w c : Nat) (hw : w < q) (hc : c < q) :
    ((w + c) % q + (q - c) % q) % q = w := by
  unfold q at *; omega

theorem makehint88_eq (w c : Nat) (hw : w < q) (hc : c < q) :
    makehint88 w c = if makeHint 190464 ((q - c) % q) ((w + c) % q) then 1 else 0 := by
  have hr : redSub (w + c) = (w + c) % q := redSub_mod _ (by omega)
  have hlt : (w + c) % q < q := Nat.mod_lt _ (by unfold q; omega)
  have e1 := (decompose88_eq w hw).1
  have e2 := (decompose88_eq ((w + c) % q) hlt).1
  unfold makehint88 makeHint
  simp only [hr, shift_back w c hw hc, ← e1, ← e2]
  by_cases h : high88 ((w + c) % q) = high88 w
  · simp [h]
  · have : high88 ((w + c) % q) ≠ high88 w := h
    simp only [bne_iff_ne, ne_eq]
    split <;> split <;> simp_all <;> omega

theorem makehint32_eq (w c : Nat) (hw : w < q) (hc : c < q) :
    makehint32 w c = if makeHint 523776 ((q - c) % q) ((w + c) % q) then 1 else 0 := by
  have hr : redSub (w + c) = (w + c) % q := redSub_mod _ (by omega)
  have hlt : (w + c) % q < q := Nat.mod_lt _ (by unfold q; omega)
  have e1 := (decompose32_eq w hw).1
  have e2 := (decompose32_eq ((w + c) % q) hlt).1
  unfold makehint32 makeHint
  simp only [hr, shift_back w c hw hc, ← e1, ← e2]
  by_cases h : high32 ((w + c) % q) = high32 w
  · simp [h]
  · have : high32 ((w + c) % q) ≠ high32 w := h
    simp only [bne_iff_ne, ne_eq]
    split <;> split <;> simp_all <;> omega

/-! ### UseHint (Algorithm 40) -/

/-- Algorithm 40, m = (q - 1) / 2γ2: r1 moved up where h = 1 and r0 > 0,
down where h = 1 and r0 ≤ 0, mod m. -/
def useHint (g m : Nat) (h : Nat) (r : Nat) : Int :=
  let d := decompose g r
  if h = 1 ∧ d.2 > 0 then (d.1 + 1) % m
  else if h = 1 ∧ d.2 ≤ 0 then (d.1 - 1) % m
  else d.1

/-- `usehint_88`: V = R1 + H·[R0 > 0] - H·[R0 ≤ 0], then V + 44·[V < 0] -
44·[V ≥ 44]. -/
def usehint88 (h r : Nat) : Int :=
  let r1 := high88 r
  let r0 := low88 r
  let v := r1 + h * (if r0 > 0 then 1 else 0) - h * (if r0 ≤ 0 then 1 else 0)
  v + 44 * (if v < 0 then 1 else 0) - 44 * (if v ≥ 44 then 1 else 0)

def usehint32 (h r : Nat) : Int :=
  let r1 := high32 r
  let r0 := low32 r
  let v := r1 + h * (if r0 > 0 then 1 else 0) - h * (if r0 ≤ 0 then 1 else 0)
  v + 16 * (if v < 0 then 1 else 0) - 16 * (if v ≥ 16 then 1 else 0)

theorem usehint88_eq (h r : Nat) (hh : h ≤ 1) (hr : r < q) :
    usehint88 h r = useHint 190464 44 h r := by
  have e := decompose88_eq r hr
  unfold usehint88 useHint
  simp only [← e.1, ← e.2]
  unfold high88 low88
  rw [quot88_eq r hr]
  unfold q at *
  repeat' split
  all_goals omega

theorem usehint32_eq (h r : Nat) (hh : h ≤ 1) (hr : r < q) :
    usehint32 h r = useHint 523776 16 h r := by
  have e := decompose32_eq r hr
  unfold usehint32 useHint
  simp only [← e.1, ← e.2]
  unfold high32 low32
  rw [quot32_eq r hr]
  unfold q at *
  repeat' split
  all_goals omega

/-! ### The centred value a norm takes -/

/-- `centred:{ X (abs (X - (q × (ind (X > 4190208))))) }` -/
def centred (x : Nat) : Int := ((x : Int) - q * (if x > 4190208 then 1 else 0)).natAbs

/-- |x mod± q|, of which ‖w‖∞ is the largest over the coefficients. -/
theorem centred_eq (x : Nat) (hx : x < q) : centred x = (modpm x q).natAbs := by
  unfold centred modpm q at *
  simp only
  split <;> split <;> omega

end Rhodium.Dsa
