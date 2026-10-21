import Rhodium.Gen.Mldsa
import Rhodium.Intt
import Rhodium.DsaPoint

/-!
`Gen/Mldsa.lean` is what `rhoc --emit-lean` writes from kernels/mldsa.rho:
the functions as the compiler parses them, over the integers. Each is here
proved equal, on the inputs the kernels give it, to the definition the
proofs above were made on; so the theorems hold of the source itself, and
a transcription by hand is no longer what they rest on.
-/

namespace Rhodium.Dsa

theorem gen_red_sub (x : Nat) : Gen.Mldsa.«red_sub» (x : Int) = (redSub x : Int) := by
  unfold Gen.Mldsa.«red_sub» redSub q
  split <;> split <;> omega

theorem gen_fold23 (x : Nat) : Gen.Mldsa.«fold23» (x : Int) = (fold23 x : Int) := by
  unfold Gen.Mldsa.«fold23» fold23
  omega

theorem gen_barrett39 (y : Nat) : Gen.Mldsa.«barrett39» (y : Int) = (barrett39 y : Int) := by
  unfold Gen.Mldsa.«barrett39» barrett39
  rw [show (y : Int) - (y : Int) * 65600 / 549755813888 * 8380417 =
      ((y - y * 65600 / 549755813888 * q : Nat) : Int) by unfold q; omega, gen_red_sub]

theorem gen_red46 (x : Nat) : Gen.Mldsa.«red46» (x : Int) = (red46 x : Int) := by
  unfold Gen.Mldsa.«red46» red46
  rw [gen_fold23, gen_barrett39]

theorem gen_red27 (x : Nat) : Gen.Mldsa.«red27» (x : Int) = (red27 x : Int) := by
  unfold Gen.Mldsa.«red27» red27
  rw [gen_fold23, gen_red_sub]

theorem gen_combine (f fp t u : Int) : Gen.Mldsa.«combine» f fp t u = combine f fp t u := by
  unfold Gen.Mldsa.«combine» combine Gen.Mldsa.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_butterfly (f fp z u : Nat) (hu : u ≤ 1) :
    Gen.Mldsa.«butterfly» f fp z u = butterfly f fp z u := by
  unfold Gen.Mldsa.«butterfly» butterfly
  rw [gen_combine]
  rcases (by omega : u = 0 ∨ u = 1) with rfl | rfl
  · simp only [show ((0 : Nat) : Int) > 0 ↔ False from by simp, if_false,
      show ((0 : Nat) : Int) < 1 from by decide, if_true, Int.zero_mul, Int.one_mul, Int.zero_add,
      Nat.lt_irrefl]
    rw [← Int.natCast_mul, gen_red46]
  · simp only [show ((1 : Nat) : Int) > 0 from by decide, if_true,
      show ¬ (((1 : Nat) : Int) < 1) from by decide, if_false, Int.zero_mul, Int.one_mul,
      Int.add_zero, show (1 : Nat) > 0 from by decide]
    rw [← Int.natCast_mul, gen_red46]

theorem gen_isum (f fp u : Int) : Gen.Mldsa.«isum» f fp u = isum f fp u := by
  unfold Gen.Mldsa.«isum» isum Gen.Mldsa.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_ipick (r zr u : Int) : Gen.Mldsa.«ipick» r zr u = ipick r zr u := by
  unfold Gen.Mldsa.«ipick» ipick ind
  simp only [decide_eq_true_eq]

theorem gen_ibutterfly (f fp z u : Nat) (hf : f < q) (hfp : fp < q) (hu : u ≤ 1) :
    Gen.Mldsa.«ibutterfly» f fp z u = ibutterfly f fp z u := by
  unfold Gen.Mldsa.«ibutterfly» ibutterfly
  simp only [gen_isum, gen_ipick]
  have h0 : 0 ≤ isum f fp u := by
    rcases (by omega : u = 0 ∨ u = 1) with rfl | rfl <;>
      · unfold isum redSubI ind q at *; simp; split <;> omega
  rw [show (z : Int) * isum f fp u = ((z * (isum f fp u).toNat : Nat) : Int) by
    rw [Int.natCast_mul, Int.toNat_of_nonneg h0], gen_red46]


/-! ### The cellwise functions -/

theorem gen_p2r_high (r : Nat) : Gen.Mldsa.«p2r_high» r = (p2rHigh r : Int) := by
  unfold Gen.Mldsa.«p2r_high» p2rHigh; omega

theorem gen_p2r_low (r : Nat) : Gen.Mldsa.«p2r_low» r = p2rLow r := by
  unfold Gen.Mldsa.«p2r_low» p2rLow; omega

theorem gen_quot_88 (r : Nat) : Gen.Mldsa.«quot_88» r = (quot88 r : Int) := by
  unfold Gen.Mldsa.«quot_88» quot88
  simp only
  split <;> split <;> omega

theorem gen_quot_32 (r : Nat) : Gen.Mldsa.«quot_32» r = (quot32 r : Int) := by
  unfold Gen.Mldsa.«quot_32» quot32
  simp only
  split <;> split <;> omega

theorem gen_high_88 (r : Nat) : Gen.Mldsa.«high_88» r = high88 r := by
  unfold Gen.Mldsa.«high_88» high88; rw [gen_quot_88]
  have e : ((quot88 r : Int) ≥ 44) = (quot88 r ≥ 44) := propext (by omega)
  simp only [e]
theorem gen_low_88 (r : Nat) : Gen.Mldsa.«low_88» r = low88 r := by
  unfold Gen.Mldsa.«low_88» low88; rw [gen_quot_88]
  have e : ((quot88 r : Int) ≥ 44) = (quot88 r ≥ 44) := propext (by omega)
  simp only [e]
theorem gen_high_32 (r : Nat) : Gen.Mldsa.«high_32» r = high32 r := by
  unfold Gen.Mldsa.«high_32» high32; rw [gen_quot_32]
  have e : ((quot32 r : Int) ≥ 16) = (quot32 r ≥ 16) := propext (by omega)
  simp only [e]
theorem gen_low_32 (r : Nat) : Gen.Mldsa.«low_32» r = low32 r := by
  unfold Gen.Mldsa.«low_32» low32; rw [gen_quot_32]
  have e : ((quot32 r : Int) ≥ 16) = (quot32 r ≥ 16) := propext (by omega)
  simp only [e]

theorem gen_makehint_88 (w c : Nat) : Gen.Mldsa.«makehint_88» w c = makehint88 w c := by
  unfold Gen.Mldsa.«makehint_88» makehint88
  rw [← Int.natCast_add, gen_red_sub, gen_high_88, gen_high_88]

theorem gen_makehint_32 (w c : Nat) : Gen.Mldsa.«makehint_32» w c = makehint32 w c := by
  unfold Gen.Mldsa.«makehint_32» makehint32
  rw [← Int.natCast_add, gen_red_sub, gen_high_32, gen_high_32]

theorem gen_usehint_88 (h r : Nat) : Gen.Mldsa.«usehint_88» h r = usehint88 h r := by
  unfold Gen.Mldsa.«usehint_88» usehint88
  rw [gen_high_88, gen_low_88]

theorem gen_usehint_32 (h r : Nat) : Gen.Mldsa.«usehint_32» h r = usehint32 h r := by
  unfold Gen.Mldsa.«usehint_32» usehint32
  rw [gen_high_32, gen_low_32]

theorem gen_centred (x : Nat) : Gen.Mldsa.«centred» x = centred x := by
  unfold Gen.Mldsa.«centred» centred q
  have e : ((x : Int) > 4190208) = (x > 4190208) := propext (by omega)
  simp only [e]
  rfl

/-! ### The theorems, of the source -/

/-- Decompose, HighBits, LowBits: kernels/mldsa.rho's `high_88`, `low_88`,
`high_32` and `low_32`, as rhoc reads them, are Algorithm 36's. -/
theorem source_decompose (r : Nat) (h : r < q) :
    Gen.Mldsa.«high_88» r = (decompose 190464 r).1 ∧ Gen.Mldsa.«low_88» r = (decompose 190464 r).2 ∧
    Gen.Mldsa.«high_32» r = (decompose 523776 r).1 ∧ Gen.Mldsa.«low_32» r = (decompose 523776 r).2 := by
  rw [gen_high_88, gen_low_88, gen_high_32, gen_low_32]
  exact ⟨(decompose88_eq r h).1, (decompose88_eq r h).2, (decompose32_eq r h).1, (decompose32_eq r h).2⟩

theorem source_power2round (r : Nat) (h : r < q) :
    Gen.Mldsa.«p2r_high» r = (power2round r).1 ∧ Gen.Mldsa.«p2r_low» r = (power2round r).2 := by
  rw [gen_p2r_high, gen_p2r_low]; exact p2r_eq r h

theorem source_makehint (w c : Nat) (hw : w < q) (hc : c < q) :
    Gen.Mldsa.«makehint_88» w c = (if makeHint 190464 ((q - c) % q) ((w + c) % q) then 1 else 0) ∧
    Gen.Mldsa.«makehint_32» w c = (if makeHint 523776 ((q - c) % q) ((w + c) % q) then 1 else 0) := by
  rw [gen_makehint_88, gen_makehint_32]
  exact ⟨makehint88_eq w c hw hc, makehint32_eq w c hw hc⟩

theorem source_usehint (h r : Nat) (hh : h ≤ 1) (hr : r < q) :
    Gen.Mldsa.«usehint_88» h r = useHint 190464 44 h r ∧
    Gen.Mldsa.«usehint_32» h r = useHint 523776 16 h r := by
  rw [gen_usehint_88, gen_usehint_32]
  exact ⟨usehint88_eq h r hh hr, usehint32_eq h r hh hr⟩

theorem source_centred (x : Nat) (hx : x < q) : Gen.Mldsa.«centred» x = (modpm x q).natAbs := by
  rw [gen_centred]; exact centred_eq x hx

/-- A forward layer with `butterfly` as rhoc reads it from mldsa.rho. -/
def srcLayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (Gen.Mldsa.«butterfly» (w.getD j 0) (w.getD (partner l j) 0) (zeta (zidx l j))
      ((if upper l j then 1 else 0 : Nat) : Int)).toNat

def srcNtt (w : List Nat) : List Nat :=
  srcLayer 7 (srcLayer 6 (srcLayer 5 (srcLayer 4
    (srcLayer 3 (srcLayer 2 (srcLayer 1 (srcLayer 0 w)))))))

theorem srcLayer_eq (l : Nat) (w : List Nat) : srcLayer l w = rhoLayer l w := by
  unfold srcLayer rhoLayer
  congr 1; funext j
  rw [gen_butterfly _ _ _ _ (by split <;> omega)]

/-- **The forward NTT of the source is Algorithm 41.** -/
theorem srcNtt_eq_alg41 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    srcNtt w = alg41 alg41Ops w := by
  unfold srcNtt; simp only [srcLayer_eq]
  exact rhoNtt_eq_alg41 w hl hw

/-- An inverse layer with `ibutterfly` as rhoc reads it. -/
def srcIlayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (Gen.Mldsa.«ibutterfly» (w.getD j 0) (w.getD (partner (7 - l) j) 0) (zeta (izidx l j))
      ((if upper (7 - l) j then 1 else 0 : Nat) : Int)).toNat

def srcIntt (w : List Nat) : List Nat :=
  (srcIlayer 7 (srcIlayer 6 (srcIlayer 5 (srcIlayer 4
    (srcIlayer 3 (srcIlayer 2 (srcIlayer 1 (srcIlayer 0 w)))))))).map
    fun (x : Nat) => (Gen.Mldsa.«red46» ((x : Int) * 8347681)).toNat

theorem srcIlayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) : srcIlayer l w = rhoIlayer l w := by
  unfold srcIlayer rhoIlayer
  congr 1; funext j
  rw [gen_ibutterfly _ _ _ _ (getD_lt w hw _) (getD_lt w hw _) (by split <;> omega)]

theorem rhoIlayer_reduced (l : Nat) (w : List Nat) (hw : Reduced w) : Reduced (rhoIlayer l w) := by
  rw [rhoIlayer_eq l w hw]; exact ikLayer_reduced l w

/-- **The inverse NTT of the source is Algorithm 42.** -/
theorem srcIntt_eq_alg42 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    srcIntt w = alg42 w := by
  rw [← rhoIntt_eq_alg42 w hl hw]
  have r0 := rhoIlayer_reduced 0 w hw
  have r1 := rhoIlayer_reduced 1 _ r0
  have r2 := rhoIlayer_reduced 2 _ r1
  have r3 := rhoIlayer_reduced 3 _ r2
  have r4 := rhoIlayer_reduced 4 _ r3
  have r5 := rhoIlayer_reduced 5 _ r4
  have r6 := rhoIlayer_reduced 6 _ r5
  unfold srcIntt rhoIntt
  rw [srcIlayer_eq 0 w hw, srcIlayer_eq 1 _ r0, srcIlayer_eq 2 _ r1, srcIlayer_eq 3 _ r2,
    srcIlayer_eq 4 _ r3, srcIlayer_eq 5 _ r4, srcIlayer_eq 6 _ r5, srcIlayer_eq 7 _ r6]
  apply List.map_congr_left
  intro x _
  rw [show (x : Int) * 8347681 = ((x * 8347681 : Nat) : Int) from (Int.natCast_mul x 8347681).symm,
    gen_red46, Int.toNat_natCast]

end Rhodium.Dsa
