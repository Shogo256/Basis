import Rhodium.Gen.Mlkem
import Rhodium.KemPoint

/-!
`Gen/Mlkem.lean` is what `rhoc --emit-lean` writes from kernels/mlkem.rho.
As `LinkDsa.lean` does for ML-DSA, each function is proved equal, on the
inputs the kernels give it, to the definition the proofs were made on, and
the theorems are stated again of the source.
-/

namespace Rhodium.Kem

open Rhodium.Dsa (partner upper zidx izidx)

theorem gen_red_sub (x : Nat) : Gen.Mlkem.«red_sub» (x : Int) = (redSub x : Int) := by
  unfold Gen.Mlkem.«red_sub» redSub q
  split <;> split <;> omega

theorem gen_fold16 (x : Nat) : Gen.Mlkem.«fold16» (x : Int) = (fold16 x : Int) := by
  unfold Gen.Mlkem.«fold16» fold16
  omega

theorem gen_barrett (y : Nat) : Gen.Mlkem.«barrett» (y : Int) = (barrett y : Int) := by
  unfold Gen.Mlkem.«barrett» barrett
  rw [show (y : Int) - (y : Int) * 5039 / 16777216 * 3329 = ((y - y * 5039 / 16777216 * 3329 : Nat) : Int)
    by omega, gen_red_sub]

theorem gen_red24 (x : Nat) : Gen.Mlkem.«red24» (x : Int) = (red24 x : Int) := by
  unfold Gen.Mlkem.«red24» red24
  rw [gen_fold16, gen_fold16, gen_barrett]

theorem gen_combine (f fp t u : Int) : Gen.Mlkem.«combine» f fp t u = combine f fp t u := by
  unfold Gen.Mlkem.«combine» combine Gen.Mlkem.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_butterfly (f fp z u : Nat) (hu : u ≤ 1) :
    Gen.Mlkem.«butterfly» f fp z u = butterfly f fp z u := by
  unfold Gen.Mlkem.«butterfly» butterfly
  rw [gen_combine]
  rcases (by omega : u = 0 ∨ u = 1) with rfl | rfl
  · simp only [show ((0 : Nat) : Int) > 0 ↔ False from by simp, if_false,
      show ((0 : Nat) : Int) < 1 from by decide, if_true, Int.zero_mul, Int.one_mul, Int.zero_add,
      Nat.lt_irrefl]
    rw [← Int.natCast_mul, gen_red24]
  · simp only [show ((1 : Nat) : Int) > 0 from by decide, if_true,
      show ¬ (((1 : Nat) : Int) < 1) from by decide, if_false, Int.zero_mul, Int.one_mul,
      Int.add_zero, show (1 : Nat) > 0 from by decide]
    rw [← Int.natCast_mul, gen_red24]

theorem gen_isum (f fp u : Int) : Gen.Mlkem.«isum» f fp u = isum f fp u := by
  unfold Gen.Mlkem.«isum» isum Gen.Mlkem.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_ipick (r zr u : Int) : Gen.Mlkem.«ipick» r zr u = ipick r zr u := by
  unfold Gen.Mlkem.«ipick» ipick ind
  simp only [decide_eq_true_eq]

theorem gen_ibutterfly (f fp z u : Nat) (hf : f < q) (hfp : fp < q) (hu : u ≤ 1) :
    Gen.Mlkem.«ibutterfly» f fp z u = ibutterfly f fp z u := by
  unfold Gen.Mlkem.«ibutterfly» ibutterfly
  simp only [gen_isum, gen_ipick]
  have h0 : 0 ≤ isum f fp u := by
    rcases (by omega : u = 0 ∨ u = 1) with rfl | rfl <;>
      · unfold isum redSubI ind q at *; simp; split <;> omega
  rw [show (z : Int) * isum f fp u = ((z * (isum f fp u).toNat : Nat) : Int) by
    rw [Int.natCast_mul, Int.toNat_of_nonneg h0], gen_red24]

theorem gen_bsum (ab gap abp apb od : Nat) :
    Gen.Mlkem.«bsum» ab gap abp apb od = (bsum ab gap abp apb od : Int) := by
  unfold Gen.Mlkem.«bsum» bsum
  rcases Nat.lt_or_ge od 1 with h | h
  · have e1 : ((od : Int) < 1) = True := propext ⟨fun _ => trivial, fun _ => by omega⟩
    have e2 : ((od : Int) > 0) = False := propext ⟨fun _ => by omega, False.elim⟩
    simp only [e1, e2, h, show ¬ od > 0 from by omega, if_true, if_false, Int.one_mul,
      Int.zero_mul, Int.add_zero, Nat.one_mul, Nat.zero_mul, Nat.add_zero]
    rw [← Int.natCast_add, gen_red_sub]
  · have e1 : ((od : Int) < 1) = False := propext ⟨fun _ => by omega, False.elim⟩
    have e2 : ((od : Int) > 0) = True := propext ⟨fun _ => trivial, fun _ => by omega⟩
    simp only [e1, e2, show ¬ od < 1 from by omega, show od > 0 from by omega, if_true, if_false,
      Int.one_mul, Int.zero_mul, Int.zero_add, Nat.one_mul, Nat.zero_mul, Nat.zero_add]
    rw [← Int.natCast_add, gen_red_sub]

theorem gen_bmul (a ap b bp od gm : Nat) :
    Gen.Mlkem.«bmul» a ap b bp od gm = (bmul a ap b bp od gm : Int) := by
  unfold Gen.Mlkem.«bmul» bmul
  simp only [← Int.natCast_mul, gen_red24, gen_bsum]

/-! ### The theorems, of the source -/

/-- The base-case product of the source is Algorithms 11 and 12. -/
theorem source_basemul (f g : List Nat) (hf : Reduced f) (hg : Reduced g) (j : Nat) (hj : j < 256) :
    Gen.Mlkem.«bmul» (f.getD j 0) (f.getD (j ^^^ 1) 0) (g.getD j 0) (g.getD (j ^^^ 1) 0)
      (j % 2 : Nat) (gamma (j / 2)) = (alg11 f g j : Int) := by
  rw [gen_bmul]
  exact congrArg _ (basemul_eq f g hf hg j hj)

def srcLayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (Gen.Mlkem.«butterfly» (w.getD j 0) (w.getD (partner l j) 0) (zeta (zidx l j))
      ((if upper l j then 1 else 0 : Nat) : Int)).toNat

def srcNtt (w : List Nat) : List Nat :=
  srcLayer 6 (srcLayer 5 (srcLayer 4 (srcLayer 3 (srcLayer 2 (srcLayer 1 (srcLayer 0 w))))))

theorem srcLayer_eq (l : Nat) (w : List Nat) : srcLayer l w = rhoLayer l w := by
  unfold srcLayer rhoLayer
  congr 1; funext j
  rw [gen_butterfly _ _ _ _ (by split <;> omega)]

/-- **The forward NTT of the source is Algorithm 9.** -/
theorem srcNtt_eq_alg9 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    srcNtt w = alg9 w := by
  unfold srcNtt; simp only [srcLayer_eq]
  exact rhoNtt_eq_alg9 w hl hw

def srcIlayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (Gen.Mlkem.«ibutterfly» (w.getD j 0) (w.getD (partner (6 - l) j) 0) (zeta (izidx (l + 1) j))
      ((if upper (6 - l) j then 1 else 0 : Nat) : Int)).toNat

def srcIntt (w : List Nat) : List Nat :=
  (srcIlayer 6 (srcIlayer 5 (srcIlayer 4 (srcIlayer 3
    (srcIlayer 2 (srcIlayer 1 (srcIlayer 0 w))))))).map
    fun (x : Nat) => (Gen.Mlkem.«red24» ((x : Int) * 3303)).toNat

theorem srcIlayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) : srcIlayer l w = rhoIlayer l w := by
  unfold srcIlayer rhoIlayer
  congr 1; funext j
  rw [gen_ibutterfly _ _ _ _ (getD_lt w hw _) (getD_lt w hw _) (by split <;> omega)]

theorem rhoIlayer_reduced (l : Nat) (w : List Nat) (hw : Reduced w) : Reduced (rhoIlayer l w) := by
  rw [rhoIlayer_eq l w hw]; exact ikLayer_reduced (l + 1) w

/-- **The inverse NTT of the source is Algorithm 10.** -/
theorem srcIntt_eq_alg10 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    srcIntt w = alg10 w := by
  rw [← rhoIntt_eq_alg10 w hl hw]
  have r0 := rhoIlayer_reduced 0 w hw
  have r1 := rhoIlayer_reduced 1 _ r0
  have r2 := rhoIlayer_reduced 2 _ r1
  have r3 := rhoIlayer_reduced 3 _ r2
  have r4 := rhoIlayer_reduced 4 _ r3
  have r5 := rhoIlayer_reduced 5 _ r4
  unfold srcIntt rhoIntt
  rw [srcIlayer_eq 0 w hw, srcIlayer_eq 1 _ r0, srcIlayer_eq 2 _ r1, srcIlayer_eq 3 _ r2,
    srcIlayer_eq 4 _ r3, srcIlayer_eq 5 _ r4, srcIlayer_eq 6 _ r5]
  apply List.map_congr_left
  intro x _
  rw [show (x : Int) * 3303 = ((x * 3303 : Nat) : Int) from (Int.natCast_mul x 3303).symm,
    gen_red24, Int.toNat_natCast]

end Rhodium.Kem
