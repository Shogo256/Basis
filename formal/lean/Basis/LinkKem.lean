import Basis.Gen.Mlkem
import Basis.KemPoint

/-!
`Gen/Mlkem.lean` is what `rhoc --emit-lean` writes from kernels/mlkem.rho:
each function it holds is proved equal, on the inputs the kernels give it,
to the definition the proofs were made on. `red24` multiplies by 1/q, which
the whole-number subset does not hold, so it is not emitted, nor are the
butterflies and the base-case product that call it; their proofs are of
the transcriptions in `KemArith.lean` and `KemPoint.lean`, red24 by its
meaning, checked on every input (see `KemArith.red24`).
-/

namespace Basis.Kem

open Basis.Dsa (partner upper zidx izidx)

theorem gen_red_sub (x : Nat) : Gen.Mlkem.«red_sub» (x : Int) = (redSub x : Int) := by
  unfold Gen.Mlkem.«red_sub» redSub q
  split <;> split <;> omega

theorem gen_red24_int (x : Nat) : Gen.Mlkem.«red24_int» (x : Int) = (red24Int x : Int) := by
  unfold Gen.Mlkem.«red24_int» red24Int
  rw [show (x : Int) - (x : Int) * 20642678 / 68719476736 * 3329 =
      ((x - x * 20642678 / 68719476736 * 3329 : Nat) : Int) by omega, gen_red_sub]

/-- The circuits' red24, as rhoc reads it from mlkem.rho, is X mod q on
every input under 2^24: what the kernels' red24 computes. -/
theorem source_red24_int (x : Nat) (h : x < 2 ^ 24) : Gen.Mlkem.«red24_int» (x : Int) = (x % q : Nat) := by
  rw [gen_red24_int, red24Int_eq_red24 x h]; rfl

theorem gen_combine (f fp t u : Int) : Gen.Mlkem.«combine» f fp t u = combine f fp t u := by
  unfold Gen.Mlkem.«combine» combine Gen.Mlkem.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_isum (f fp u : Int) : Gen.Mlkem.«isum» f fp u = isum f fp u := by
  unfold Gen.Mlkem.«isum» isum Gen.Mlkem.«red_sub» redSubI ind q
  simp only [decide_eq_true_eq]
  rfl

theorem gen_ipick (r zr u : Int) : Gen.Mlkem.«ipick» r zr u = ipick r zr u := by
  unfold Gen.Mlkem.«ipick» ipick ind
  simp only [decide_eq_true_eq]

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

end Basis.Kem
