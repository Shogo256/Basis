import Rhodium.Intt
import Rhodium.KemArith

/-!
ML-KEM's NTT and inverse NTT as the kernels compute them are FIPS 203's
Algorithms 9 and 10, for every polynomial with coefficients in [0, q).

The structure is ML-DSA's: ML-KEM's seven forward layers (len 128 down to
2) are ML-DSA's layers 0 to 6, partners, halves and ζ's indices alike, and
its inverse layer l (len 2^(l+1)) is ML-DSA's inverse layer l + 1, its
starting index too (`tables.py`, `dsa_kernels.py`). So `kLayer_eq_sLayer`
and `ikLayer_eq_isLayer` carry over, and what is ML-KEM's own is the
arithmetic (`KemArith.lean`) and the ζ: 17^BitRev7(i) mod 3329.
-/

namespace Rhodium.Kem

open Rhodium.Dsa (Ops kLayer sLayer ikLayer isLayer blocks iblocks upper partner zidx izidx
  kLayer_eq_sLayer ikLayer_eq_isLayer length_sLayer length_isLayer blocks_eq sLayer_eq
  iblocks_eq isLayer_eq toNat_emod_lt)

def bitrev7 (i : Nat) : Nat :=
  (List.range 7).foldl (fun r k => r + ((i / 2 ^ k) % 2) * 2 ^ (6 - k)) 0

/-- `zetas[i]` = 17^BitRev7(i) mod q. -/
def zeta (i : Nat) : Nat := 17 ^ bitrev7 i % q

def Reduced (w : List Nat) : Prop := ∀ x ∈ w, x < q

theorem zeta_lt (m : Nat) : zeta m < q := Nat.mod_lt _ (by unfold q; omega)

theorem getD_lt (w : List Nat) (hw : Reduced w) (i : Nat) : w.getD i 0 < q := by
  rw [List.getD_eq_getElem?_getD]
  cases h : w[i]? with
  | none => simp; unfold q; omega
  | some x => simp; exact hw x (List.mem_of_getElem? h)

theorem toNat_emod_lt' (d : Int) : (d % q).toNat < q := by
  have h0 := Int.emod_nonneg d (by unfold q; omega : (q : Int) ≠ 0)
  have h1 := Int.emod_lt_of_pos d (by unfold q; omega : (0 : Int) < q)
  omega

/-! ### The forward NTT: Algorithm 9 -/

/-- Algorithm 9's halves in Z_q: f[j] + ζ·f[j+len] and f[j] - ζ·f[j+len]. -/
def alg9Ops : Ops Nat :=
  ⟨fun a b m => (a + zeta m * b) % q, fun a b m => (((a : Int) - zeta m * b) % q).toNat⟩

/-- Algorithm 9: i from 1, len from 128 down to 2; ζ = zetas[i], then i + 1
(`blocks` raises m before each block, so it starts at 0). -/
def alg9 (w : List Nat) : List Nat :=
  ([128, 64, 32, 16, 8, 4, 2].foldl (fun s len => blocks alg9Ops len (256 / (2 * len)) s) (0, w)).2

/-- A layer as the kernels compute it: `butterfly` of mlkem.rho at every cell. -/
def rhoLayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (butterfly (w.getD j 0) (w.getD (partner l j) 0) (zeta (zidx l j))
      (if upper l j then 1 else 0)).toNat

/-- The kernels' forward NTT: seven layers. -/
def rhoNtt (w : List Nat) : List Nat :=
  rhoLayer 6 (rhoLayer 5 (rhoLayer 4 (rhoLayer 3 (rhoLayer 2 (rhoLayer 1 (rhoLayer 0 w))))))

theorem rhoLayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) :
    rhoLayer l w = kLayer alg9Ops l w := by
  unfold rhoLayer kLayer
  congr 1; funext j
  have ha := getD_lt w hw j
  have hb := getD_lt w hw (partner l j)
  have hz := zeta_lt (zidx l j)
  by_cases h : upper l j
  · simp only [h, ↓reduceIte]
    rw [butterfly_upper _ _ _ ha hb hz]
    simp [alg9Ops, Int.natCast_mul]
  · simp only [h, ↓reduceIte, Bool.false_eq_true]
    rw [butterfly_lower _ _ _ ha hb hz]
    exact Int.toNat_natCast _

theorem kLayer_reduced (l : Nat) (w : List Nat) : Reduced (kLayer alg9Ops l w) := by
  intro x hx
  simp only [kLayer, List.mem_map, List.mem_range] at hx
  obtain ⟨j, _, rfl⟩ := hx
  split
  · exact toNat_emod_lt' _
  · exact Nat.mod_lt _ (by unfold q; omega)

theorem alg9_layers (w : List Nat) :
    alg9 w = sLayer alg9Ops 6 (sLayer alg9Ops 5 (sLayer alg9Ops 4 (sLayer alg9Ops 3
      (sLayer alg9Ops 2 (sLayer alg9Ops 1 (sLayer alg9Ops 0 w)))))) := by
  simp only [alg9, List.foldl_cons, List.foldl_nil, blocks_eq, sLayer_eq]
  all_goals rfl

/-- **The kernels' forward NTT is Algorithm 9.** -/
theorem rhoNtt_eq_alg9 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    rhoNtt w = alg9 w := by
  rw [alg9_layers]
  unfold rhoNtt
  rw [rhoLayer_eq 0 w hw, rhoLayer_eq 1 _ (kLayer_reduced 0 w),
    rhoLayer_eq 2 _ (kLayer_reduced 1 _), rhoLayer_eq 3 _ (kLayer_reduced 2 _),
    rhoLayer_eq 4 _ (kLayer_reduced 3 _), rhoLayer_eq 5 _ (kLayer_reduced 4 _),
    rhoLayer_eq 6 _ (kLayer_reduced 5 _)]
  have e := fun l (hl : l < 8) v (hv : v.length = 256) => kLayer_eq_sLayer alg9Ops l hl v hv
  have n := fun l (hl : l < 8) v (hv : v.length = 256) => length_sLayer alg9Ops l hl v hv
  have h0 := n 0 (by decide) w hl
  have h1 := n 1 (by decide) _ h0
  have h2 := n 2 (by decide) _ h1
  have h3 := n 3 (by decide) _ h2
  have h4 := n 4 (by decide) _ h3
  have h5 := n 5 (by decide) _ h4
  rw [e 0 (by decide) w hl, e 1 (by decide) _ h0, e 2 (by decide) _ h1, e 3 (by decide) _ h2,
    e 4 (by decide) _ h3, e 5 (by decide) _ h4, e 6 (by decide) _ h5]

/-! ### The inverse NTT: Algorithm 10 -/

/-- Algorithm 10's halves in Z_q: with t = f[j], f[j] = t + f[j+len] and
f[j+len] = ζ·(f[j+len] - t). -/
def alg10Ops : Ops Nat :=
  ⟨fun a b _ => (a + b) % q, fun a b m => ((zeta m : Int) * ((b : Int) - a) % q).toNat⟩

/-- Algorithm 10: i from 127, len from 2 up to 128; ζ = zetas[i], then i - 1
(`iblocks` lowers m before each block, so it starts at 128); then
f[j] = f[j]·3303, 3303 = 128^-1 mod q. -/
def alg10 (w : List Nat) : List Nat :=
  (([2, 4, 8, 16, 32, 64, 128].foldl (fun s len => iblocks alg10Ops len (256 / (2 * len)) s)
    (128, w)).2).map fun x => x * 3303 % q

/-- An inverse layer as the kernels compute it: `ibutterfly` of mlkem.rho,
partners and halves of forward layer 6 - l, ζ from IZETA. -/
def rhoIlayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (ibutterfly (w.getD j 0) (w.getD (partner (6 - l) j) 0) (zeta (izidx (l + 1) j))
      (if upper (6 - l) j then 1 else 0)).toNat

/-- The kernels' inverse NTT: seven layers, then `red24 (G7 × 3303)`. -/
def rhoIntt (w : List Nat) : List Nat :=
  (rhoIlayer 6 (rhoIlayer 5 (rhoIlayer 4 (rhoIlayer 3
    (rhoIlayer 2 (rhoIlayer 1 (rhoIlayer 0 w))))))).map fun x => red24 (x * 3303)

theorem rhoIlayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) :
    rhoIlayer l w = ikLayer alg10Ops (l + 1) w := by
  have e : 7 - (l + 1) = 6 - l := by omega
  unfold rhoIlayer ikLayer
  rw [e]
  congr 1; funext j
  have ha := getD_lt w hw j
  have hb := getD_lt w hw (partner (6 - l) j)
  have hz := zeta_lt (izidx (l + 1) j)
  by_cases h : upper (6 - l) j
  · simp only [h, ↓reduceIte]
    rw [ibutterfly_upper _ _ _ ha hb hz]
    rfl
  · simp only [h, ↓reduceIte, Bool.false_eq_true]
    rw [ibutterfly_lower _ _ _ ha hb]
    exact Int.toNat_natCast _

theorem ikLayer_reduced (l : Nat) (w : List Nat) : Reduced (ikLayer alg10Ops l w) := by
  intro x hx
  simp only [ikLayer, List.mem_map, List.mem_range] at hx
  obtain ⟨j, _, rfl⟩ := hx
  split
  · exact toNat_emod_lt' _
  · exact Nat.mod_lt _ (by unfold q; omega)

theorem alg10_loops (w : List Nat) :
    ([2, 4, 8, 16, 32, 64, 128].foldl (fun s len => iblocks alg10Ops len (256 / (2 * len)) s)
      (128, w)).2 = isLayer alg10Ops 7 (isLayer alg10Ops 6 (isLayer alg10Ops 5
        (isLayer alg10Ops 4 (isLayer alg10Ops 3 (isLayer alg10Ops 2 (isLayer alg10Ops 1 w)))))) := by
  simp only [List.foldl_cons, List.foldl_nil, iblocks_eq, isLayer_eq]
  all_goals rfl

/-- **The kernels' inverse NTT is Algorithm 10.** -/
theorem rhoIntt_eq_alg10 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    rhoIntt w = alg10 w := by
  have hs : rhoIlayer 6 (rhoIlayer 5 (rhoIlayer 4 (rhoIlayer 3
      (rhoIlayer 2 (rhoIlayer 1 (rhoIlayer 0 w)))))) =
      ikLayer alg10Ops 7 (ikLayer alg10Ops 6 (ikLayer alg10Ops 5 (ikLayer alg10Ops 4
        (ikLayer alg10Ops 3 (ikLayer alg10Ops 2 (ikLayer alg10Ops 1 w)))))) := by
    rw [rhoIlayer_eq 0 w hw, rhoIlayer_eq 1 _ (ikLayer_reduced 1 w),
      rhoIlayer_eq 2 _ (ikLayer_reduced 2 _), rhoIlayer_eq 3 _ (ikLayer_reduced 3 _),
      rhoIlayer_eq 4 _ (ikLayer_reduced 4 _), rhoIlayer_eq 5 _ (ikLayer_reduced 5 _),
      rhoIlayer_eq 6 _ (ikLayer_reduced 6 _)]
  have hr : Reduced (ikLayer alg10Ops 7 (ikLayer alg10Ops 6 (ikLayer alg10Ops 5
      (ikLayer alg10Ops 4 (ikLayer alg10Ops 3 (ikLayer alg10Ops 2 (ikLayer alg10Ops 1 w))))))) :=
    ikLayer_reduced 7 _
  have e := fun l (hl : l < 8) v (hv : v.length = 256) => ikLayer_eq_isLayer alg10Ops l hl v hv
  have n := fun l (hl : l < 8) v (hv : v.length = 256) => length_isLayer alg10Ops l hl v hv
  have h1 := n 1 (by decide) w hl
  have h2 := n 2 (by decide) _ h1
  have h3 := n 3 (by decide) _ h2
  have h4 := n 4 (by decide) _ h3
  have h5 := n 5 (by decide) _ h4
  have h6 := n 6 (by decide) _ h5
  unfold rhoIntt alg10
  rw [hs, alg10_loops]
  rw [e 1 (by decide) w hl, e 2 (by decide) _ h1, e 3 (by decide) _ h2, e 4 (by decide) _ h3,
    e 5 (by decide) _ h4, e 6 (by decide) _ h5, e 7 (by decide) _ h6] at hr ⊢
  apply List.map_congr_left
  intro x hx
  exact red24_mod _ (scale_lt x (hr x hx))

end Rhodium.Kem
