import Rhodium.NttLayers

/-!
ML-DSA's forward NTT as the kernels compute it is FIPS 204's Algorithm 41,
for every input polynomial with coefficients in [0, q).

The kernels run a layer as one sweep over the 256 cells: each cell finds
its partner, its half and its ζ in three public rows (PARTNER, UPPER, ZETA,
built by `build_tables` in rhodium/dsa_kernels.py) and computes `butterfly`
of kernels/mldsa.rho (`Red46.lean`). Algorithm 41 instead runs nested loops
over blocks, updating the array in place. The proof:

1. A layer of either kind is written once over any type of values, given
   the butterfly's two halves (`Ops`). Run on symbols (`Term`), the two
   kinds give the same 256 terms at every one of the eight layers, by
   computation in the kernel (`decide +kernel`, about a minute).
2. Both commute with evaluating the symbols (`kLayer_map`, `blocks_map`),
   so they agree on any values: the in-place updates of the loops never
   read a cell a block has already written, which step 1 checked.
3. With the halves of Algorithm 41 mod q, `butterfly` computes them for
   coefficients and ζ under q (`butterfly_lower`, `butterfly_upper`), and
   its results are under q again, so the eight layers compose.

    lake build
-/

namespace Rhodium.Dsa

variable {α : Type} [Inhabited α]

/-! ### 2. ... and so on any values -/

def Term.eval (o : Ops α) (w : List α) : Term → α
  | .var j => w.getD j default
  | .fwd a b m => o.fwd (a.eval o w) (b.eval o w) m
  | .bwd a b m => o.bwd (a.eval o w) (b.eval o w) m

theorem getD_map' (f : Term → α) (hd : f default = default) (ts : List Term) (i : Nat) :
    (ts.map f).getD i default = f (ts.getD i default) := by
  simp only [List.getD_eq_getElem?_getD, List.getElem?_map]
  cases ts[i]? <;> simp [hd]

section Natural

variable (f : Term → α) (o : Ops α)
  (hd : f default = default)
  (hf : ∀ a b m, f (Term.fwd a b m) = o.fwd (f a) (f b) m)
  (hb : ∀ a b m, f (Term.bwd a b m) = o.bwd (f a) (f b) m)
include hd hf hb

theorem kLayer_map (l : Nat) (ts : List Term) :
    kLayer o l (ts.map f) = (kLayer symb l ts).map f := by
  simp only [kLayer, List.map_map]
  congr 1; funext j
  simp only [Function.comp, getD_map' f hd]
  split <;> simp [symb, hf, hb]

theorem butterflies_map (s len m : Nat) :
    ∀ c ts, butterflies o s len m c (ts.map f) = (butterflies symb s len m c ts).map f := by
  intro c; induction c with
  | zero => intro ts; rfl
  | succ c ih =>
    intro ts
    simp only [butterflies, getD_map' f hd]
    rw [← ih]
    simp [List.map_set, symb, hf, hb]

theorem blocks_map (len : Nat) :
    ∀ c m ts, blocks o len c (m, ts.map f) = ((blocks symb len c (m, ts)).1,
      (blocks symb len c (m, ts)).2.map f) := by
  intro c; induction c with
  | zero => intro m ts; rfl
  | succ c ih =>
    intro m ts
    simp only [blocks]
    rw [butterflies_map f o hd hf hb, ih]

end Natural

theorem blocks_fst (o : Ops α) (len : Nat) : ∀ c m w, (blocks o len c (m, w)).1 = m + c := by
  intro c; induction c with
  | zero => intro m w; rfl
  | succ c ih => intro m w; simp only [blocks]; rw [ih]; omega

theorem eval_vars (o : Ops α) (w : List α) (hw : w.length = 256) :
    vars.map (Term.eval o w) = w := by
  apply List.ext_getElem
  · simp [vars, hw]
  · intro i h1 h2
    simp [vars, Term.eval, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2]

theorem eval_default (o : Ops α) (w : List α) (hw : w.length = 256) :
    Term.eval o w default = default := by
  show w.getD 256 default = default
  simp [List.getD_eq_getElem?_getD, hw]

/-- Every layer of the kernels is the same layer of Algorithm 41, on any
256 values. -/
theorem kLayer_eq_sLayer (o : Ops α) (l : Nat) (hl : l < 8) (w : List α)
    (hw : w.length = 256) : kLayer o l w = sLayer o l w := by
  have hd := eval_default o w hw
  have hf : ∀ a b m, Term.eval o w (Term.fwd a b m) = o.fwd (a.eval o w) (b.eval o w) m :=
    fun _ _ _ => rfl
  have hb : ∀ a b m, Term.eval o w (Term.bwd a b m) = o.bwd (a.eval o w) (b.eval o w) m :=
    fun _ _ _ => rfl
  conv => lhs; rw [← eval_vars o w hw]
  conv => rhs; rw [← eval_vars o w hw]
  rw [kLayer_map _ o hd hf hb, layers_symbolic l hl]
  simp only [sLayer]
  rw [blocks_map _ o hd hf hb]

theorem length_kLayer (o : Ops α) (l : Nat) (w : List α) : (kLayer o l w).length = 256 := by
  simp [kLayer]


theorem length_sLayer (o : Ops α) (l : Nat) (hl : l < 8) (w : List α) (hw : w.length = 256) :
    (sLayer o l w).length = 256 := by
  rw [← kLayer_eq_sLayer o l hl w hw]; exact length_kLayer o l w

/-- A block run's array, apart from its m. Not unfolded by the proofs below,
which would otherwise expand the loops. -/
@[irreducible] def blocksArr (o : Ops α) (len c m : Nat) (w : List α) : List α :=
  (blocks o len c (m, w)).2

theorem blocks_eq (o : Ops α) (len c m : Nat) (w : List α) :
    blocks o len c (m, w) = (m + c, blocksArr o len c m w) := by
  unfold blocksArr; exact Prod.ext (blocks_fst o len c m w) rfl

theorem sLayer_eq (o : Ops α) (l : Nat) (w : List α) :
    sLayer o l w = blocksArr o (lenOf l) (256 / (2 * lenOf l)) (2 ^ l - 1) w := by
  unfold sLayer; rw [blocks_eq]

/-- Algorithm 41 runs layer l from m = 2^l - 1, as `sLayer` takes it. -/
theorem alg41_layers (o : Ops α) (w : List α) :
    alg41 o w = sLayer o 7 (sLayer o 6 (sLayer o 5 (sLayer o 4
      (sLayer o 3 (sLayer o 2 (sLayer o 1 (sLayer o 0 w))))))) := by
  simp only [alg41, List.foldl_cons, List.foldl_nil, blocks_eq, sLayer_eq]
  rfl

theorem kernelNtt_layers (o : Ops α) (w : List α) :
    kernelNtt o w = kLayer o 7 (kLayer o 6 (kLayer o 5 (kLayer o 4
      (kLayer o 3 (kLayer o 2 (kLayer o 1 (kLayer o 0 w))))))) := rfl

/-- The kernels' NTT is Algorithm 41 on any 256 values, whatever the
halves of the butterfly are. -/
theorem kernelNtt_eq_alg41 (o : Ops α) (w : List α) (hw : w.length = 256) :
    kernelNtt o w = alg41 o w := by
  rw [kernelNtt_layers, alg41_layers]
  have e := fun l (hl : l < 8) v (hv : v.length = 256) => kLayer_eq_sLayer o l hl v hv
  have n := fun l (hl : l < 8) v (hv : v.length = 256) => length_sLayer o l hl v hv
  have h0 := n 0 (by decide) w hw
  have h1 := n 1 (by decide) _ h0
  have h2 := n 2 (by decide) _ h1
  have h3 := n 3 (by decide) _ h2
  have h4 := n 4 (by decide) _ h3
  have h5 := n 5 (by decide) _ h4
  have h6 := n 6 (by decide) _ h5
  rw [e 0 (by decide) w hw, e 1 (by decide) _ h0, e 2 (by decide) _ h1, e 3 (by decide) _ h2,
    e 4 (by decide) _ h3, e 5 (by decide) _ h4, e 6 (by decide) _ h5, e 7 (by decide) _ h6]

/-! ### 3. The arithmetic: the kernels' butterfly is Algorithm 41's mod q -/

/-- Algorithm 41's halves in Z_q, held in [0, q): w[j] + ζ·w[j+len] and
w[j] - ζ·w[j+len]. -/
def alg41Ops : Ops Nat :=
  ⟨fun a b m => (a + zeta m * b) % q, fun a b m => (((a : Int) - zeta m * b) % q).toNat⟩

/-- A layer as the kernels compute it: `butterfly` of mldsa.rho at every
cell, its partner and ζ read from the tables, U = 1 in the upper half. -/
def rhoLayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (butterfly (w.getD j 0) (w.getD (partner l j) 0) (zeta (zidx l j))
      (if upper l j then 1 else 0)).toNat

/-- The kernels' forward NTT: eight layers. -/
def rhoNtt (w : List Nat) : List Nat :=
  rhoLayer 7 (rhoLayer 6 (rhoLayer 5 (rhoLayer 4
    (rhoLayer 3 (rhoLayer 2 (rhoLayer 1 (rhoLayer 0 w)))))))

def Reduced (w : List Nat) : Prop := ∀ x ∈ w, x < q

theorem zeta_lt (m : Nat) : zeta m < q := Nat.mod_lt _ (by unfold q; omega)

theorem getD_lt (w : List Nat) (hw : Reduced w) (i : Nat) : w.getD i 0 < q := by
  rw [List.getD_eq_getElem?_getD]
  cases h : w[i]? with
  | none => simp; unfold q; omega
  | some x => simp; exact hw x (List.mem_of_getElem? h)

theorem rhoLayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) :
    rhoLayer l w = kLayer alg41Ops l w := by
  unfold rhoLayer kLayer
  congr 1; funext j
  have ha := getD_lt w hw j
  have hb := getD_lt w hw (partner l j)
  have hz := zeta_lt (zidx l j)
  by_cases h : upper l j
  · simp only [h, ↓reduceIte]
    rw [butterfly_upper _ _ _ ha hb hz]
    simp [alg41Ops, Int.natCast_mul]
  · simp only [h, ↓reduceIte, Bool.false_eq_true]
    rw [butterfly_lower _ _ _ ha hb hz]
    exact Int.toNat_natCast _

theorem toNat_emod_lt (d : Int) : (d % q).toNat < q := by
  have h0 := Int.emod_nonneg d (by unfold q; omega : (q : Int) ≠ 0)
  have h1 := Int.emod_lt_of_pos d (by unfold q; omega : (0 : Int) < q)
  omega

theorem kLayer_reduced (l : Nat) (w : List Nat) : Reduced (kLayer alg41Ops l w) := by
  intro x hx
  simp only [kLayer, List.mem_map, List.mem_range] at hx
  obtain ⟨j, _, rfl⟩ := hx
  split
  · exact toNat_emod_lt _
  · exact Nat.mod_lt _ (by unfold q; omega)

/-- **The kernels' forward NTT is Algorithm 41**: for every polynomial with
coefficients in [0, q), the eight table-driven layers of `butterfly`
(with red46) give what FIPS 204's loops give in Z_q. -/
theorem rhoNtt_eq_alg41 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    rhoNtt w = alg41 alg41Ops w := by
  rw [← kernelNtt_eq_alg41 alg41Ops w hl, kernelNtt_layers]
  unfold rhoNtt
  rw [rhoLayer_eq 0 w hw]
  rw [rhoLayer_eq 1 _ (kLayer_reduced 0 w)]
  rw [rhoLayer_eq 2 _ (kLayer_reduced 1 _)]
  rw [rhoLayer_eq 3 _ (kLayer_reduced 2 _)]
  rw [rhoLayer_eq 4 _ (kLayer_reduced 3 _)]
  rw [rhoLayer_eq 5 _ (kLayer_reduced 4 _)]
  rw [rhoLayer_eq 6 _ (kLayer_reduced 5 _)]
  rw [rhoLayer_eq 7 _ (kLayer_reduced 6 _)]

end Rhodium.Dsa
