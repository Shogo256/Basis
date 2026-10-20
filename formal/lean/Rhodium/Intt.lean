import Rhodium.Ntt

/-!
ML-DSA's inverse NTT as the kernels compute it is FIPS 204's Algorithm 42,
for every input with coefficients in [0, q): eight table-driven layers of
`ibutterfly` and the scaling by 256^-1 = 8347681 (mod q), reduced by red46.
The proof runs as `Ntt.lean`'s does, on `ilayers_symbolic`.
-/

namespace Rhodium.Dsa

variable {α : Type} [Inhabited α]

/-! ### The structure, on any values -/

theorem ikLayer_map (f : Term → α) (o : Ops α) (hd : f default = default)
    (hf : ∀ a b m, f (Term.fwd a b m) = o.fwd (f a) (f b) m)
    (hb : ∀ a b m, f (Term.bwd a b m) = o.bwd (f a) (f b) m) (l : Nat) (ts : List Term) :
    ikLayer o l (ts.map f) = (ikLayer symb l ts).map f := by
  simp only [ikLayer, List.map_map]
  congr 1; funext j
  simp only [Function.comp, getD_map' f hd]
  split <;> simp [symb, hf, hb]

theorem iblocks_map (f : Term → α) (o : Ops α) (hd : f default = default)
    (hf : ∀ a b m, f (Term.fwd a b m) = o.fwd (f a) (f b) m)
    (hb : ∀ a b m, f (Term.bwd a b m) = o.bwd (f a) (f b) m) (len : Nat) :
    ∀ c m ts, iblocks o len c (m, ts.map f) = ((iblocks symb len c (m, ts)).1,
      (iblocks symb len c (m, ts)).2.map f) := by
  intro c; induction c with
  | zero => intro m ts; rfl
  | succ c ih =>
    intro m ts
    simp only [iblocks]
    rw [butterflies_map f o hd hf hb, ih]

theorem iblocks_fst (o : Ops α) (len : Nat) : ∀ c m w, (iblocks o len c (m, w)).1 = m - c := by
  intro c; induction c with
  | zero => intro m w; rfl
  | succ c ih => intro m w; simp only [iblocks]; rw [ih]; omega

theorem ikLayer_eq_isLayer (o : Ops α) (l : Nat) (hl : l < 8) (w : List α)
    (hw : w.length = 256) : ikLayer o l w = isLayer o l w := by
  have hd := eval_default o w hw
  have hf : ∀ a b m, Term.eval o w (Term.fwd a b m) = o.fwd (a.eval o w) (b.eval o w) m :=
    fun _ _ _ => rfl
  have hb : ∀ a b m, Term.eval o w (Term.bwd a b m) = o.bwd (a.eval o w) (b.eval o w) m :=
    fun _ _ _ => rfl
  conv => lhs; rw [← eval_vars o w hw]
  conv => rhs; rw [← eval_vars o w hw]
  rw [ikLayer_map _ o hd hf hb, ilayers_symbolic l hl]
  simp only [isLayer]
  rw [iblocks_map _ o hd hf hb]

theorem length_ikLayer (o : Ops α) (l : Nat) (w : List α) : (ikLayer o l w).length = 256 := by
  simp [ikLayer]

theorem length_isLayer (o : Ops α) (l : Nat) (hl : l < 8) (w : List α) (hw : w.length = 256) :
    (isLayer o l w).length = 256 := by
  rw [← ikLayer_eq_isLayer o l hl w hw]; exact length_ikLayer o l w

@[irreducible] def iblocksArr (o : Ops α) (len c m : Nat) (w : List α) : List α :=
  (iblocks o len c (m, w)).2

theorem iblocks_eq (o : Ops α) (len c m : Nat) (w : List α) :
    iblocks o len c (m, w) = (m - c, iblocksArr o len c m w) := by
  unfold iblocksArr; exact Prod.ext (iblocks_fst o len c m w) rfl

theorem isLayer_eq (o : Ops α) (l : Nat) (w : List α) :
    isLayer o l w = iblocksArr o (2 ^ l) (256 / (2 * 2 ^ l)) (256 / 2 ^ l) w := by
  unfold isLayer; rw [iblocks_eq]

theorem alg42Loops_layers (o : Ops α) (w : List α) :
    alg42Loops o w = isLayer o 7 (isLayer o 6 (isLayer o 5 (isLayer o 4
      (isLayer o 3 (isLayer o 2 (isLayer o 1 (isLayer o 0 w))))))) := by
  simp only [alg42Loops, List.foldl_cons, List.foldl_nil, iblocks_eq, isLayer_eq]

theorem kernelIlayers_eq_alg42Loops (o : Ops α) (w : List α) (hw : w.length = 256) :
    kernelIlayers o w = alg42Loops o w := by
  rw [alg42Loops_layers]
  unfold kernelIlayers
  have e := fun l (hl : l < 8) v (hv : v.length = 256) => ikLayer_eq_isLayer o l hl v hv
  have n := fun l (hl : l < 8) v (hv : v.length = 256) => length_isLayer o l hl v hv
  have h0 := n 0 (by decide) w hw
  have h1 := n 1 (by decide) _ h0
  have h2 := n 2 (by decide) _ h1
  have h3 := n 3 (by decide) _ h2
  have h4 := n 4 (by decide) _ h3
  have h5 := n 5 (by decide) _ h4
  have h6 := n 6 (by decide) _ h5
  rw [e 0 (by decide) w hw, e 1 (by decide) _ h0, e 2 (by decide) _ h1, e 3 (by decide) _ h2,
    e 4 (by decide) _ h3, e 5 (by decide) _ h4, e 6 (by decide) _ h5, e 7 (by decide) _ h6]

/-! ### The arithmetic -/

/-- Algorithm 42's halves in Z_q, held in [0, q): with t = w[j] and
z = -zetas[m], w[j] = t + w[j+len] and w[j+len] = z·(t - w[j+len]). -/
def alg42Ops : Ops Nat :=
  ⟨fun a b _ => (a + b) % q, fun a b m => ((-(zeta m : Int)) * ((a : Int) - b) % q).toNat⟩

/-- Algorithm 42: the loops, then w[j] = f·w[j] with f = 8347681 = 256^-1
mod q. -/
def alg42 (w : List Nat) : List Nat :=
  (alg42Loops alg42Ops w).map fun x => 8347681 * x % q

/-- An inverse layer as the kernels compute it: `ibutterfly` of mldsa.rho
at every cell, U = 1 in the upper half. -/
def rhoIlayer (l : Nat) (w : List Nat) : List Nat :=
  (List.range 256).map fun j =>
    (ibutterfly (w.getD j 0) (w.getD (partner (7 - l) j) 0) (zeta (izidx l j))
      (if upper (7 - l) j then 1 else 0)).toNat

/-- The kernels' inverse NTT: eight layers, then `red46 (G × 8347681)`. -/
def rhoIntt (w : List Nat) : List Nat :=
  (rhoIlayer 7 (rhoIlayer 6 (rhoIlayer 5 (rhoIlayer 4
    (rhoIlayer 3 (rhoIlayer 2 (rhoIlayer 1 (rhoIlayer 0 w)))))))).map
    fun x => red46 (x * 8347681)

theorem rhoIlayer_eq (l : Nat) (w : List Nat) (hw : Reduced w) :
    rhoIlayer l w = ikLayer alg42Ops l w := by
  unfold rhoIlayer ikLayer
  congr 1; funext j
  have ha := getD_lt w hw j
  have hb := getD_lt w hw (partner (7 - l) j)
  have hz := zeta_lt (izidx l j)
  by_cases h : upper (7 - l) j
  · simp only [h, ↓reduceIte]
    rw [ibutterfly_upper _ _ _ ha hb hz]
    simp only [alg42Ops]
    congr 2
    rw [Int.neg_mul, Int.mul_sub, Int.mul_sub, Int.neg_sub]
    rfl
  · simp only [h, ↓reduceIte, Bool.false_eq_true]
    rw [ibutterfly_lower _ _ _ ha hb]
    exact Int.toNat_natCast _

theorem ikLayer_reduced (l : Nat) (w : List Nat) : Reduced (ikLayer alg42Ops l w) := by
  intro x hx
  simp only [ikLayer, List.mem_map, List.mem_range] at hx
  obtain ⟨j, _, rfl⟩ := hx
  split
  · exact toNat_emod_lt _
  · exact Nat.mod_lt _ (by unfold q; omega)

/-- **The kernels' inverse NTT is Algorithm 42**: for every polynomial with
coefficients in [0, q), the eight table-driven layers of `ibutterfly`
(with red46) and the scaling by 256^-1 give what FIPS 204's loops give in
Z_q. -/
theorem rhoIntt_eq_alg42 (w : List Nat) (hl : w.length = 256) (hw : Reduced w) :
    rhoIntt w = alg42 w := by
  have hr : Reduced (kernelIlayers alg42Ops w) := ikLayer_reduced 7 _
  have hs : rhoIlayer 7 (rhoIlayer 6 (rhoIlayer 5 (rhoIlayer 4
      (rhoIlayer 3 (rhoIlayer 2 (rhoIlayer 1 (rhoIlayer 0 w))))))) = kernelIlayers alg42Ops w := by
    unfold kernelIlayers
    rw [rhoIlayer_eq 0 w hw, rhoIlayer_eq 1 _ (ikLayer_reduced 0 w),
      rhoIlayer_eq 2 _ (ikLayer_reduced 1 _), rhoIlayer_eq 3 _ (ikLayer_reduced 2 _),
      rhoIlayer_eq 4 _ (ikLayer_reduced 3 _), rhoIlayer_eq 5 _ (ikLayer_reduced 4 _),
      rhoIlayer_eq 6 _ (ikLayer_reduced 5 _), rhoIlayer_eq 7 _ (ikLayer_reduced 6 _)]
  unfold rhoIntt alg42
  rw [hs, ← kernelIlayers_eq_alg42Loops alg42Ops w hl]
  apply List.map_congr_left
  intro x hx
  rw [red46_mod _ (scale_lt x (hr x hx)), Nat.mul_comm]

end Rhodium.Dsa
