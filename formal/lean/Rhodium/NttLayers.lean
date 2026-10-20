import Rhodium.Red46

/-!
The structure of ML-DSA's NTT: the kernels' table-driven layer and the
layers of FIPS 204's Algorithm 41, over any type of values, and their
agreement on symbols, decided by the kernel (`decide +kernel`, about a
minute and 7 GB). Its own module, so that what builds on it does not
decide it again. `Ntt.lean` carries it to values.
-/

namespace Rhodium.Dsa

/-! ### The kernels' tables (`build_tables`) -/

def lenOf (l : Nat) : Nat := 128 / 2 ^ l
def upper (l j : Nat) : Bool := lenOf l ≤ j % (2 * lenOf l)
def partner (l j : Nat) : Nat := if upper l j then j - lenOf l else j + lenOf l
def zidx (l j : Nat) : Nat := 2 ^ l + j / (2 * lenOf l)

def bitrev8 (m : Nat) : Nat :=
  (List.range 8).foldl (fun r i => r + ((m / 2 ^ i) % 2) * 2 ^ (7 - i)) 0

/-- `zetas[m]` = 1753^BitRev8(m) mod q. -/
def zeta (m : Nat) : Nat := 1753 ^ bitrev8 m % q

/-! ### A layer over any values -/

/-- The two halves of a butterfly: the lower cell's value from the lower
input a, the upper input b and ζ's index; the upper cell's likewise. -/
structure Ops (α : Type) where
  fwd : α → α → Nat → α
  bwd : α → α → Nat → α

variable {α : Type} [Inhabited α]

/-- A kernel layer: cell j from itself and its partner, by the tables. -/
def kLayer (o : Ops α) (l : Nat) (w : List α) : List α :=
  (List.range 256).map fun j =>
    if upper l j then o.bwd (w.getD (partner l j) default) (w.getD j default) (zidx l j)
    else o.fwd (w.getD j default) (w.getD (partner l j) default) (zidx l j)

/-- Algorithm 41, lines 7-10: for j from start to start + len - 1,
t = ζ·w[j+len], w[j+len] = w[j] - t, w[j] = w[j] + t; `count` of them left. -/
def butterflies (o : Ops α) (start len m : Nat) : Nat → List α → List α
  | 0, w => w
  | c + 1, w =>
    let j := start + (len - (c + 1))
    let a := w.getD j default
    let b := w.getD (j + len) default
    butterflies o start len m c ((w.set j (o.fwd a b m)).set (j + len) (o.bwd a b m))

/-- Algorithm 41, lines 4-11 for one len: start = 0, 2·len, ...; m rises by
one before each block. `count` blocks left; returns m with the array. -/
def blocks (o : Ops α) (len : Nat) : Nat → Nat × List α → Nat × List α
  | 0, s => s
  | c + 1, (m, w) =>
    let start := 2 * len * (256 / (2 * len) - (c + 1))
    blocks o len c (m + 1, butterflies o start len (m + 1) len w)

/-- Algorithm 41: m from 0, len from 128 down to 1. -/
def alg41 (o : Ops α) (w : List α) : List α :=
  ([128, 64, 32, 16, 8, 4, 2, 1].foldl (fun s len => blocks o len (256 / (2 * len)) s) (0, w)).2

/-- The kernels' NTT: eight sweeps. -/
def kernelNtt (o : Ops α) (w : List α) : List α :=
  kLayer o 7 (kLayer o 6 (kLayer o 5 (kLayer o 4
    (kLayer o 3 (kLayer o 2 (kLayer o 1 (kLayer o 0 w)))))))

/-! ### 1. On symbols, every layer agrees -/

inductive Term where
  | var : Nat → Term
  | fwd : Term → Term → Nat → Term
  | bwd : Term → Term → Nat → Term
  deriving DecidableEq

/-- Past the end of a list, the symbol of a cell past the end. -/
instance : Inhabited Term := ⟨Term.var 256⟩

def symb : Ops Term := ⟨Term.fwd, Term.bwd⟩
def vars : List Term := (List.range 256).map Term.var

/-- Layer l of Algorithm 41 starts with m = 2^l - 1. -/
def sLayer (o : Ops α) (l : Nat) (w : List α) : List α :=
  (blocks o (lenOf l) (256 / (2 * lenOf l)) (2 ^ l - 1, w)).2

theorem layers_symbolic : ∀ l < 8, kLayer symb l vars = sLayer symb l vars := by
  decide +kernel


/-! ### The inverse: Algorithm 42 -/

/-- The kernels' inverse layer l runs len = 2^l, forward layer 7 - l's
PARTNER and UPPER, and ζ the (2·nb - 1 - ⌊j / 2·len⌋)-th, nb = 128 / len
(`build_tables`). -/
def izidx (l j : Nat) : Nat := 2 * (128 / 2 ^ l) - 1 - j / (2 * 2 ^ l)

/-- An inverse kernel layer: the lower cell from itself and its partner,
the upper from its partner (the lower input) and itself. -/
def ikLayer (o : Ops α) (l : Nat) (w : List α) : List α :=
  (List.range 256).map fun j =>
    if upper (7 - l) j then o.bwd (w.getD (partner (7 - l) j) default) (w.getD j default) (izidx l j)
    else o.fwd (w.getD j default) (w.getD (partner (7 - l) j) default) (izidx l j)

/-- Algorithm 42, lines 4-13 for one len: start = 0, 2·len, ...; m falls by
one before each block; each block's butterflies as `butterflies` runs them
(lines 8-11 read t = w[j] and w[j+len] before writing either). -/
def iblocks (o : Ops α) (len : Nat) : Nat → Nat × List α → Nat × List α
  | 0, s => s
  | c + 1, (m, w) =>
    let start := 2 * len * (256 / (2 * len) - (c + 1))
    iblocks o len c (m - 1, butterflies o start len (m - 1) len w)

/-- Algorithm 42's loops: m from 256, len from 1 up to 128 (the scaling by
256^-1 that ends it is in `Intt.lean`). -/
def alg42Loops (o : Ops α) (w : List α) : List α :=
  ([1, 2, 4, 8, 16, 32, 64, 128].foldl (fun s len => iblocks o len (256 / (2 * len)) s) (256, w)).2

/-- The kernels' inverse layers: eight sweeps. -/
def kernelIlayers (o : Ops α) (w : List α) : List α :=
  ikLayer o 7 (ikLayer o 6 (ikLayer o 5 (ikLayer o 4
    (ikLayer o 3 (ikLayer o 2 (ikLayer o 1 (ikLayer o 0 w)))))))

/-- Layer l of Algorithm 42 starts with m = 256 / 2^l. -/
def isLayer (o : Ops α) (l : Nat) (w : List α) : List α :=
  (iblocks o (2 ^ l) (256 / (2 * 2 ^ l)) (256 / 2 ^ l, w)).2

theorem ilayers_symbolic : ∀ l < 8, ikLayer symb l vars = isLayer symb l vars := by
  decide +kernel

end Rhodium.Dsa
