(* ML-DSA's NTT as the kernels compute it, cell by cell from tables, is
   Algorithm 41 (and its inverse Algorithm 42) of FIPS 204: every cell of
   every layer combines the same two inputs with the same ζ.

   The kernels do not run Algorithm 41's loops. Each layer is one sweep over
   the 256 cells (kernels/mldsa.rho, `layer` and `ilayer`), and a cell finds
   its partner, its half and its ζ in three public rows, PARTNER, UPPER and
   ZETA (or IZETA), built per layer by rhodium/dsa_kernels.py's
   `build_tables` (and host/src/tables.rs, tested equal to it). This file
   transcribes those formulas and the two algorithms' loops, describes each
   output cell by which inputs and which ζ it takes, and proves the two
   descriptions equal for all eight layers each way. What a cell computes
   from them, w[a] ± ζ·w[b] mod q, is the Lean side's (formal/lean/).

   Rocq 9.1 with its core library alone: the statements are about finitely
   many cells, and are decided by computation.

       rocq compile formal/rocq/NttLayers.v                                  *)

From Corelib Require Import ListDef.

Infix "&&" := andb.

(* What a layer writes into a cell, in terms of its input w:
   - Fwd a b m: w[a] + ζ_m·w[b] (the lower half of a butterfly);
   - Bwd a b m: w[a] - ζ_m·w[b] (the upper half);
   - ISum a b:  w[a] + w[b] (Algorithm 42's lower half);
   - IDiff a b m: ζ_m·(w[b] - w[a]), i.e. -ζ_m·(w[a] - w[b]) (its upper);
   - Same a: untouched, w[a]. *)
Inductive cell := Fwd (a b m : nat) | Bwd (a b m : nat) | ISum (a b : nat)
                | IDiff (a b m : nat) | Same (a : nat).

Definition cell_eqb (x y : cell) : bool :=
  match x, y with
  | Fwd a b m, Fwd a' b' m' | Bwd a b m, Bwd a' b' m'
  | IDiff a b m, IDiff a' b' m' =>
      Nat.eqb a a' && Nat.eqb b b' && Nat.eqb m m'
  | ISum a b, ISum a' b' => Nat.eqb a a' && Nat.eqb b b'
  | Same a, Same a' => Nat.eqb a a'
  | _, _ => false
  end.

Fixpoint list_eqb (xs ys : list cell) : bool :=
  match xs, ys with
  | nil, nil => true
  | x :: xs, y :: ys => cell_eqb x y && list_eqb xs ys
  | _, _ => false
  end.

Lemma cell_eqb_eq : forall x y, cell_eqb x y = true -> x = y.
Proof.
  assert (N : forall a b, Nat.eqb a b = true -> a = b).
  { induction a; destruct b; simpl; intros H; try discriminate; auto. }
  intros [a b m|a b m|a b|a b m|a] [a' b' m'|a' b' m'|a' b'|a' b' m'|a'];
    simpl; intros H; try discriminate;
    repeat match goal with
      | H : _ && _ = true |- _ => apply andb_prop in H; destruct H
      | H : Nat.eqb _ _ = true |- _ => apply N in H; subst
      end; reflexivity.
Qed.

Lemma list_eqb_eq : forall xs ys, list_eqb xs ys = true -> xs = ys.
Proof.
  induction xs as [|x xs IH]; destruct ys as [|y ys]; simpl; intros H;
    try discriminate; auto.
  apply andb_prop in H; destruct H as [H1 H2].
  rewrite (cell_eqb_eq _ _ H1), (IH _ H2); reflexivity.
Qed.

Definition N := 256.
Definition layers := 8.

(* --- the kernels: one sweep a layer, from the tables ----------------------- *)

(* build_tables, forward layer l: len = 128 >> l; a cell is in the upper
   half when j mod 2·len >= len, its partner len away, its ζ the
   (2^l + ⌊j / 2·len⌋)-th. *)
Definition len_of (l : nat) := Nat.div 128 (Nat.pow 2 l).
Definition upper (l j : nat) := Nat.leb (len_of l) (Nat.modulo j (2 * len_of l)).
Definition partner (l j : nat) :=
  if upper l j then j - len_of l else j + len_of l.
Definition zeta_index (l j : nat) := Nat.pow 2 l + Nat.div j (2 * len_of l).

(* `layer` and `butterfly`: the lower cell takes F + ζ·FP, the upper FP - ζ·F,
   F the cell itself and FP its partner, read by ⌷. *)
Definition kernel_cell (l j : nat) : cell :=
  if upper l j then Bwd (partner l j) j (zeta_index l j)
  else Fwd j (partner l j) (zeta_index l j).

Definition kernel_layer (l : nat) : list cell := map (kernel_cell l) (seq 0 N).

(* build_tables, inverse layer l: len = 2^l, the forward layer 7 - l's
   PARTNER and UPPER, and ζ the (2·nb - 1 - ⌊j / 2·len⌋)-th, nb = 128 / len. *)
Definition izeta_index (l j : nat) :=
  2 * Nat.div 128 (Nat.pow 2 l) - 1 - Nat.div j (2 * Nat.pow 2 l).

(* `ilayer` and `ibutterfly`: the lower cell takes F + FP, the upper
   ζ·(F - FP), F the cell itself (upper) and FP its partner (lower). *)
Definition kernel_icell (l j : nat) : cell :=
  if upper (7 - l) j then IDiff (partner (7 - l) j) j (izeta_index l j)
  else ISum j (partner (7 - l) j).

Definition kernel_ilayer (l : nat) : list cell := map (kernel_icell l) (seq 0 N).

(* --- FIPS 204: the loops, run on cell descriptions -------------------------- *)

Fixpoint set (i : nat) (x : cell) (w : list cell) : list cell :=
  match w, i with
  | nil, _ => nil
  | _ :: w, 0 => x :: w
  | y :: w, S i => y :: set i x w
  end.

Definition untouched := map Same (seq 0 N).

(* Algorithm 41, lines 4-12 for one len: for each block (start, m) the
   butterflies of j = start .. start + len - 1. *)
Fixpoint butterflies (start len m count : nat) (w : list cell) : list cell :=
  match count with
  | 0 => w
  | S c =>
      let j := start + (len - count) in
      butterflies start len m c
        (set (j + len) (Bwd j (j + len) m) (set j (Fwd j (j + len) m) w))
  end.

(* The blocks of one layer: start = 0, 2len, 4len, ...; m rises by one per
   block, from m0. *)
Fixpoint blocks (len m0 count : nat) (w : list cell) : list cell :=
  match count with
  | 0 => w
  | S c =>
      let b := Nat.div N (2 * len) - count in
      blocks len m0 c (butterflies (2 * len * b) len (m0 + b + 1) len w)
  end.

(* Layer l of Algorithm 41: len = 128 >> l, after l layers' blocks, m has
   reached 2^l - 1. *)
Definition spec_layer (l : nat) : list cell :=
  let len := len_of l in
  blocks len (Nat.pow 2 l - 1) (Nat.div N (2 * len)) untouched.

(* Algorithm 42, lines 4-14 for one len: t = w[j]; w[j] = t + w[j+len];
   w[j+len] = -ζ·(t - w[j+len]), m falling by one per block. *)
Fixpoint ibutterflies (start len m count : nat) (w : list cell) : list cell :=
  match count with
  | 0 => w
  | S c =>
      let j := start + (len - count) in
      ibutterflies start len m c
        (set (j + len) (IDiff j (j + len) m) (set j (ISum j (j + len)) w))
  end.

Fixpoint iblocks (len m0 count : nat) (w : list cell) : list cell :=
  match count with
  | 0 => w
  | S c =>
      let b := Nat.div N (2 * len) - count in
      iblocks len m0 c (ibutterflies (2 * len * b) len (m0 - b - 1) len w)
  end.

(* Layer l of Algorithm 42: len = 2^l; m starts at 256 and has fallen by
   128 + 64 + ... over the l layers before, to 256 - (256 - 256 / 2^l). *)
Definition spec_ilayer (l : nat) : list cell :=
  let len := Nat.pow 2 l in
  iblocks len (Nat.div 256 (Nat.pow 2 l)) (Nat.div N (2 * len)) untouched.

(* --- the theorems ----------------------------------------------------------- *)

Fixpoint all_layers (f : nat -> bool) (n : nat) : bool :=
  match n with 0 => true | S k => all_layers f k && f k end.

Lemma all_layers_spec : forall f n, all_layers f n = true -> forall l, Nat.ltb l n = true -> f l = true.
Proof.
  intros f n; induction n as [|n IH]; simpl; intros H l Hl.
  - discriminate.
  - apply andb_prop in H; destruct H as [H1 H2].
    destruct (Nat.eqb l n) eqn:E.
    + assert (l = n) by (clear - E; revert n E; induction l; destruct n; simpl;
                          intros E; try discriminate; auto).
      subst; exact H2.
    + apply IH; [exact H1|].
      clear - Hl E; revert n Hl E; induction l; destruct n; simpl; intros;
        try discriminate; auto.
      unfold Nat.ltb in *; simpl in *. apply IHl; assumption.
Qed.

(* Every forward layer: the sweep from the tables writes each cell what
   Algorithm 41 writes there (and since no kernel cell is `Same`, the loops
   leave no cell unwritten either). *)
Theorem kernel_layer_is_algorithm_41 :
  forall l, Nat.ltb l layers = true -> kernel_layer l = spec_layer l.
Proof.
  intros l Hl. apply list_eqb_eq.
  apply (all_layers_spec (fun l => list_eqb (kernel_layer l) (spec_layer l)) layers);
    [vm_compute; reflexivity | exact Hl].
Qed.

(* Every inverse layer, likewise for Algorithm 42. *)
Theorem kernel_ilayer_is_algorithm_42 :
  forall l, Nat.ltb l layers = true -> kernel_ilayer l = spec_ilayer l.
Proof.
  intros l Hl. apply list_eqb_eq.
  apply (all_layers_spec (fun l => list_eqb (kernel_ilayer l) (spec_ilayer l)) layers);
    [vm_compute; reflexivity | exact Hl].
Qed.

Print Assumptions kernel_layer_is_algorithm_41.
Print Assumptions kernel_ilayer_is_algorithm_42.
