---------------------------- MODULE Token ----------------------------
(***************************************************************************)
(* The soft token of pkcs11/ (src/lib.rs, src/store.rs) as several        *)
(* processes see it: each loads the module, with its own sessions, login, *)
(* copy of the master key and loaded keys, and all share one directory.   *)
(*                                                                         *)
(* A master key is named by the epoch of the C_InitToken that made it; a  *)
(* PIN's wrap is the PIN and the epoch of the key it holds. Each function *)
(* is one step of a process, as the module's lock makes it, except where  *)
(* the code reads the token's record and later writes it: there, two      *)
(* steps, between which other processes run.                              *)
(*                                                                         *)
(* Locked is the fix: a lock on the directory makes those two steps one;  *)
(* and before it writes a key or a PIN under the master key it holds, or  *)
(* uses a stored key, a process checks under the lock that the record's   *)
(* master key is the one it holds (else its login is over) and that the   *)
(* key's file is still there.                                             *)
(*                                                                         *)
(* The user's wrong PINs are counted in the record (Tries in a row lock     *)
(* the PIN); without the lock, the count is read and written back in two   *)
(* steps as well.                                                          *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Procs, SoPins, UserPins, MaxEpoch, MaxId, Locked, Tries

None == "none"
Pins == SoPins \cup UserPins
Wrap(pin, key) == [pin |-> pin, key |-> key]
NoWrap == Wrap(None, 0)
NoRec == [epoch |-> 0, so |-> NoWrap, user |-> NoWrap]   \* not initialised

VARIABLES
    rec,        \* the token record [epoch, so, user]; NoRec before C_InitToken
    files,      \* the stored objects: [id, priv, key] (key 0: in the clear)
    nextEpoch, nextId,
    sess,       \* per process: a session open
    login,      \* per process: None, "user" or "so"
    mkey,       \* per process: the master key it holds (0: none)
    held,       \* per process: the stored private keys it has loaded (ids)
    pc, tmp,    \* per process: a read-then-write under way
    expSo, expUser, \* ghost: the PINs as the last completed change set them
    staleUse,   \* ghost: a key was used after its file was gone
    ufails,     \* the record's count of the user's wrong PINs in a row
    gfails      \* ghost: the wrong PINs tried since the count was last cleared

proc == <<sess, login, mkey, held, pc, tmp>>
disk == <<rec, files, nextEpoch, nextId>>
count == <<ufails, gfails>>
ghost == <<expSo, expUser, staleUse, ufails, gfails>>
vars == <<disk, proc, ghost>>

Init ==
    /\ rec = NoRec /\ files = {} /\ nextEpoch = 1 /\ nextId = 1
    /\ sess = [p \in Procs |-> FALSE] /\ login = [p \in Procs |-> None]
    /\ mkey = [p \in Procs |-> 0] /\ held = [p \in Procs |-> {}]
    /\ pc = [p \in Procs |-> "idle"] /\ tmp = [p \in Procs |-> None]
    /\ expSo = None /\ expUser = None /\ staleUse = FALSE
    /\ ufails = 0 /\ gfails = 0

Idle(p) == pc[p] = "idle"
Ids == {f.id : f \in files}

\* The end of a login: no key, nothing loaded.
LoggedOut(p) ==
    /\ login' = [login EXCEPT ![p] = None]
    /\ mkey' = [mkey EXCEPT ![p] = 0]
    /\ held' = [held EXCEPT ![p] = {}]

\* With the fix, a process holding a master key that is no longer the
\* record's.
Stale(p) == Locked /\ login[p] # None /\ mkey[p] # rec.epoch

\* ------------------------------------------------------------- sessions

Open(p) ==
    /\ Idle(p) /\ ~sess[p]
    /\ sess' = [sess EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<disk, login, mkey, held, pc, tmp, ghost>>

\* The last session closed ends the login (close() in lib.rs).
Close(p) ==
    /\ Idle(p) /\ sess[p]
    /\ sess' = [sess EXCEPT ![p] = FALSE] /\ LoggedOut(p)
    /\ UNCHANGED <<disk, pc, tmp, ghost>>

\* C_Login: the PIN unwraps the master key from the record, and the user's
\* login loads the private keys sealed under it (sync()).
Login(p, who, pin) ==
    /\ Idle(p) /\ sess[p] /\ login[p] = None /\ rec # NoRec
    /\ who = "user" => ufails < Tries
    /\ LET w == IF who = "so" THEN rec.so ELSE rec.user
       IN /\ w.pin # None /\ w.pin = pin
          /\ login' = [login EXCEPT ![p] = who]
          /\ mkey' = [mkey EXCEPT ![p] = w.key]
          /\ held' = [held EXCEPT ![p] =
                IF who = "user" THEN {f.id : f \in {g \in files : g.priv /\ g.key = w.key}} ELSE {}]
    \* A right PIN clears the count.
    /\ IF who = "user" THEN ufails' = 0 /\ gfails' = 0 ELSE UNCHANGED count
    /\ UNCHANGED <<disk, sess, pc, tmp, expSo, expUser, staleUse>>

Logout(p) ==
    /\ Idle(p) /\ login[p] # None /\ LoggedOut(p)
    /\ UNCHANGED <<disk, sess, pc, tmp, ghost>>

\* ---------------------------------------------------- the token record

\* C_InitToken: no session of this process open (the module cannot see
\* another's), the officer's PIN checked if the token was initialised;
\* then every object removed and a record with a new master key written.
InitTokenCheck(p, pin) ==
    /\ Idle(p) /\ ~sess[p] /\ nextEpoch <= MaxEpoch
    /\ rec = NoRec \/ rec.so.pin = pin
    /\ IF Locked
       THEN /\ rec' = [epoch |-> nextEpoch, so |-> Wrap(pin, nextEpoch), user |-> NoWrap]
            /\ files' = {} /\ nextEpoch' = nextEpoch + 1
            /\ expSo' = pin /\ expUser' = None
            /\ ufails' = 0 /\ gfails' = 0
            /\ UNCHANGED <<pc, tmp>>
       ELSE /\ pc' = [pc EXCEPT ![p] = "inittoken"] /\ tmp' = [tmp EXCEPT ![p] = pin]
            /\ UNCHANGED <<rec, files, nextEpoch, expSo, expUser>> /\ UNCHANGED count
    /\ UNCHANGED <<nextId, sess, login, mkey, held, staleUse>>

InitTokenWrite(p) ==
    /\ pc[p] = "inittoken"
    /\ rec' = [epoch |-> nextEpoch, so |-> Wrap(tmp[p], nextEpoch), user |-> NoWrap]
    /\ files' = {} /\ nextEpoch' = nextEpoch + 1
    /\ expSo' = tmp[p] /\ expUser' = None
    /\ ufails' = 0 /\ gfails' = 0
    /\ pc' = [pc EXCEPT ![p] = "idle"] /\ tmp' = [tmp EXCEPT ![p] = None]
    /\ UNCHANGED <<nextId, sess, login, mkey, held, staleUse>>

\* C_InitPIN: the officer, logged in, wraps the master key it holds under
\* the user's new PIN, into the record as read.
InitPinRead(p, pin) ==
    /\ Idle(p) /\ sess[p] /\ login[p] = "so" /\ rec # NoRec
    /\ IF Stale(p)
       THEN LoggedOut(p) /\ UNCHANGED <<rec, pc, tmp, expUser>> /\ UNCHANGED count
       ELSE LET new == [rec EXCEPT !.user = Wrap(pin, mkey[p])]
            IN /\ IF Locked
                  THEN rec' = new /\ expUser' = pin /\ ufails' = 0 /\ gfails' = 0 /\ UNCHANGED <<pc, tmp>>
                  ELSE /\ pc' = [pc EXCEPT ![p] = "write"]
                       /\ tmp' = [tmp EXCEPT ![p] = [r |-> new, so |-> FALSE, pin |-> pin]]
                       /\ UNCHANGED <<rec, expUser>> /\ UNCHANGED count
               /\ UNCHANGED <<login, mkey, held>>
    /\ UNCHANGED <<files, nextEpoch, nextId, sess, expSo, staleUse>>

\* C_SetPIN: the old PIN unwraps the key from the record as read, and the
\* new PIN wraps it: the officer's if the officer is logged in, else the
\* user's.
SetPinRead(p, old, new) ==
    /\ Idle(p) /\ sess[p] /\ rec # NoRec /\ old # new
    /\ LET so == login[p] = "so"
           w == IF so THEN rec.so ELSE rec.user
       IN /\ w.pin # None /\ w.pin = old
          /\ LET r == IF so THEN [rec EXCEPT !.so = Wrap(new, w.key)]
                             ELSE [rec EXCEPT !.user = Wrap(new, w.key)]
             IN IF Locked
                THEN /\ rec' = r
                     /\ IF so THEN expSo' = new /\ UNCHANGED expUser /\ UNCHANGED count
                              ELSE expUser' = new /\ UNCHANGED expSo /\ ufails' = 0 /\ gfails' = 0
                     /\ UNCHANGED <<pc, tmp>>
                ELSE /\ pc' = [pc EXCEPT ![p] = "write"]
                     /\ tmp' = [tmp EXCEPT ![p] = [r |-> r, so |-> so, pin |-> new]]
                     /\ UNCHANGED <<rec, expSo, expUser>> /\ UNCHANGED count
    /\ UNCHANGED <<files, nextEpoch, nextId, sess, login, mkey, held, staleUse>>

\* The write that ends C_InitPIN or C_SetPIN: the record as it was read,
\* with the one change.
RecordWrite(p) ==
    /\ pc[p] = "write"
    /\ rec' = tmp[p].r
    /\ IF tmp[p].so THEN expSo' = tmp[p].pin /\ UNCHANGED expUser /\ UNCHANGED count
                    ELSE expUser' = tmp[p].pin /\ UNCHANGED expSo /\ ufails' = 0 /\ gfails' = 0
    /\ pc' = [pc EXCEPT ![p] = "idle"] /\ tmp' = [tmp EXCEPT ![p] = None]
    /\ UNCHANGED <<files, nextEpoch, nextId, sess, login, mkey, held, staleUse>>

\* ------------------------------------------------------------- objects

\* A token object made (State::add): a private one by the user, sealed
\* under the master key the process holds, and loaded.
Put(p, priv) ==
    /\ Idle(p) /\ sess[p] /\ nextId <= MaxId /\ rec # NoRec
    /\ priv => login[p] = "user"
    /\ IF priv /\ Stale(p)
       THEN LoggedOut(p) /\ UNCHANGED <<files, nextId>>
       ELSE /\ files' = files \cup {[id |-> nextId, priv |-> priv, key |-> IF priv THEN mkey[p] ELSE 0]}
            /\ nextId' = nextId + 1
            /\ held' = [held EXCEPT ![p] = IF priv THEN @ \cup {nextId} ELSE @]
            /\ UNCHANGED <<login, mkey>>
    /\ UNCHANGED <<rec, nextEpoch, sess, pc, tmp, ghost>>

\* C_DestroyObject, by any process that can see the object.
Destroy(p, f) ==
    /\ Idle(p) /\ sess[p] /\ f \in files /\ (f.priv => login[p] = "user")
    /\ files' = files \ {f}
    /\ held' = [held EXCEPT ![p] = @ \ {f.id}]
    /\ UNCHANGED <<rec, nextEpoch, nextId, sess, login, mkey, pc, tmp, ghost>>

\* Signing or decapsulating with a loaded private key. With the fix, the
\* record's key and the key's file are checked first.
Use(p, id) ==
    /\ Idle(p) /\ sess[p] /\ login[p] = "user" /\ id \in held[p]
    /\ IF Locked /\ (Stale(p) \/ id \notin Ids)
       THEN /\ IF Stale(p) THEN LoggedOut(p)
                           ELSE held' = [held EXCEPT ![p] = @ \ {id}] /\ UNCHANGED <<login, mkey>>
            /\ UNCHANGED staleUse
       ELSE /\ staleUse' = (staleUse \/ id \notin Ids)
            /\ UNCHANGED <<login, mkey, held>>
    /\ UNCHANGED <<disk, sess, pc, tmp, expSo, expUser>> /\ UNCHANGED count

\* A wrong user PIN to C_Login or C_SetPIN: counted, unless the PIN is
\* already locked (then it is not tried). Without the lock, the count is
\* read here and written back by FailWrite.
WrongPin(p) ==
    /\ Idle(p) /\ sess[p] /\ rec # NoRec /\ rec.user.pin # None /\ ufails < Tries
    /\ IF Locked
       THEN ufails' = ufails + 1 /\ gfails' = gfails + 1 /\ UNCHANGED <<pc, tmp>>
       ELSE pc' = [pc EXCEPT ![p] = "fail"] /\ tmp' = [tmp EXCEPT ![p] = ufails] /\ UNCHANGED count
    /\ UNCHANGED <<disk, sess, login, mkey, held, expSo, expUser, staleUse>>

FailWrite(p) ==
    /\ pc[p] = "fail"
    /\ ufails' = tmp[p] + 1 /\ gfails' = gfails + 1
    /\ pc' = [pc EXCEPT ![p] = "idle"] /\ tmp' = [tmp EXCEPT ![p] = None]
    /\ UNCHANGED <<disk, sess, login, mkey, held, expSo, expUser, staleUse>>

Next ==
    \E p \in Procs :
        \/ Open(p) \/ Close(p) \/ Logout(p)
        \/ \E who \in {"so", "user"}, pin \in Pins : Login(p, who, pin)
        \/ \E pin \in SoPins : InitTokenCheck(p, pin)
        \/ InitTokenWrite(p)
        \/ \E pin \in UserPins : InitPinRead(p, pin)
        \/ \E old, new \in Pins : SetPinRead(p, old, new)
        \/ RecordWrite(p)
        \/ \E priv \in BOOLEAN : Put(p, priv)
        \/ \E f \in files : Destroy(p, f)
        \/ \E id \in held[p] : Use(p, id)
        \/ WrongPin(p) \/ FailWrite(p)

Spec == Init /\ [][Next]_vars

\* --------------------------------------------------------------- safety

TypeOK ==
    /\ login \in [Procs -> {None, "so", "user"}]
    /\ mkey \in [Procs -> Nat]
    /\ staleUse \in BOOLEAN

\* A PIN changed stays changed: the record holds the PINs the last
\* completed C_InitToken, C_InitPIN or C_SetPIN set, so an old PIN does not
\* come back.
PinsAsLastSet ==
    rec # NoRec => rec.so.pin = expSo /\ rec.user.pin = expUser

\* Every PIN in the record opens the token's current master key: a user
\* whose PIN unwraps an older key is shut out of the stored keys.
WrapsOpenCurrentKey ==
    rec # NoRec =>
        /\ rec.so.key = rec.epoch
        /\ rec.user.pin # None => rec.user.key = rec.epoch

\* Every sealed object opens under the current master key: one sealed
\* under an older key is unreadable, and sync() fails every login
\* (CKR_DEVICE_ERROR) while it is there.
SealedUnderCurrentKey ==
    \A f \in files : f.priv => rec # NoRec /\ f.key = rec.epoch

\* No key is used after it was destroyed, or the token initialised again.
NoStaleUse == ~staleUse

\* Every wrong PIN is counted: none lost to a concurrent count or a reset,
\* so no more than Tries can be guessed before the PIN locks.
FailsCounted == ufails = gfails
=============================================================================
