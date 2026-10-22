---------------------------- MODULE Link ----------------------------
(***************************************************************************)
(* What the PKCS#11 module asks of a hardware token behind it: a proposal *)
(* for the link between the host and the device, to be held against the   *)
(* hardware's own design.                                                  *)
(*                                                                         *)
(* The host sends one command at a time and sends it again when no reply *)
(* comes. The link may lose or repeat a message; the device may be reset *)
(* at any moment, losing what it keeps in volatile memory (its login).    *)
(* Commands that change the device's state must take effect once however *)
(* often they arrive: a key pair generated twice is a key the host never  *)
(* learns of; a wrong PIN counted twice locks the PIN early, or, if the   *)
(* device forgets it, lets a guess go uncounted.                          *)
(*                                                                         *)
(* With Robust, the design proposed: every command carries a sequence     *)
(* number; the device keeps the number, reply and boot of the last        *)
(* command it carried out in non-volatile memory, with the PIN count, and *)
(* ignores older numbers. A repeat of the last command is answered from   *)
(* there without doing it again, unless its effect was volatile (a login) *)
(* and the device has been reset since: then it is carried out again, for *)
(* the reply would claim a login the reset took away (TLC found that in  *)
(* this proposal's first version). Every reply carries the boot count,   *)
(* and a host that sees it change knows the login is gone. Without        *)
(* Robust, the device does each command as it arrives.                    *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxSeq, MaxBoot, Robust

Ops == {"keygen", "wrongpin", "login", "sign"}
None == 0

VARIABLES
    toDev, toHost,  \* messages in flight (a set: delivery does not consume,
                    \* so a message may arrive any number of times)
    hseq,           \* host: the last sequence number used
    pending,        \* host: the command awaiting its reply, or None
    hlogin,         \* host: whether it believes the device logged in
    hboot,          \* host: the device's boot count it last saw
    dboot,          \* device: boot count (non-volatile)
    dlogin,         \* device: logged in (volatile)
    last,           \* device: [seq, reply, boot] of the last command done (non-volatile)
    keys, fails,    \* device: key pairs made, wrong PINs counted (non-volatile)
    done,           \* ghost: how often each sequence number was carried out
    sent            \* ghost: the operation of each sequence number

vars == <<toDev, toHost, hseq, pending, hlogin, hboot, dboot, dlogin, last, keys, fails, done, sent>>

Init ==
    /\ toDev = {} /\ toHost = {}
    /\ hseq = 0 /\ pending = None /\ hlogin = FALSE /\ hboot = 0
    /\ dboot = 0 /\ dlogin = FALSE /\ last = [seq |-> 0, reply |-> "none", boot |-> 0]
    /\ keys = 0 /\ fails = 0
    /\ done = [s \in 1..MaxSeq |-> 0] /\ sent = [s \in 1..MaxSeq |-> "none"]

\* ------------------------------------------------------------------ host

\* A new command, when none is awaiting its reply. A command that needs
\* the login is sent only while the host believes it logged in.
Send(op) ==
    /\ pending = None /\ hseq < MaxSeq
    /\ op = "sign" => hlogin
    /\ hseq' = hseq + 1 /\ pending' = hseq + 1
    /\ sent' = [sent EXCEPT ![hseq + 1] = op]
    /\ toDev' = toDev \cup {[seq |-> hseq + 1, op |-> op]}
    /\ UNCHANGED <<toHost, hlogin, hboot, dboot, dlogin, last, keys, fails, done>>

\* No reply yet: the same command again.
Resend ==
    /\ pending # None
    /\ toDev' = toDev \cup {[seq |-> pending, op |-> sent[pending]]}
    /\ UNCHANGED <<toHost, hseq, pending, hlogin, hboot, dboot, dlogin, last, keys, fails, done, sent>>

\* A reply to the command awaited; others are dropped. A changed boot
\* count means the device was reset: the login is gone (Robust).
Receive(r) ==
    /\ r \in toHost /\ pending # None /\ r.seq = pending
    /\ pending' = None
    /\ hboot' = r.boot
    /\ hlogin' = CASE sent[r.seq] = "login" /\ r.reply = "ok" -> TRUE
                   [] r.reply = "unauthenticated"           -> FALSE
                   [] Robust /\ r.boot # hboot                -> FALSE
                   [] OTHER                                   -> hlogin
    /\ UNCHANGED <<toDev, toHost, hseq, dboot, dlogin, last, keys, fails, done, sent>>

\* ---------------------------------------------------------------- device

\* Carrying out a command: its effect and its reply.
Effect(m) ==
    CASE m.op = "keygen"   -> [keys |-> keys + 1, fails |-> fails, dlogin |-> dlogin, reply |-> "ok"]
      [] m.op = "wrongpin" -> [keys |-> keys, fails |-> fails + 1, dlogin |-> dlogin, reply |-> "pin-incorrect"]
      [] m.op = "login"    -> [keys |-> keys, fails |-> fails, dlogin |-> TRUE, reply |-> "ok"]
      [] m.op = "sign"     -> [keys |-> keys, fails |-> fails, dlogin |-> dlogin,
                               reply |-> IF dlogin THEN "ok" ELSE "unauthenticated"]

\* The repeat of a login after a reset: its effect is gone, so it is done
\* again rather than answered from the record.
Redo(m) == m.op = "login" /\ last.boot # dboot

Deliver(m) ==
    /\ m \in toDev
    /\ IF Robust /\ m.seq = last.seq /\ ~Redo(m)
       THEN \* A repeat of the last command: its reply again, nothing done.
            /\ toHost' = toHost \cup {[seq |-> m.seq, reply |-> last.reply, boot |-> dboot]}
            /\ UNCHANGED <<dlogin, last, keys, fails, done>>
       ELSE IF Robust /\ m.seq < last.seq
       THEN \* Older than the last command done: ignored.
            UNCHANGED <<toHost, dlogin, last, keys, fails, done>>
       ELSE LET e == Effect(m) IN
            /\ keys' = e.keys /\ fails' = e.fails /\ dlogin' = e.dlogin
            /\ last' = [seq |-> m.seq, reply |-> e.reply, boot |-> dboot]
            /\ done' = [done EXCEPT ![m.seq] = @ + 1]
            /\ toHost' = toHost \cup {[seq |-> m.seq, reply |-> e.reply, boot |-> dboot]}
    /\ UNCHANGED <<toDev, hseq, pending, hlogin, hboot, dboot, sent>>

\* A reset: the volatile login gone; the boot count, the last command and
\* the counts kept (Robust's non-volatile memory). Without Robust the
\* device keeps no last command.
Reset ==
    /\ dboot < MaxBoot
    /\ dboot' = dboot + 1 /\ dlogin' = FALSE
    /\ last' = IF Robust THEN last ELSE [seq |-> 0, reply |-> "none", boot |-> 0]
    /\ UNCHANGED <<toDev, toHost, hseq, pending, hlogin, hboot, keys, fails, done, sent>>

\* The link loses a message.
LoseToDev(m) == m \in toDev /\ toDev' = toDev \ {m} /\ UNCHANGED <<toHost, hseq, pending, hlogin, hboot, dboot, dlogin, last, keys, fails, done, sent>>
LoseToHost(r) == r \in toHost /\ toHost' = toHost \ {r} /\ UNCHANGED <<toDev, hseq, pending, hlogin, hboot, dboot, dlogin, last, keys, fails, done, sent>>

Next ==
    \/ \E op \in Ops : Send(op)
    \/ Resend
    \/ \E r \in toHost : Receive(r) \/ LoseToHost(r)
    \/ \E m \in toDev : Deliver(m) \/ LoseToDev(m)
    \/ Reset

Spec == Init /\ [][Next]_vars

\* --------------------------------------------------------------- safety

\* Each command whose effect lasts takes effect at most once, however often
\* it arrives: no key pair the host does not know of, no wrong PIN counted
\* twice. (A login may be done again: its effect does not outlive a reset.)
AtMostOnce == \A s \in 1..MaxSeq : sent[s] # "login" => done[s] <= 1

\* Every wrong PIN the device was sent and carried out is counted once.
CountedOnce == fails = Cardinality({s \in 1..MaxSeq : sent[s] = "wrongpin" /\ done[s] > 0})

\* A host that was told of the reset does not go on believing in a login
\* the device has lost: whenever it has seen the device's current boot,
\* its belief is the device's state, or the device's own refusal will
\* correct it.
NoStaleLogin == (hboot = dboot /\ pending = None) => (hlogin => dlogin)
=============================================================================
