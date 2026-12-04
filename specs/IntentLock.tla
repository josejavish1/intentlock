---------------------------- MODULE IntentLock ----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS 
    Workers,          \* Set of concurrent worker processes
    Nonces,           \* Set of receipt nonces
    MaxTime,          \* Maximum logical time (bounded model checking)
    TTL               \* Time-to-live for a receipt/nonce

VARIABLES
    clock,            \* Logical discrete clock
    vfs,              \* VFS state: nonce -> [exists: BOOLEAN, inode_id: Nat, created_at: Nat]
    nextInode,        \* Next available inode ID
    executedActions,  \* Set of execution records
    receipts          \* Issued receipts: nonce -> [expires_at: Nat]

vars == <<clock, vfs, nextInode, executedActions, receipts>>

-------------------------------------------------------------------------
\* Type Invariant
TypeOK ==
    /\ clock \in 0..MaxTime
    /\ nextInode \in Nat
    /\ \A n \in Nonces:
        vfs[n].exists \in BOOLEAN /\
        vfs[n].inode_id \in Nat /\
        vfs[n].created_at \in 0..MaxTime
    /\ \A e \in executedActions:
        e.worker \in Workers /\
        e.nonce \in Nonces /\
        e.inode \in Nat /\
        e.time \in 0..MaxTime
    /\ \A n \in Nonces:
        receipts[n].expires_at \in 0..(MaxTime + TTL)

\* Initial State
Init ==
    /\ clock = 0
    /\ nextInode = 1
    /\ vfs = [n \in Nonces |-> [exists |-> FALSE, inode_id |-> 0, created_at |-> 0]]
    /\ executedActions = {}
    \* Receipts are issued with an expiration time up to TTL
    /\ receipts \in [Nonces -> [expires_at: 1..TTL]]

-------------------------------------------------------------------------
\* Atomic system call: open(O_CREAT | O_EXCL | O_WRONLY) combined with execution
WorkerExec(w, n) ==
    \* Worker w attempts to execute nonce n
    \* Check expiration (analogous to logical check before kernel interaction)
    /\ clock <= receipts[n].expires_at
    \* Atomic open(O_CREAT | O_EXCL)
    /\ ~vfs[n].exists
    /\ vfs' = [vfs EXCEPT ![n] = [
                exists |-> TRUE, 
                inode_id |-> nextInode, 
                created_at |-> clock
              ]]
    /\ nextInode' = nextInode + 1
    \* Execute payload
    /\ executedActions' = executedActions \cup {[worker |-> w, nonce |-> n, inode |-> nextInode, time |-> clock]}
    /\ UNCHANGED <<clock, receipts>>

\* Cleaner unlinking expired nonces
SysUnlink(n) ==
    /\ receipts[n].expires_at < clock
    /\ vfs[n].exists
    /\ vfs' = [vfs EXCEPT ![n] = [exists |-> FALSE, inode_id |-> 0, created_at |-> 0]]
    /\ UNCHANGED <<clock, nextInode, executedActions, receipts>>

\* Clock advancement
Tick ==
    /\ clock < MaxTime
    /\ clock' = clock + 1
    /\ UNCHANGED <<vfs, nextInode, executedActions, receipts>>

\* Deadlock prevention when clock reaches MaxTime and all expired nonces are cleaned up
Terminated ==
    /\ clock = MaxTime
    /\ \A n \in Nonces: ~(receipts[n].expires_at < clock /\ vfs[n].exists)
    /\ UNCHANGED vars

-------------------------------------------------------------------------
\* Next State Relation
Next ==
    \/ \E w \in Workers, n \in Nonces: WorkerExec(w, n)
    \/ \E n \in Nonces: SysUnlink(n)
    \/ Tick
    \/ Terminated

\* Specification with weak fairness for temporal properties
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ \A n \in Nonces: WF_vars(SysUnlink(n))

-------------------------------------------------------------------------
\* CRITICAL SAFETY INVARIANTS

\* 1. NoDoubleExecution: No two workers ever execute the same receipt/nonce.
NoDoubleExecution ==
    \A e1, e2 \in executedActions : (e1.nonce = e2.nonce) => (e1 = e2)

\* 2. NoExecutionAfterExpiry: No action ever executes if the logical clock exceeds receipt.expires_at
NoExecutionAfterExpiry ==
    \A e \in executedActions : e.time <= receipts[e.nonce].expires_at

\* 3. VFS_Consistency: Inodes are never corrupted, double-allocated, or referenced while dangling.
VFS_Consistency ==
    \A n1, n2 \in Nonces : 
        (n1 /= n2 /\ vfs[n1].exists /\ vfs[n2].exists) => (vfs[n1].inode_id /= vfs[n2].inode_id)

\* 4. NoStaleLockLeak: Nonces whose receipts are expired are eventually unlinked by the cleaner.
Expired(n) == receipts[n].expires_at < clock
FileUnlinked(n) == ~vfs[n].exists

NoStaleLockLeak == 
    \A n \in Nonces : Expired(n) ~> FileUnlinked(n)

\* Symmetry breaking to avoid state explosion
Symmetry == Permutations(Workers) \cup Permutations(Nonces)

=============================================================================