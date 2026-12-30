-- Gate 2 (Lean 4, Feature #8): Unbounded invariants beyond finite model checking.
-- Proves refund safety, exact conservation (zero lost paise/cents), idempotency,
-- and induction over ANY arbitrary sequence of refund requests.

structure Ledger where
  charged : Nat
  refunded : Nat
  seenKeys : List String
  inv : refunded ≤ charged

def Ledger.remaining (s : Ledger) : Nat := s.charged - s.refunded

def applyRefund (s : Ledger) (key : String) (amount : Nat) : Ledger :=
  if _hSeen : key ∈ s.seenKeys then
    s
  else if hOk : s.refunded + amount ≤ s.charged then
    { charged := s.charged
      refunded := s.refunded + amount
      seenKeys := key :: s.seenKeys
      inv := hOk }
  else
    s

def applyAll (s : Ledger) : List (String × Nat) → Ledger
  | [] => s
  | (k, amt) :: rest => applyAll (applyRefund s k amt) rest

-- Theorem 1: No single refund or duplicate webhook ever over-refunds.
theorem no_over_refund (s : Ledger) (key : String) (amount : Nat) :
    (applyRefund s key amount).refunded ≤ s.charged := by
  unfold applyRefund
  split
  · exact s.inv
  · split
    · assumption
    · exact s.inv

-- Theorem 2: Replaying an already-seen idempotency key is strictly a no-op.
theorem duplicate_is_noop (s : Ledger) (key : String) (amount : Nat)
    (h : key ∈ s.seenKeys) :
    applyRefund s key amount = s := by
  simp [applyRefund, h]

-- Theorem 3: Exact conservation — refunded + remaining = charged (zero lost units).
theorem partial_refund_conserves_total (s : Ledger) (key : String) (amount : Nat) :
    (applyRefund s key amount).refunded + (applyRefund s key amount).remaining = s.charged := by
  unfold Ledger.remaining applyRefund
  split
  · exact Nat.add_sub_cancel' s.inv
  · split
    · rename_i hOk; exact Nat.add_sub_cancel' hOk
    · exact Nat.add_sub_cancel' s.inv

-- Theorem 4: Charged total is immutable across any refund operation.
theorem charged_immutable (s : Ledger) (key : String) (amount : Nat) :
    (applyRefund s key amount).charged = s.charged := by
  unfold applyRefund
  split
  · rfl
  · split <;> rfl

-- Theorem 5: Induction over ANY arbitrary list of (key, amount) refund requests.
theorem multi_key_no_over_refund (s : Ledger) (reqs : List (String × Nat)) :
    (applyAll s reqs).refunded ≤ s.charged := by
  induction reqs generalizing s with
  | nil => exact s.inv
  | cons hd tl ih =>
    have hStep := charged_immutable s hd.1 hd.2
    have hNext := ih (applyRefund s hd.1 hd.2)
    simpa [applyAll, hStep] using hNext
