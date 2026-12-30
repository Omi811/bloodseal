-- Gate 2 (Lean 4): Infinite mathematical proof beyond Blood's finite 2-key model.
-- Proves `s.refunded <= s.charged` holds for ALL Nat balances and ALL keys forever.

structure Ledger where
  charged : Nat
  refunded : Nat
  seenKeys : List String
  inv : refunded ≤ charged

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

-- Theorem 1: No sequence of refunds or duplicate webhooks ever over-refunds.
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
