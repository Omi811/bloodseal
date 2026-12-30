// Gate 2 (Quint / modern TLA+): Distributed webhook & timeout retry spec.
module refund_dist {
  pure val INITIAL_CHARGED = 100
  pure val KEYS = Set("k0", "k1")

  var refunded: int
  var seen: Set[str]
  var inFlight: Set[{ key: str, amount: int }]

  action init = all {
    refunded' = 0,
    seen' = Set(),
    inFlight' = Set(),
  }

  // Client or rail submits a refund (can be duplicated or retried after timeout).
  action sendRefund(k: str, amt: int): bool = all {
    k.in(KEYS),
    amt == 50,
    inFlight' = inFlight.union(Set({ key: k, amount: amt })),
    refunded' = refunded,
    seen' = seen,
  }

  // Idempotent processor handles any in-flight event (including duplicates).
  action deliver(msg: { key: str, amount: int }): bool = all {
    msg.in(inFlight),
    if (msg.key.in(seen) or refunded + msg.amount > INITIAL_CHARGED) all {
      refunded' = refunded,
      seen' = seen,
    } else all {
      refunded' = refunded + msg.amount,
      seen' = seen.union(Set(msg.key)),
    },
    inFlight' = inFlight, // keep message to model arbitrary duplicate redelivery
  }

  action step = any {
    nondet k = KEYS.oneOf()
    sendRefund(k, 50),
    nondet m = inFlight.oneOf()
    deliver(m),
  }

  // Safety invariant: total refunded never exceeds charged across all reorderings/retries.
  val neverOverRefunded = refunded <= INITIAL_CHARGED
}
