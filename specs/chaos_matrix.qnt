// Feature #9 (Quint): 3-service chaos matrix (payment_rail + ledger + email_worker)
// with dropped ACKs, out-of-order redelivery, and clock skew.
module chaos_matrix {
  pure val INITIAL_CHARGED = 100
  pure val KEYS = Set("k0", "k1")

  var refunded: int
  var clock: int
  var processedKeys: Set[str]
  var emailedKeys: Set[str]
  var railQueue: Set[{ key: str, amount: int, sentAt: int }]
  var emailQueue: Set[str]
  var droppedAcks: int

  action init = all {
    refunded' = 0,
    clock' = 9,
    processedKeys' = Set(),
    emailedKeys' = Set(),
    railQueue' = Set(),
    emailQueue' = Set(),
    droppedAcks' = 0,
  }

  // Rail enqueues refund (possibly duplicated or carrying skewed timestamp).
  action railEnqueue(k: str): bool = all {
    k.in(KEYS),
    railQueue' = railQueue.union(Set({ key: k, amount: 50, sentAt: clock })),
    refunded' = refunded,
    clock' = clock,
    processedKeys' = processedKeys,
    emailedKeys' = emailedKeys,
    emailQueue' = emailQueue,
    droppedAcks' = droppedAcks,
  }

  // Ledger processes message idempotently; ACK may drop (leaving msg in railQueue).
  action ledgerHandle(msg: { key: str, amount: int, sentAt: int }, dropAck: bool): bool = all {
    msg.in(railQueue),
    if (msg.key.in(processedKeys) or refunded + msg.amount > INITIAL_CHARGED) all {
      refunded' = refunded,
      processedKeys' = processedKeys,
      emailQueue' = emailQueue,
    } else all {
      refunded' = refunded + msg.amount,
      processedKeys' = processedKeys.union(Set(msg.key)),
      emailQueue' = emailQueue.union(Set(msg.key)),
    },
    railQueue' = if (dropAck) railQueue else railQueue.exclude(Set(msg)),
    droppedAcks' = if (dropAck) droppedAcks + 1 else droppedAcks,
    emailedKeys' = emailedKeys,
    clock' = clock,
  }

  // Email worker sends confirmation strictly once per key (deduped outbox).
  action emailSend(k: str): bool = all {
    k.in(emailQueue),
    if (k.in(emailedKeys)) all {
      emailedKeys' = emailedKeys,
    } else all {
      emailedKeys' = emailedKeys.union(Set(k)),
    },
    emailQueue' = emailQueue.exclude(Set(k)),
    refunded' = refunded,
    clock' = clock,
    processedKeys' = processedKeys,
    railQueue' = railQueue,
    droppedAcks' = droppedAcks,
  }

  // Clock skew tick inside business window 9..21.
  action tickClock(delta: int): bool = all {
    delta.in(Set(-1, 1)),
    clock + delta >= 9,
    clock + delta <= 20,
    clock' = clock + delta,
    refunded' = refunded,
    processedKeys' = processedKeys,
    emailedKeys' = emailedKeys,
    railQueue' = railQueue,
    emailQueue' = emailQueue,
    droppedAcks' = droppedAcks,
  }

  action step = any {
    nondet k = KEYS.oneOf()
    railEnqueue(k),
    nondet m = railQueue.oneOf()
    nondet drop = Set(true, false).oneOf()
    ledgerHandle(m, drop),
    nondet ek = emailQueue.oneOf()
    emailSend(ek),
    nondet d = Set(-1, 1).oneOf()
    tickClock(d),
  }

  val neverOverRefunded = refunded <= INITIAL_CHARGED
  val emailSubsetOfProcessed = emailedKeys.subseteq(processedKeys)
  val boundedClock = clock >= 9 and clock <= 20
}
