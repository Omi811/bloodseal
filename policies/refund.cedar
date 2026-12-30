// Gate 2 policy layer (Cedar): readable, analyzable authorization rules.

// Allow refunds only when proved, within cap, key present, business window (09-21), and velocity < 3.
permit (
  principal == Agent::"proposer",
  action == Action::"payment.refund",
  resource
)
when {
  context.verdict == "PROVED" &&
  context.amount <= resource.max_amount &&
  context.idempotency_key != "" &&
  context.hour >= 9 && context.hour < 21 &&
  context.recent_refunds < 3
};

// Always permit read-only ledger inspection under a valid receipt.
permit (
  principal == Agent::"proposer",
  action == Action::"ledger.read",
  resource
)
when {
  context.verdict == "PROVED"
};

// Hard forbid destructive filesystem or shell actions regardless of any other rule.
forbid (
  principal,
  action in [Action::"fs.delete", Action::"shell.exec"],
  resource
);
