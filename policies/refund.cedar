// Gate 2 policy layer (Cedar): readable, analyzable authorization rules.

// Allow refunds only when the receipt is PROVED, within amount cap, and key is present.
permit (
  principal == Agent::"proposer",
  action == Action::"payment.refund",
  resource
)
when {
  context.verdict == "PROVED" &&
  context.amount <= resource.max_amount &&
  context.idempotency_key != ""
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
