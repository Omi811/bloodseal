// Gate 1 (BAML): Typed AI proposal contract for BloodSeal.
// Replaces brittle prompt strings with strictly typed output before Gate 2 verifies it.

enum Cap {
  LedgerRead @alias("ledger.read")
  PaymentRefund @alias("payment.refund")
}

class RefundProposal {
  spec string
  enforce_idempotency bool
  declared_caps Cap[]
  max_amount int
  rationale string
}

function ProposeRefundFix(
  spec: string,
  previous_code: string,
  counterexample: string
) -> RefundProposal {
  client "openai/gpt-4o-mini" // swap to Gemini / Claude / Ollama without changing downstream gates
  prompt #"
    You are Gate 1 (untrusted proposer) inside BloodSeal.
    The Blood verifier rejected the previous refund handler with this counterexample:
    {{ counterexample }}

    Spec: {{ spec }}
    Previous logic:
    {{ previous_code }}

    Return a minimal fixed RefundProposal that guarantees:
    1. Duplicate idempotency keys are no-ops.
    2. Total refunded never exceeds charged.
    3. Only strictly necessary capabilities are declared.

    {{ ctx.output_format }}
  "#
}
