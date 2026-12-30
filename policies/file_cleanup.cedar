// Gate 2 policy (Cedar): Safe file-cleanup agent (confirmation required before trash).

permit (
  principal == Agent::"proposer",
  action in [Action::"fs.scan", Action::"fs.trash"],
  resource
)
when {
  context.verdict == "PROVED" &&
  context.confirmed == true
};

forbid (
  principal,
  action in [Action::"shell.exec", Action::"fs.delete"],
  resource
);
