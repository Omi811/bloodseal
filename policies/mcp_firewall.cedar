// Gate 2 policy (Cedar): MCP tool capability firewall.

permit (
  principal == Agent::"proposer",
  action in [Action::"mcp.search", Action::"fs.read"],
  resource
)
when {
  context.verdict == "PROVED"
};

forbid (
  principal,
  action in [Action::"shell.exec", Action::"net.exfil", Action::"fs.delete"],
  resource
);
