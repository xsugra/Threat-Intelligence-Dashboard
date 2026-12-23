# Roadmap

Ranked by how much each would help someone triaging a host, against its cost.

## Worth doing next

1. **Process context.** SHA-256 of the executable, code signature, parent process and command
   line. An unsigned file in a temporary folder says more than any blocklist. Medium.
2. **Beacon detection.** Score how regular the connections of a process are. Finds command and
   control servers no list knows yet. Needs per-connection times and tuning. Medium.
3. **Host names.** Local DNS cache or an opt-in reverse lookup. "CDN address" becomes
   "this site". Medium; differs per operating system.
4. **Alerts.** A desktop notification or webhook when a new hostile endpoint appears. Small.

## Useful for teams

5. **MISP and OpenCTI.** Push the indicators that the STIX export already produces. Medium.
6. **Own lists.** Import a CSV or STIX file of indicators, and an allowlist by network. Small.
7. **Import other machines.** Read `ss`, `netstat` or Zeek `conn.log` output, so evidence from
   a host without the tool can be triaged too. Medium.
8. **MITRE ATT&CK labels.** Only where evidence supports them, such as T1071 or T1090.003. Small.

## Deliberately not planned

- **Automatic blocking.** Lists contain shared addresses; one false match cuts off a real service.
- **Remote access.** Needs accounts, TLS and an audit trail. Use an SSH tunnel instead:
  `ssh -L 8787:127.0.0.1:8787 host`.
- **Verdicts by a language model.** Evidence here has to be checkable.
