# Roadmap

Ranked by how much each would help someone triaging a host, against its cost.

## Worth doing next

1. **Beacon detection.** Score how regular the connections of a process are. Finds command and
   control servers no list knows yet. Needs per-connection times and tuning. Medium.
2. **Host names.** Local DNS cache or an opt-in reverse lookup. "CDN address" becomes
   "this site". Medium; differs per operating system.
3. **Alerts.** A desktop notification or webhook when a new hostile endpoint appears. Small.

## Useful for teams

4. **MISP and OpenCTI.** Push the indicators that the STIX export already produces. Medium.
5. **Own lists.** Import a CSV or STIX file of indicators, and an allowlist by network. Small.
6. **Import other machines.** Read `ss`, `netstat` or Zeek `conn.log` output, so evidence from
   a host without the tool can be triaged too. Medium.
7. **MITRE ATT&CK labels.** Only where evidence supports them, such as T1071 or T1090.003. Small.

## Deliberately not planned

- **Automatic blocking.** Lists contain shared addresses; one false match cuts off a real service.
- **Remote access.** Needs accounts, TLS and an audit trail. Use an SSH tunnel instead:
  `ssh -L 8787:127.0.0.1:8787 host`.
- **Verdicts by a language model.** Evidence here has to be checkable.
