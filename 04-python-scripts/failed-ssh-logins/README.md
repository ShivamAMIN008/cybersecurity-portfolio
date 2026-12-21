# Failed SSH login finder

Parses a Linux `auth.log` and reports failed SSH logins by source IP and username. A first step toward the log analysis a SOC analyst does in a SIEM.

```
python failed_ssh_logins.py sample_auth.log
```

`sample_auth.log` uses documentation IP ranges (203.0.113.0/24, 198.51.100.0/24), not real attackers.

## Ideas to extend

- Flag IPs over a threshold as likely brute force
- Output CSV for import into a SIEM
- Feed the IPs into the [ip-reputation-check](../ip-reputation-check/) script
