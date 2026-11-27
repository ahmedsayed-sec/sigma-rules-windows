# sigma-rules-windows

A few [Sigma](https://github.com/SigmaHQ/sigma) detection rules for common Windows attacker behaviour, written in the vendor-neutral Sigma format so they can be converted to Splunk, Elastic, Microsoft Sentinel and others with `sigma-cli`.

These are small, readable rules I wrote to practise detection engineering. They are not a replacement for the community rule set in the SigmaHQ repository, which is larger and heavily reviewed. Status is `experimental` on purpose: test and tune them in your environment before alerting on them.

## Rules

| File | Detects | ATT&CK | Level |
|------|---------|--------|-------|
| `win_susp_powershell_encoded_command.yml` | PowerShell with encoded command or download cradle | T1059.001, T1027 | medium |
| `win_susp_lsass_dump_comsvcs.yml` | LSASS dump through `comsvcs.dll` MiniDump | T1003.001 | high |
| `win_susp_log_clearing_wevtutil.yml` | `wevtutil cl` log clearing | T1070.001 | high |
| `win_susp_vssadmin_delete_shadows.yml` | Shadow copy deletion (ransomware precursor) | T1490 | high |
| `win_susp_new_local_admin_net_localgroup.yml` | `net localgroup administrators ... /add` | T1098 | medium |
| `win_susp_psexec_service_install.yml` | PsExec-style service install (event 7045) | T1569.002 | medium |

## Convert to your SIEM

```bash
pip install sigma-cli
sigma plugin install splunk
sigma convert -t splunk -p splunk_windows win_susp_lsass_dump_comsvcs.yml
```

Pick the backend and pipeline that match your log source (for example `splunk_windows`, `sysmon`, or an Elastic or Sentinel backend). The conversion output depends on the pipeline, so review it before use.

## Validate locally

```bash
pip install pyyaml
python3 validate.py
```

`validate.py` checks required fields, UUID format, level and status values, tag shape and that the `condition` only refers to selections that exist. For the full spec check use `sigma check` from `sigma-cli`.

## Tuning notes

- Rules that match on command lines need process creation logging with command line (Sysmon event 1 or Security 4688 with the policy enabled).
- Management and deployment tools produce many of the false positives. Add filters for your known tools instead of weakening the rule.
- Test with benign lab activity (Atomic Red Team has tests for most of these techniques) before enabling.

MIT licensed.
