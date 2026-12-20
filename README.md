# scopecheck

[![Scopecheck tests](https://github.com/etiennematisse/scopecheck/actions/workflows/tests.yml/badge.svg)](https://github.com/etiennematisse/scopecheck/actions/workflows/tests.yml)

Check proposed IPv4 and IPv6 targets against a written engagement scope before a security exercise. The CLI reads two local files and explains each decision. It makes no network requests.

## Run the demo

From the repository directory with Python 3.12:

```sh
python -m pip install -r requirements.txt
python scopecheck.py --scope engagement.yml --targets targets.txt
```

| Target | Decision | Reason |
| --- | --- | --- |
| 192.0.2.18 | IN SCOPE | The approved /24 covers the address. |
| 192.0.2.40 | EXCLUDED | The address has an explicit exclusion inside that /24. |
| 198.51.100.7 | NEEDS REVIEW | No approval covers this address. |

The demo exits with code **1** because two entries require attention.

## Write a scope file

Use YAML lists named `approved` and `excluded`. Both are required. An empty list is written as `[]`. Each entry can be an IP address or a CIDR network with its host bits clear. Put one proposed address or network per line in the targets file. Blank lines and comments beginning with `#` are allowed.

```yaml
approved:
  - 192.0.2.0/24
excluded:
  - 192.0.2.40
```

Exclusions take precedence regardless of file order. If a proposed subnet contains even one excluded address, the whole request is marked **EXCLUDED**. Otherwise its entire range must be covered by approvals to pass. Adjacent approvals can cover a request together. The decision describes only the IP rules supplied in the file. Engagement dates and permitted activities belong in the written rules of engagement.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Every target is in scope. |
| 1 | At least one target is excluded or needs review. |
| 2 | Invalid arguments, an unreadable file, or invalid input. |

Run `python -m unittest -v` for the regression suite.
