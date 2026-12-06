# Bug review notes (AI-assisted working draft)

These six changes are present in the helper module. The last column is a suggested student verification step, not a claim that the student has performed it. Replace it with your actual method after reproducing the tests.

| # | Function | What goes wrong | Cause in the code | Fix | How I found it (student to complete) |
|---|---|---|---|---|---|
| 1 | parse_syslog_ts | Single-digit dates with padding fail | split(" ") creates empty fields | split() | Try a padded date and inspect the result. |
| 2 | is_private_ip | Some non-private addresses beginning with 10 are misclassified | startswith("10") | Compare first octet with integer 10 | Check 100.64.0.1 and 10.20.0.31. |
| 3 | defang | Only the first dot is replaced | replace count of 1 | Replace every dot | Compare a domain with several dots. |
| 4 | shannon_entropy | Entropy uses wrong logarithm base | log10 rather than log2 | Use log2 | Check two equally probable symbols (1 bit). |
| 5 | roundup | CVSS can round downward | round(x, 1) | Use scaled integer rounding up | Check 4.02 and the near-integer boundary. |
| 6 | cvss_severity | 9.0 wrongly labelled High | <= 9.0 boundary | Use < 9.0 | Compare 8.9 and 9.0. |
