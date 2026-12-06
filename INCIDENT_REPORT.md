# Incident Report – Sembaruthi Pharmacy (`pharm-web01`)

**To:** Arul Selvam, Managing Director, Sembaruthi Pharmacy

## Summary

Between 17 and 19 November 2026, `pharm-web01` suffered a confirmed SSH compromise and web data exposure. On 17 November at 22:14 IST, `203[.]0[.]113[.]77` probed the shop and downloaded a database backup. On 18 November at 02:19 IST, `203[.]0[.]113[.]45` (the sender IP of phishing email `mail1.eml`) logged in as `backup`, created `support`, and archived shop configuration files.

## Timeline

| First | Last | Source | IP | Activity | Count | Detail |
|---|---|---|---|---|---|---|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | /.env |
| 2026-11-17 22:14:58 | 2026-11-17 22:15:06 | web | 203.0.113.77 | GET 500 | 3 | /product?id=1%27%20OR%20%271%27=%271 |
| 2026-11-17 22:15:10 | 2026-11-17 22:15:14 | web | 203.0.113.77 | GET 400 | 2 | /static/../../../../etc/passwd |
| 2026-11-17 22:15:18 | 2026-11-17 22:19:31 | web | 203.0.113.77 | GET 200 | 3 | /search?q=%3Cscript%3Ealert(1)%3C/script%3E |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | root |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | backup |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | sudo | 1 | /usr/sbin/useradd -m -s /bin/bash support |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | new_user | 1 | support |
| 2026-11-18 02:22:05 | 2026-11-18 02:24:10 | auth | - | sudo | 2 | /usr/bin/passwd support |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | support |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | /usr/bin/systemctl restart nginx |

Row 11 (`10:05:12`, `systemctl restart nginx`) is **not** part of the attack: `auth.log` shows `arul` logged in via `publickey` from internal IP `10[.]20[.]0[.]11` at `09:41:34`. Row 9 (`count 2`) groups `sudo /usr/bin/passwd support` (`02:22:05`) and `sudo /usr/bin/tar czf /tmp/.c.tgz /var/www/shop/config` (`02:24:10`).

## Impact

Via `autoindex on`, `203[.]0[.]113[.]77` listed `/backup/` and downloaded `/backup/shop_db_2026-11-15.sql.gz` (HTTP 200, 48,213,112 bytes), exposing customer and prescription records. SQL probes caused HTTP 500 errors without confirmed extraction. Over SSH, `203[.]0[.]113[.]45` obtained `sudo` root access as `backup`, created user `support` (UID 1007), archived `/var/www/shop/config` to `/tmp/.c.tgz`, and logged in as `support`. Two credential-stuffing IPs (`198[.]51[.]100[.]53`, `198[.]51[.]100[.]58`) also logged into `/api/login`.

## Containment

Within the first hour, block `203[.]0[.]113[.]45`, `203[.]0[.]113[.]77`, and the 12 credential-stuffing IPs; lock `backup` and `support`; terminate active SSH sessions; disable `/backup/` access; and preserve logs plus `/tmp/.c.tgz`.

## Eradication and recovery

Remove `support` and `/tmp/.c.tgz`, audit `sudoers`, SSH keys, and cron jobs, rotate all server, database, and affected customer passwords, enforce `PasswordAuthentication no`, `PermitRootLogin no`, and `autoindex off`, and parameterize `/product?id=`.

## Lessons learned

Disable SSH password authentication and public `/backup/` listing first, rate-limit `/api/login`, use a 10-failure/5-minute SSH brute-force rule, and train staff to spot look-alike domains even when SPF/DKIM/DMARC pass.
