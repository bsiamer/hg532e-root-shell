# Timeline

Chronological log, 2026-11-27. Times are approximate, UTC/CET.

## Phase 1 — access

- SSH to the lab host `box` (Debian 12, 192.168.1.78) as root; working directory `/home/noe/Projects/hg532e`.
- `box` initially on the home Wi-Fi `ALHN-3A69`; joined `DJAWEB_74819` → `wlp2s0 192.168.1.2`.
- Before the owner's factory reset, `DJAWEB_74819` did not exist; `DJAWEB_nointernet` (open) did. After the reset the SSID appeared and the supplied PSK worked.
- Web UI login reverse-engineered: `POST /index/login.cgi`, `Password = base64(sha256hex(password))`, with client-side cookies (`Language`, `LoginTimes`, `FirstMenu`, `SecondMenu`, `ThirdMenu`) and a `Referer`; returns `SessionID_R3`.
- Full port scan from `box`: 22 Dropbear, 23 ATP CLI, 53 DNS, 80 ASP UI, 443 SSLv3 + POODLE, 1900/udp UPnP. 37215 closed at that moment.
- Config export `downloadconfigfile.conf` decrypted offline (AES-128-CBC, static key/IV) → admin/user/CLI/PPPoE/TR-069 credentials.

## Phase 2 — dead ends

- HG655b lineage theory disproved (string absent from all firmware).
- Telnet hidden-account login fails (`!` stripping, then password rejection), lockout after 3 tries.
- Config repack blocked by RSA-signed import.
- `diag.cgi`/`ddns` injection claims refuted.
- `/var/pingres.txt` read channel blocked by the CGI's process check and by children being reaped.
- TR-064 `DeviceConfig` actions unreachable.
- Web login lockout after many sessions; cleared by reboot.

## Phase 3 — exploit

- 37215 open after a reboot; `POST /ctrlt/DeviceUpgrade_1` returns `401 Digest`.
- Admin Digest passes HTTP auth but the SOAP dispatcher rejects the action.
- Firmware strings (`bin/upnp`, `etc/upnp/DevUpg.xml`) reveal the real service URN and the `upg` command template.
- The public PoC's hardcoded `dslf-config` Digest returns `200 UpgradeResponse`.
- Timing proof: baseline 0.069 s vs `$(sleep 5)` 5.090 s.
- The daemon is single-threaded; a foreground ping wedged it, requiring a reboot (web `reboot.cgi`).

## Phase 4 — shell

- `/bin/sshd -p 2222` started through the injection; daemonises and survives.
- SSH requires legacy KEX; `!!Huawei` / `@HuaweiHgw` authenticates but lands in the ATP CLI.
- ATP CLI has no shell escape.
- Bind-mount of a `/bin/sh` script over `/bin/cli` turns the login into a shell.
- First success, then a reboot test exposed two issues: the script lost its execute bit, and mount+sshd must share one injection.
- Final: `Uid: 0 0 0 0`, kernel `2.6.21.5`, shell commands execute.

## Phase 5 — persistence and documentation

- Host-side systemd timer re-applies the atomic payload every 60 s; tested with a real reboot (shell back in ~50 s).
- All findings, dead ends and evidence recorded in the engagement database; this repository written up.
