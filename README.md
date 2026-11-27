# HG532e: from an encrypted config export to a persistent root shell

A technical report on a Huawei HG532e ADSL router shipped by Algérie Télécom (SSID `DJAWEB_*`), firmware **V100R001C176B011**, hardware **HG532EAM1HG530ERRAMVER.B**.

Everything here was done on the author's own device, on an isolated lab segment. No third-party system was touched.

---

## TL;DR

1. **The config export is decryptable.** `downloadconfigfile.conf` is AES-128-CBC with a static key/IV and zero padding. It yields the web admin password, the Wi-Fi PSK, PPPoE and TR-069 credentials.
2. **CVE-2017-17215 works, but not the way the public PoCs say.** The service is `urn:www-huawei-com:service:DeviceUpgrade:1`, and the `admin` Digest is accepted at HTTP level yet rejected by the SOAP dispatcher. The hardcoded `dslf-config` Digest from the public PoC is what actually gets through.
3. **Execution is root, but blind.** One command per HTTP request, no stdout, no session.
4. **The hidden `!!Huawei` account works over SSH, not telnet.** The ATP CLI's line reader strips `!`, so over telnet the username silently becomes `Huawei`. Over SSH the literal `!!Huawei` authenticates.
5. **Root shell:** start `/bin/sshd -p 2222` through the injection, bind-mount a tiny `/bin/sh` script over `/bin/cli`, then log in as `!!Huawei`. Two non-obvious requirements: the script must be `chmod 755`, and the mount plus the sshd start must happen in the *same* injection.
6. **Persistence:** a systemd timer on a LAN host re-applies the chain after every reboot. The router's firmware is untouched.

---

## What did not work

All documented with evidence in [`docs/DEAD-ENDS.md`](docs/DEAD-ENDS.md):

- The HG655b firmware-lineage theory — the string is not in the firmware at all.
- Telnet login with `!!Huawei` or `Huawei`.
- Repacking and re-importing the config — the import path verifies an RSA-1024 signature.
- The `diag.cgi` / `ddns.cgi` command-injection leads — both refuted by independent testing.
- A read channel through `/var/pingres.txt` and `ReadTracePingRes.cgi`.
- TR-064 `DeviceConfig` actions (`GetSecurityPort`, `SetServiceMode`).
- Keeping background processes alive (`setsid`/`nohup` absent; children are reaped).
- Dirty COW — kernel 2.6.21.5 is below the affected range.

---

## Repository layout

```
README.md                  this file
docs/REPORT.md             full technical report (findings, root cause, repro)
docs/DEAD-ENDS.md          every failed path, with evidence
docs/TIMELINE.md           chronological log of the engagement
tools/decrypt_config.py    decrypt/encrypt the config export
tools/cve_2017_17215.py    single-shot command execution on :37215
tools/persist/             the auto-restore script and systemd units
artifacts/                 config export (encrypted + decrypted), scan summary
```

---

## Target

| | |
|---|---|
| Product | Huawei HG532e |
| Firmware | V100R001C176B011 (Algérie Télécom / DJAWEB customization) |
| Hardware | HG532EAM1HG530ERRAMVER.B |
| SoC | Ralink RT63365E, 500 MHz, MIPS 34Kc, big-endian |
| RAM / Flash | 32 MB / 4 MB SPI (W25Q32) |
| Kernel | Linux 2.6.21.5 (gcc 4.3.4, built 2013-04-10) |
| LAN | 192.168.1.1 |
| Services | 22 sshd, 23 ATP CLI, 53 DNS, 80 ASP UI, 443 SSLv3 (POODLE), 37215 UPnP/TR-064, 1900/udp |

Flash layout: `mtd0 boot` (64 KB), `mtd1 flag` (4 KB), `mtd2 main` (880 KB kernel), `mtd3 mainfs` (2652 KB squashfs). `/var`, `/tmp`, `/mnt` are tmpfs; nothing writable survives a reboot.

---

## Reproduction outline

1. Join the router's LAN, open the web UI (`admin` + label password) or read the decrypted export.
2. Download `/html/management/downloadconfigfile.conf`, decrypt it with `tools/decrypt_config.py`.
3. POST to `http://192.168.1.1:37215/ctrlt/DeviceUpgrade_1` using `tools/cve_2017_17215.py`.
4. Use the injection to start `/bin/sshd -p 2222` and bind-mount a shell script over `/bin/cli` (single payload).
5. SSH as `!!Huawei` with legacy KEX (`diffie-hellman-group1-sha1`).
6. Optional: install `tools/persist/` on an always-on LAN host.

---

## Notes on the included credentials

The decrypted config and the export are included **intentionally**, at the author's request, because they are the core evidence of the config-crypto finding. They contain the web admin password, Wi-Fi PSK, PPPoE and TR-069 credentials, and the device serial/MAC. The device credentials are rotated after publication.

The AES key/IV are firmware-wide constants, not per-device secrets.

## Authorization

Owner-authorized testing of a personally owned, end-of-life device on a private LAN. CVE-2017-17215 is public since 2017. Do not point any of this at equipment you do not own.
