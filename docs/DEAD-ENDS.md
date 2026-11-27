# Dead ends

Every path that did not work, what was tried, and the evidence. Kept deliberately — the failures are half the engagement.

---

## D1. The HG655b firmware-lineage theory

**Hypothesis.** The firmware is derived from the HG655b and reused across the family, so HG655b credentials/exploits should transfer.

**What was checked.**
- `nmap -sV` fingerprints the telnet service as "Huawei HG655b DSL router telnetd".
- Ver B SPI dump and public HG532e firmware were extracted and grepped.

**Result.** The string `HG655b` does not occur in the telnetd binary, the rootfs, or the full 4 MB dump. The nmap match is heuristic fingerprinting, not a banner. HG532e is Ralink RT63365E; HG655b is Broadcom BCM63xx — different SoC families, no shared image.

**Lesson.** Service fingerprints are guesses. Grep the actual binary before building a theory on it.

---

## D2. Telnet login with the hidden account

**Tried.** `!!Huawei` / `@HuaweiHgw`, then `Huawei` / `@HuaweiHgw`, then `\!\!Huawei` / `@HuaweiHgw` on port 23.

**Result.**
- `!!Huawei` → `Login incorrect!` before the password prompt.
- `Huawei` → password prompt, then `Login incorrect. Try again.`
- Escaped form → same rejection.
- Three failures trigger a one-minute lockout.

**Cause.** The ATP CLI's line reader strips `!`, so the literal account name cannot be typed over telnet. The same credentials work over SSH.

**Lesson.** The same account can be usable on one transport and not another because of input handling, not auth.

---

## D3. Repacking and re-importing the configuration

**Idea.** Decrypt the config, add a known CLI password or user, re-encrypt, upload via `/html/management/cfgfile.asp`.

**What was found.**
- The 144-byte header has no CRC/length/hash field.
- The import path in `libcfmapi.so` calls `rsa_verify` (`ATP_CFM_ExtDigVerifyCfg`); export calls `rsa_sign`.
- Attempts to verify with `root.pem`, `servercert.pem`, `handy_rsa_key` and PKCS1v15/PSS over multiple XML offsets failed.
- The signing private key is not in the rootfs.

**Result.** A structurally valid repack was produced (only the `X_Cli` hash changed) but it cannot be signed; import would reject it. Not uploaded.

**Lesson.** "Encrypted" and "signed" are separate obstacles. The signature is the wall.

---

## D4. `diag.cgi` / `ddns.cgi` command injection

**Claim (from a small model's recon).** `POST /diag.cgi?ping` with an `ipaddr` parameter and output read via `/command.cgi?cat+<file>`; also a `ddns.cgi?add_glb` sink.

**What was tested.** Both unauthenticated and authenticated requests; the claimed parameters; `$(id)`, `;id`, and timing payloads.

**Result.**
- `/diag.cgi?ping` and `/diag.cgi?traceroute` return the 656-byte redirect page. They do not exist.
- The real endpoints are `/html/management/StartTracePingCmd.cgi` and `/html/management/ReadTracePingRes.cgi`, and they work.
- The address is passed to `ping` as a single argv element (`127.0.0.1 -c 1` is printed verbatim as the target), so `;`/`$()` are not interpreted.
- The claimed `ddns.cgi?add_glb` does not exist; the real add is `addcfg.cgi`.

**Lesson.** Verify recon from a weak model before building on it. Two of its three "RCE sinks" were invented.

---

## D5. Read channel via `/var/pingres.txt`

**Idea.** The diagnostic CGI runs `ping %s -c 4 > /var/pingres.txt` and `ReadTracePingRes.cgi` reads it back. As root, write any file there and fetch it.

**What happened.**
- Writes to `/var/pingres.txt` succeed (3 s delay test after `&& sleep`).
- `ReadTracePingRes.cgi` returns `no_tracerouteping_process` unless a ping process is alive.
- External background pings die when the wrapper shell exits; the CGI only accepts its own.
- `setsid` is not a busybox applet and `nohup` is absent, so a detached ping could not be kept alive.
- `/var/pingres.txt` writes from the injection context were not visible to the web server's read path.

**Result.** Dead as a general read channel. The diagnostic *output* channel still works for the CGI's own ping, which is only useful for the CGI's own command.

---

## D6. TR-064 `DeviceConfig` actions

**Idea.** `GetSecurityPort` / `SetServiceMode` might unlock a service shell.

**Tried.** `/ctrlt/DeviceConfig_1` and `/ctrlt/DeviceConfig` with `urn:www-huawei-com:service:DeviceConfig:1`, both `GetSecurityPort` and `GetServiceMode`, several auth variants.

**Result.** `401`/SOAP `401` in all cases. The service scpd (`etc/upnp/DevCfg.xml`) exists in the firmware, but the action is not dispatchable with the shapes tried.

---

## D7. Keeping a background process alive from the injection

**Tried.** `&`, `setsid`, `nohup`, double-fork shell tricks, FIFO reverse shells, `busybox nc -l`, `busybox telnetd`, an `inetd` config file.

**Result.**
- `setsid` and `nohup` are not present.
- Background children are killed when the wrapper shell exits.
- `nc`, `httpd`, `telnetd` applets are absent; `/bin/telnetd` exists but is designed to be spawned by an inetd that is not running.
- Only self-daemonising binaries survive — which is why `sshd` worked.

---

## D8. Dirty COW (CVE-2016-5195)

**Idea.** Escalate from the exec context with a COW race.

**Result.** Not needed and not applicable: the exec context is already uid 0, and the kernel is 2.6.21.5, below the 2.6.22–4.8.3 affected range. Recorded here only because it was part of the plan.

---

## D9. Web UI login lockout

**Observation.** After many logins in a short window, `POST /index/login.cgi` stops returning `Set-Cookie: SessionID_R3` and returns the redirect page instead, even with correct credentials. A reboot clears it.

**Cause.** Session cap or short lockout; not investigated further.

**Workaround.** Reboot (web `reboot.cgi`, or the 37215 injection with `/bin/busybox reboot`).

---

## D10. Using `upg`'s download as a channel

**Observation.** The injected command accepts a `NewDownloadURL`, but `upg` never fetched it — a listener on the LAN saw no request. The download step either fails early or uses a path/interface that cannot reach the LAN client.

**Consequence.** No file upload/download channel; only the injected command itself runs.

---

## D11. Web CGI `excutecmd.cgi`

**Observation.** The web binary contains `excutecmd.cgi`, `excutecmdfordiagnose.cgi`, `getfile.cgi` and `webGetExcuteCmdResult`, which look like direct command/file endpoints.

**Tried.** `GET`/`POST` at `/cgi-bin/...`, `/...`, `/html/management/...`, with `cmd`, `command`, and empty bodies.

**Result.** `404` for GET; `200` with the generic `ErrInfo 1074266212` (invalid parameters) for POST. The parameter schema was not recovered. Potentially interesting, but unexploited here.
