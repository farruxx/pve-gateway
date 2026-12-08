# Changelog

All notable changes to pve-gateway. Versions follow [semantic versioning](https://semver.org/); the version is
`VERSION` in `pve-gateway.py`. The **Update** button in Settings (and `pve-gateway update`) installs the latest version
from GitHub and shows the entries below that are newer than the installed one.

## 1.22.2 - 2026-12-08
- Native DHCP and the DNS server: dnsmasq drops root before it reads its hosts files, so it could not read the
  reservations and names kept in `/etc/pve-gateway/` (mode 0700): "cannot read .../dhcp/<bridge>.hosts: Permission
  denied", "failed to load names from .../dns-server/hosts". DHCP then handed out pool addresses to reserved clients.
  Their files now live in `/etc/pvegw-dnsmasq/` (root-owned, 0755 / 0644, nothing secret). `/etc/pve-gateway` stays
  0700 for keys, the password hash and backups. Existing configs move there by themselves on the first start after
  the update. The instances run as an explicit user (`user=dnsmasq`).
- Every start and reload is verified: the hosts file must be readable as that user (`runuser`), and dnsmasq must log
  that it loaded it. DHCP that did not load its reservations is stopped instead of serving without them, also at boot
  (`ExecStartPre` check). Debug has a check per instance and lists the files with their modes; the watchdog re-applies
  an instance that failed to load its files.
- `dev/test_dnsmasq_privdrop.py`: a regression test with the real dnsmasq and real privilege dropping, for a Linux
  test host. New mock scenario `dnsmasq-perms`.

## 1.22.1 - 2026-12-07
- WireGuard: tunnels that version 1.15 and older lost from the list (a service restart dropped a running tunnel from
  the config while its interface kept running) are shown on the VPN tab and in Debug, and **Adopt** takes them back:
  the tunnel, its peers (names from the config comments), preshared keys and site networks are rebuilt from the
  running config, without restarting the tunnel (`wg syncconf`). Peer private keys still stored by pve-gateway are
  matched by public key, so device configs can be downloaded again. Interfaces made outside pve-gateway are listed
  and left alone.
- A tunnel that is new to the config but already runs with the same address is synced instead of restarted.
- New mock scenario `wg-lost`.

## 1.22.0 - 2026-12-07
- DNS server for guests on the Network tab: a caching dnsmasq (`pvegw-dns.service`) on the addresses of the bridges
  you choose, separate from the DHCP instances (they keep `port=0`). Upstream servers (default: the host's),
  cache size, conditional forwarding (`domain = server`, reverse zones too), local records, a local domain, and the
  hostnames of native DHCP reservations (reloaded without a restart when reservations change).
- DNS redirect per bridge: guests' DNS to other servers is answered by this one (`gw:dns` DNAT in `PVEGW_PRE`).
- Checks: refuses the WAN bridge (open resolver) unless allowed, a loop to itself, and other programs on port 53
  (all addresses, or ours); `dnsmasq --test` before applying. The host firewall lets DNS in on these bridges.
- A lookup test on the tab and a health check (a real query) in Debug, plus the config, names and journal.
- Native DHCP dialog: "use this host's DNS server" fills in the bridge's address.
- Backup part "DNS server"; `install.sh uninstall` removes the unit; new mock scenario `dns-port-busy`.

## 1.21.0 - 2026-12-07
- Bridge addresses on the Network tab: extra IPv4 addresses on existing bridges (a second guest network on vmbr1,
  another public IP on vmbr0). Only that one address is added or removed (`ip addr add|del`), followed by a
  gratuitous ARP; networking is never restarted and `/etc/network/interfaces` is never edited.
- Kept across reboots in `/etc/network/interfaces.d/pve-gateway` (an `iface vmbrN` stanza that ifupdown2 merges with
  the main file); pve-gateway also re-adds missing addresses at start and every few minutes (after `ifreload -a`).
- Checks before adding: the address is valid and not the network / broadcast address, not on the host already, its
  network doesn't overlap another interface's, and no other device answers ARP for it (duplicate address detection).
- Removing, disabling or changing an address, or adding one on the WAN bridge, must be confirmed within 60 s (with a
  safety backup). The address you opened the UI through, a DHCP gateway and an SNAT address can't be removed.
- Health checks (active, listed by `ifquery`) and the raw file / `ifquery` output in Debug; backup part
  "Bridge addresses"; new mock scenarios `ip-conflict`, `net-drift`, `no-ifupdown2`.

## 1.20.0 - 2026-12-07
- Native DHCP: import reservations from another DHCP server - CSV (any column order, `,` `;` or tab), JSON, XML
  (generic, and Kerio Control's `<variable name=...>` format) and dnsmasq lease files / `dhcp-host=` lines.
- Every import is previewed first: each row is marked add, update, unchanged, conflict or skip with the reason
  (bad IP / MAC, outside the subnet, network / broadcast / gateway / bridge address, duplicate IP or MAC in the file,
  IP reserved for another MAC, expired / released entry, dynamic lease). MACs are matched to the guests' NICs.
- Options: only active entries, keep existing reservations, turn leases into reservations. Only the selected rows are
  imported, after a safety backup (`pre-import`); importing the same file again changes nothing.
- XML from untrusted files is read by a small parser of pve-gateway's own: DOCTYPE, entity declarations and processing
  instructions are refused, nothing external is ever loaded or expanded (and expat is not needed).
- Export reservations (optionally with leases) as CSV, JSON or dnsmasq `dhcp-host=` lines.
- Sample import files in `dev/samples/` (dev only).

## 1.19.0 - 2026-12-07
- Native DHCP on the Network tab: DHCP for guests on an ordinary Linux bridge, without SDN. pve-gateway runs one
  dnsmasq per bridge (`pvegw-dhcp@<bridge>`, DHCP only, `port=0`), separate from Proxmox SDN's `dnsmasq@<zone>`.
  Range, exclusions, gateway, DNS servers, lease time, domain, and "only guests with a reservation".
- Reservations (MAC -> IP, hostname), leases with the guest each MAC belongs to (VM/CT, NIC), expired leases kept
  for 30 days, search by IP, MAC, hostname or VM, Reserve from a lease, Release a lease. Changing only reservations
  reloads dnsmasq (SIGHUP) instead of restarting it.
- Checks before starting: the bridge has IPv4, the range is inside its subnet and leaves out the network, broadcast,
  gateway and bridge addresses, reservations are unique, no other DHCP server on UDP 67 of this host, not the WAN
  interface (unless allowed), not an SDN VNet with DHCP; `dnsmasq --test` before anything is applied.
- "Check for other DHCP servers" sends one DHCPDISCOVER on the bridge (only when you click it) and lists who answers.
- The host firewall lets DHCP in on these bridges. Health checks and raw config, leases and journal in Debug.
- Backups: new restorable part "Native DHCP (settings and reservations)".
- New mock scenarios `dhcp-port-busy` and `rogue-dhcp`.

## 1.18.0 - 2026-12-07
- Outbound NAT on the Network tab: guests on a private network reach the internet with the host's address
  (masquerade, or SNAT to a fixed address of the outgoing interface), without a router VM. The rules live in
  pve-gateway's own chains (`PVEGW_POST`, `PVEGW_FWD`), leave traffic inside the network and replies to forwarded
  ports alone (`! --ctstate DNAT`), and come back after a reboot with the service.
- Checks before saving: the interface exists, the SNAT address is on it, the source doesn't contain the host's own
  address there (and isn't `0.0.0.0/0`), no overlap with other NAT rules or a masquerading WireGuard tunnel.
- Other tools' source NAT for the same traffic (Proxmox SDN SNAT, `post-up ... MASQUERADE`) is shown as a warning on
  the Network tab and in Debug, and never changed.
- A NAT change on the WAN interface must be confirmed within 60 s, like a firewall change. Saving shows a preview of
  the generated rules first. Health checks per rule in Debug; new connection counters per rule.
- Backups: new restorable part "Outbound NAT".
- A part that waits for confirmation and is changed again keeps waiting: confirming keeps the newest state, the
  timer goes back to the last confirmed one.
- New mock scenario `nat-foreign-overlap`.

## 1.17.0 - 2026-12-07
- Changes are now transactional. Every change to rules, domains, the firewall, fail2ban, settings, WireGuard and every
  restore goes through the same steps: check, safety backup (firewall, VPN, restore), test, apply only the parts it
  touches, verify, save. If a step fails, the parts already applied go back to the previous config, and the error
  also says when going back failed.
- The generated iptables rules are tested with `iptables-restore --test` before anything is applied.
- Keep-or-revert works for any risky change now (today: the firewall). The banner with the countdown shows on every
  tab, the timer runs on the server, and `config.json` keeps the previous value until you click Keep, so a restart
  or another change saved meanwhile can no longer persist an unconfirmed firewall.
- Safety backups before firewall and VPN changes (`pre-change`, the last 20 are kept).
- Preview: the firewall's Apply dialog lists what changes. The API answers `?dry_run=1` on these changes with the
  differences (secrets hidden), the parts it would apply, test results and generated files, and changes nothing.
- The log shows what changed (with `-v`: field by field, secrets hidden).
- Fixed: changing the web UI's allowed IPs now updates the firewall's safety rule for the UI port.
- Config, backup and nginx files are written with one atomic helper (fsync + rename).

## 1.16.0 - 2026-12-07
- WireGuard: fixes for the tunnel lifecycle (the 2026-12-02 incident: `wg-quick up wg0` exit 2 / RTNETLINK, wg0 gone,
  wg1 not started). Root causes found in the code:
  - restarting pve-gateway (for example after an update) while a tunnel was up dropped that tunnel from the config,
    because its own interface counted as a conflicting host network;
  - one failing tunnel stopped every tunnel after it from starting;
  - `wg-quick strip` errors were fed to `wg syncconf`;
  - `wg-quick up` ran next to systemd's `wg-quick@` units (boot race, "already exists");
  - keys were deleted before the apply, so a rollback had none.
- Tunnels are now run only through `systemctl` (`wg-quick@<name>`) and are never started twice. Each tunnel is applied
  on its own and only when it changed. Peer changes are synced in place with their routes; only an address change
  restarts. A failed apply restores the previous config (`<name>.conf.prev`) and state.
- Checks before saving: interfaces and conf files that pve-gateway doesn't manage (new marker line), busy UDP ports,
  AllowedIPs overlaps (other peers, tunnels, host networks, existing routes), IPv6 when it is off, peers left outside
  a changed subnet.
- Health per tunnel (VPN tab and Debug): config file, interface and administrative state, listen port, routes, systemd
  unit, last apply with error and rollback, handshakes. Optional auto-recovery with backoff (1/5/15/60 min, 6 tries a
  day, then an alert); offline peers never trigger it.
- Logs say who changed what and why, with a summary without keys and the rollback result. Private keys no longer reach
  the verbose log (`wg pubkey` input was logged before).
- Mock scenarios: `wg-up-fails`, `wg-no-module`, `wg-strip-fails`, `wg-port-busy`, `wg-unmanaged`, `wg-down`.

## 1.15.0 - 2026-11-19
- nginx hardening for the domains, in Settings > Domains (nginx): the nginx version is hidden (`server_tokens off`)
  and TLS session tickets are off (`ssl_session_tickets off`, CVE-2026-97629). Both are new defaults and can be
  turned back on; the change is checked with `nginx -t` before it is applied.
- Debug: "nginx security updates" warns when apt has newer nginx packages, and the nginx.org advisories that
  affect the installed version and a feature pve-gateway uses (HTTP/2 CVE-2026-123007 / CVE-2026-123633, TLS 1.3
  CVE-2026-118899, session tickets CVE-2026-97629, HTTPS upstreams CVE-2026-1642) are listed with the fix. For
  distro packages, which backport fixes, they are shown as hints. Mock scenario: `nginx-outdated`.

## 1.14.0 - 2026-11-19
- Settings > Domains (nginx): HTTP/2 for HTTPS domains can be turned off (it stays on by default). The nginx config
  is checked with `nginx -t` before it is applied. Debug shows the setting. Backups include it with the domains.

## 1.13.1 - 2026-11-18
- PROXY protocol port rules: nginx's stream module (a separate package on Debian, libnginx-mod-stream) is checked
  before the config is written. If it is missing, the rule dialog shows an **Install stream module** button that
  installs it and saves the rule again; an installed module that no modules-enabled file loads is loaded by
  pve-gateway's stream config. Debug and the rule test show the module state. Mock scenario: `no-stream-module`.

## 1.13.0 - 2026-11-03
- Domains: Client IP settings. X-Forwarded-For can be appended (as before), replaced with only the client IP (clients
  can't fake earlier hops) or left out; X-Real-IP can be turned off (a client-sent value is then dropped, not passed
  on); the IP can also go in an extra header such as True-Client-IP. Defaults are unchanged.
- Trusted proxies per domain: when another proxy / load balancer forwards to this host, list its IPs and header
  (default X-Forwarded-For) and nginx uses the real visitor IP for logs, the guest and "Allowed sources"
  (set_real_ip_from + real_ip_recursive). Works together with "Behind Cloudflare" when both use CF-Connecting-IP.
- Domain test: a "client IP" step that says which headers carry the IP and which proxies are trusted.
- Port rules: a Client IP mode replaces the Masquerade checkbox. "Keep the client IP" (plain DNAT, as before),
  "Masquerade private sources only" (hairpin: other guests / LAN / VPN can use the public IP while internet clients
  keep their real IP), "Masquerade all" (the old Masquerade) and "PROXY protocol" (TCP): nginx's stream module on
  the host forwards the connection with a PROXY protocol v1 header, so the guest gets the client IP even when its
  gateway is not this host. Existing rules keep their behaviour. Rule test and Debug check nginx, its stream config
  and the listening port; the host firewall opens PROXY protocol ports.

## 1.12.1 - 2026-10-20
- Locked domains: the Cert button is disabled and manual certificate requests (UI, API, CLI `cert`) are refused until
  the domain is unlocked. Automatic renewals by certbot's timer keep running, and a failed request never replaces
  a working certificate.

## 1.12.0 - 2026-10-19
- Backup and restore (Settings > Backups, CLI `backup` / `restore`). A backup is one .tar.gz with the configuration
  and, optionally, the secrets kept outside it (DNS API credentials, WireGuard keys, alert tokens, login hash) and the
  Let's Encrypt certificates. Local copies in <config dir>/backups: manual, daily (last 7, on by default) and a
  safety copy before every restore, so a restore can be undone. Download / upload to move to a new host.
- Restore lets you pick parts (port rules, domains + wildcards, checks + alerts, firewall, fail2ban, VPN, web UI
  access, update settings); host-specific settings are never restored. A restored firewall needs the usual 60 s
  confirmation, access settings that would lock you out are refused, a failed apply rolls everything back,
  certificates are only added where the host has none, backups without secrets keep the host's existing ones.
- Uploads are validated strictly (known file names only, no path traversal, certbot symlinks only).
- Debug: a "backups" check (age of the newest backup).

## 1.11.0 - 2026-10-19
- The web UI speaks Russian and Uzbek (Latin) besides English: it follows the browser's language, and Settings → Language
  (or the menu on the login page) switches it (remembered per browser). Server messages - errors, health checks, test
  steps, hints - are translated too, through one catalog of ~1300 texts and templates. Missing translations fall
  back to English; data (names, domains, IPs, logs) is never translated. The CLI and the log stay English.
- README in Russian (README.ru.md) and Uzbek (README.uz.md).
- A port-test detail now reads "DNAT entries in PVEGW_PRE: N" (was "N DNAT entries in ...").

## 1.10.0 - 2026-10-19
- Lock / unlock port rules and domains (🔓 / 🔒 button in the row, with confirmation). A locked item can't be
  edited, switched on/off, deleted or moved by a group rename until it is unlocked - enforced by the server (HTTP 423),
  not only hidden in the UI. Test and Cert still work. Locked items show 🔒 next to their name.

## 1.9.1 - 2026-10-19
- Fix: editing a domain (upstream port, group, the on/off switch, ...) no longer starts a certificate request every
  time. A certificate is requested only for a new domain, changed names/aliases, a changed HTTPS type or a domain
  that was switched on - and only if the current certificate doesn't already cover the names (or expires within 30
  days). A failed request is no longer retried on every edit (Let's Encrypt allows 5 failures per hour); use the
  Cert button to retry.

## 1.9.0 - 2026-10-16
- Groups for port rules and domains: a Group field in the add / edit dialogs (with existing groups suggested) and
  collapsible group sections in the tables with a count, "+ Add" (pre-fills the group), Rename and Ungroup.
  New items and everything from older configs stay in the "default" group; with only "default" the tables look as
  before. Groups only change the listing, nothing is re-applied. Collapsed groups are remembered in the browser.
- CLI: `status` and `domains` show the group.

## 1.8.3 - 2026-10-16
- Every create, edit, delete, enable/disable, apply and install action now asks for confirmation first, in a dialog
  that says what will change (port rules, domains, wildcards, checks, alerts, WireGuard, firewall, fail2ban, SDN,
  settings, update). Destructive actions have a red button. Escape or Cancel leaves everything as it was.

## 1.8.2 - 2026-10-16
- Secondary buttons are easier to see: outlined buttons (Re-apply, + VNet, Cancel, ...) get a filled background and
  a stronger border, and row actions (Test, Edit, Config, ...) are coloured with a hover highlight. Delete is red.

## 1.8.1 - 2026-10-16
- Add rule / Add domain: guests whose IP wasn't detected can now be picked too. That fills the name, focuses the
  IP field and says why the IP is unknown, so you can type it yourself.

## 1.8.0 - 2026-10-16
- Network tab - DHCP, IPAM and DNS through Proxmox SDN (PVE 8.1+), using the Proxmox API, so everything also shows up in
  the Proxmox UI: simple zones with DHCP (dnsmasq), VNets (bridges; shows which guests use them), subnets with
  gateway, SNAT, DHCP ranges and the DNS server for clients, IPAM list with reservations (pick the guest's NIC), DNS
  plugin and domain per zone. Changes stay pending until "Apply SDN changes". Install button for dnsmasq.
- Overlap checks against host networks, other subnets and WireGuard tunnels. VNets that guests still use can't be deleted.
- Guest IPs: guests that got an address from SDN DHCP are found through the IPAM (no guest agent needed).
- Firewall: DHCP is allowed on DHCP VNets only (both backends), never on the uplink.
- Debug: SDN checks (dnsmasq, interfaces.d included, pending changes, VNet bridges, DHCP servers) and raw SDN state.
  DNS plugin API keys are never read into the API or the debug report.

## 1.7.0 - 2026-10-16
- VPN tab - WireGuard: create tunnels (suggested free subnet, port, public endpoint, guest networks for clients),
  server keys generated on the host, up now and at boot (wg-quick@). Peers: devices (keys generated, client config
  to view / copy / download) and sites/routers (their public key, networks behind them, endpoint, keepalive),
  optional pre-shared keys. Live status: online, last handshake, endpoint, traffic. Peer changes are applied with
  `wg syncconf`, so connected peers stay connected.
- No free-form config lines (no PostUp/PostDown): NAT for VPN clients and forwarding are pve-gateway iptables rules;
  the WireGuard port is opened automatically when pve-gateway's firewall is on. Private keys are stored only in
  <config dir>/wireguard (0600) and /etc/wireguard (0600), never in config.json, the API or the debug report.
  `install` button for wireguard-tools.

## 1.6.0 - 2026-10-16
- Firewall (Security tab) for incoming traffic to the host, with a choice of backend: pve-gateway's own
  iptables + ip6tables chain, or the Proxmox firewall (rules created through the Proxmox API, visible in the PVE UI;
  rules you made yourself stay untouched and are listed). Switching backends moves the rules.
- Ordered allow / drop / reject rules (TCP, UDP, ICMP, any; port lists and ranges; source network), default policy
  allow or drop, ping on/off, templates (web, mail, DNS, WireGuard, SSH, Proxmox, databases from LAN only) and
  "risky ports open right now -> LAN only".
- Lock-out protection: SSH, Proxmox UI, the pve-gateway port (from its allowed sources), 80/443 with domains, the
  cluster ports and established connections always stay open; drop rules for everyone on those ports are refused;
  every change must be confirmed within 60 s or the previous firewall is restored automatically.
- Fail2ban: banned IPs in their own searchable list (IP, jail, network with how many bans come from it, unban), jail
  rows link to their bans, "Copy list".

## 1.5.0 - 2026-10-16
- Security tab - fail2ban: status and jails (failed / banned now and total), banned IPs with one-click unban,
  "Unban all", manual ban (never your own IP or localhost), and "Install fail2ban" when it's missing.
- Optional management: pve-gateway writes /etc/fail2ban/jail.d/pve-gateway.local and its filters, tests them with
  `fail2ban-client -t` (previous files restored on failure) and reloads. Settings: ban time, find time, max retries,
  never-ban list, and jails for SSH, the Proxmox web UI (port 8006), pve-gateway logins, nginx-botsearch (Let's
  Encrypt challenge requests are never counted, so validation servers don't get banned) and recidive.
- Failed pve-gateway logins are logged ("login failed from <ip>") for the pve-gateway jail.

## 1.4.0 - 2026-10-16
- Monitor tab - health checks: HTTP(S) (expected status, certificate expiry), TCP and ping checks on guests and
  domains every N seconds; up / failing / down status, response time, uptime, last 60 results. "Add checks for my
  domains & ports" creates one check per domain and port rule. CLI: `pve-gateway monitors`.
- Alerts when a check goes down (after N failures in a row), comes back up, or a certificate is about to expire:
  e-mail (the host's sendmail/postfix), webhook (Slack, Discord, any URL) and Telegram; "Send test alert".
- Port scanner: TCP connect scan from the host (common ports, ranges up to 5000 ports) with service names and risk
  levels; limited to this host, private networks and known guests. CLI: `pve-gateway scan IP [PORTS]`.

## 1.3.0 - 2026-10-16
- While domains exist, ports 80/443 to this host are reserved for nginx here: a rule at the top of pve-gateway's nat
  chain stops DNAT rules from other tools (e.g. old port forwards to a firewall VM) from sending them to a guest, and
  the watchdog keeps pve-gateway's nat hook first. Domains tab shows "Ports 80/443: handled by nginx on this host" or
  the exact problems (listener, forwarding, firewall, fail2ban).
- Port 80/443 check (Debug, domain test, and in the error when Let's Encrypt can't connect): what listens there
  (must be nginx), iptables rules that drop/reject the port, fail2ban jails on 80/443 with banned addresses (Let's
  Encrypt's validation servers get "Connection refused" once banned after failed challenges), and whether the
  Proxmox firewall, when enabled, accepts 80/443 (HTTP/HTTPS macros or dport rules).
- The same check fails when an iptables/nftables rule from another tool forwards (DNAT) ports 80/443 to a guest:
  then requests never reach nginx on the host; the message shows the rule and how to remove it.

## 1.2.3 - 2026-10-16
- Fix: when certbot failed, the reason (Domain / Type / Detail) was dropped - only stderr was kept, certbot prints
  the details on stdout. Failed commands now keep both; if certbot's output still has no reason, it is read from the
  ACME error in `/var/log/letsencrypt/letsencrypt.log`.
- Debug: new "Let's Encrypt log" section with the relevant lines of the latest certbot run (emails and signed
  payloads filtered out).
- When the local challenge check passes but Let's Encrypt can't connect, the error says the block is between the
  internet and the host (provider firewall, Proxmox firewall, router).

## 1.2.2 - 2026-10-16
- Fix: Let's Encrypt failed when another nginx site on the host (e.g. another panel) binds the public IP explicitly
  (`listen <ip>:80`) - nginx then never used pve-gateway's blocks for that address. pve-gateway now detects such sites
  (`nginx -T`) and listens on the same addresses, re-applies before each certificate request, and the watchdog follows
  later changes.
- Before asking Let's Encrypt, pve-gateway serves a test challenge and fetches it through the public IP like Let's
  Encrypt does; if that fails it reports who answered instead (and doesn't use up the 5-failures-per-hour limit).
- Domain test checks through the public IP (127.0.0.1 could hide the problem), reports other sites that claim the same
  name or whether nginx loads pve-gateway's file at all; the red certificate status is clickable.

## 1.2.1 - 2026-10-16
- App logo (a gate with three servers) in the header, on the login page and as the browser favicon.

## 1.2.0 - 2026-10-16
- Domains: aliases can redirect (301) to the main domain instead of serving the same site.
- Domains: "Behind the Cloudflare proxy" option - nginx trusts Cloudflare's ranges and uses the real visitor IP
  (CF-Connecting-IP) for logs, the guest and "Allowed sources"; the DNS test recognises Cloudflare-proxied records.
- Domains: optional security headers (nosniff, same-origin framing, referrer policy) and HSTS.
- Domain test: checks the certificate nginx actually serves (covers every name, expiry, same certificate over IPv4
  and IPv6), warns about AAAA records that don't point to this host, and checks that aliases answer with a 301.
- Debug: warns about risky services (rpcbind, databases, Redis, Docker API, VNC, ...) listening on all interfaces,
  and about Proxmox enterprise repositories enabled without a subscription.
- Settings: edit the Proxmox users allowed to sign in; optional automatic updates.

## 1.1.0 - 2026-10-16
- Updates: check GitHub for a new version and install it from the UI (Settings → Updates) or `pve-gateway update`.
- Web UI access control: only listed IPs/networks can reach the UI (Settings, `pve-gateway ui-allow`).
- Security: login brute-force protection (counted before checking, one attempt per IP at a time, 15 min lockout),
  sessions bound to IP + browser, Host header check against DNS rebinding, connection limits, request size fix,
  Proxmox two-factor (TOTP) login, sandboxed systemd unit.
- Host network strip on Ports/Domains with tips; interface menu shows IPs.
- Guest IPs without the guest agent (ARP table by MAC, cloud-init).
- Installer: `curl | sh` one-liner, automatic switch to the no-subscription repositories when the enterprise repos
  answer 401, `--with-dns <provider>`, no longer installs stale files from the current directory.
- nginx 1.25.1+ (Debian trixie / PVE 9): `http2 on;` syntax.

## 1.0.0 - 2026-10-07
- Port forwarding to guests (iptables DNAT in own chains), live hit counters, per-rule tests.
- Domains: nginx reverse proxy with Let's Encrypt and wildcard certificates (DNS-01, six providers).
- Debug tab, CLI, mock mode for local development.
