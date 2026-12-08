<p align="center"><img src="docs/logo.svg" width="96" height="96" alt="pve-gateway logo"></p>

# pve-gateway

**English** · [Русский](README.ru.md) · [Oʻzbekcha](README.uz.md)

A small web UI that turns a Proxmox VE host into the gateway for its VMs and containers:

- **Ports:** forward host ports to guests (iptables DNAT).
- **Domains:** route `app.example.com` → guest `ip:port` through nginx, with automatic Let's Encrypt and wildcard (`*.example.com`) certificates.

![Domains: reverse proxy with Let's Encrypt and wildcard certificates](docs/screenshots/domains.png)

## Screenshots

| | |
|---|---|
| ![Port forwarding rules with live hit counters](docs/screenshots/ports.png) | ![Add a domain: pick a guest, choose HTTPS](docs/screenshots/add-domain.png) |
| **Ports**: forward host ports to guests, with source/interface filters and live hit counters | **Add domain**: pick a guest, choose Let's Encrypt, a wildcard certificate or plain HTTP |
| ![Built-in test explains what is wrong](docs/screenshots/domain-test.png) | ![Wildcard certificate via DNS provider API](docs/screenshots/wildcard.png) |
| **Test**: checks DNS, nginx, the upstream, the certificate and a real request, with how to fix each failure | **Wildcard certificates**: `*.example.com` through your DNS provider's API ([guide](wildcard.md)) |
| ![Web UI access settings](docs/screenshots/settings.png) | ![Debug tab with health checks](docs/screenshots/debug.png) |
| **Settings**: only the IPs/networks you list can reach the web UI | **Debug**: health checks, raw iptables/nginx/certbot output, log and a downloadable report |
| ![Health checks, alerts and port scanner](docs/screenshots/monitor.png) | ![Fail2ban jails and settings](docs/screenshots/security.png) |
| **Monitor**: health checks with uptime and history, alerts (e-mail, webhook, Telegram), port scanner | **Security**: firewall (own iptables or Proxmox firewall), fail2ban jails and banned IPs |
| ![WireGuard tunnel with peers](docs/screenshots/vpn.png) | ![Proxmox SDN zones, VNets, DHCP and IPAM](docs/screenshots/network.png) |
| **VPN**: WireGuard tunnel, devices with downloadable configs, sites, live status | **Network**: Proxmox SDN zones and VNets, subnets with DHCP, IPAM reservations, DNS |

<sub>Screenshots use sample data from the built-in mock mode (`./dev.sh`). Regenerate them with `dev/screenshots.sh`.</sub>

- **No dependencies.** It's one Python 3 file using only the standard library, and it drives `iptables`. Both already ship with Proxmox VE 7 and 8.
- **Login with your Proxmox account.** Credentials are checked against the local PVE API, and only `root@pam` is allowed by default. You can switch to a local password instead.
- **HTTPS out of the box.** It reuses the Proxmox certificate (`/etc/pve/local/pveproxy-ssl.*` or `pve-ssl.*`).
- **Safe to run next to other rules.** Everything lives in its own chains (`PVEGW_PRE`, `PVEGW_POST`, `PVEGW_FWD`), which are swapped atomically with `iptables-restore`. pve-firewall and your own rules are left alone.
- **Guest picker.** It lists local VMs and CTs with their IPs (from the QEMU guest agent, the host's ARP table, cloud-init or the LXC config; see [Guest IPs](#guest-ips)).
- **Host network at a glance.** The Ports and Domains tabs show the host's interfaces and IPs (public, WAN, guest bridges) with tips on where DNS and routers should point.
- Supports TCP, UDP or both, port ranges, a source IP/CIDR allow-list, an incoming interface, a per-rule **Client IP** mode (keep it, masquerade, or pass it on with the PROXY protocol), and shows per-rule hit counters.
- **Groups.** Port rules and domains can be put into groups (e.g. *web*, *games*). Each group is a collapsible section with its own **+ Add**, **Rename** and **Ungroup**. Anything without a group, including everything saved by older versions, stays in **default**. While all items are in default, the tables look as before. Groups only change how items are listed; they don't affect iptables or nginx.
- **Lock.** The 🔓 button locks a port rule or domain (🔒). A locked item can't be edited, switched off, deleted or moved to another group until you unlock it. This is enforced by the server too (HTTP 423), not just the UI. Test still works. Manual certificate requests (Cert) are blocked too; automatic renewals keep running, and a failed request never replaces a working certificate.
- **Languages.** The web UI is available in English, Russian and Uzbek (Latin). It follows the browser's language, and you can switch it in **Settings → Language** or on the login page. Server messages, checks and errors are translated too; the CLI and the log stay in English.
- **Guard rails.** It refuses to forward 22, 8006, 3128, 111, 5405-5412 or its own port. Only traffic **addressed to the host** is forwarded (`-m addrtype --dst-type LOCAL`), so guests' outgoing traffic is never hijacked.
- A watchdog re-hooks the chains if something flushes iptables, and rules are restored at boot.

## Install (on the Proxmox host, as root)

One command downloads, installs and starts the service:

```bash
curl -fsSL https://raw.githubusercontent.com/farruxx/pve-gateway/master/install.sh | sh
```

Then open `https://<proxmox-ip>:8099` and log in as `root@pam`.

To use the **Domains** tab (reverse proxy by hostname), add nginx and certbot. They are the only optional dependencies, both from Debian:

```bash
curl -fsSL https://raw.githubusercontent.com/farruxx/pve-gateway/master/install.sh | sh -s -- --with-nginx
```

For **wildcard certificates**, also add your DNS provider's certbot plugin, for example Cloudflare (see [wildcard.md](wildcard.md)):

```bash
curl -fsSL https://raw.githubusercontent.com/farruxx/pve-gateway/master/install.sh | sh -s -- --with-dns cloudflare
```

**Updating:** in **Settings → Updates**, click **Update to vX.Y.Z**, or tick *Install new versions automatically*. pve-gateway checks GitHub once a day and shows a badge in the header when a new version is out, together with what changed (from [CHANGELOG.md](CHANGELOG.md)). From a shell, run `pve-gateway update`, or re-run the install command. Your rules, domains and certificates are kept either way.

- **No Proxmox subscription?** That's the normal case and it's handled for you. Without a subscription, the Proxmox *enterprise* repositories answer `401 Unauthorized`. When the installer sees that, it switches apt to the free **no-subscription** repositories:
  - the enterprise entries (pve and ceph) are disabled, not deleted;
  - the matching no-subscription entries are added, for the same Debian release;
  - a backup of the old files goes to `/var/lib/pve-gateway/apt-backup/`.

  Works on PVE 8 (`.list`) and PVE 9 (`.sources`). It's safe while VMs are running; nothing is upgraded or restarted. Hosts with a working subscription are left alone. Use `--keep-repos` to skip the switch, or run only the switch:

  ```bash
  curl -fsSL https://raw.githubusercontent.com/farruxx/pve-gateway/master/install.sh | sh -s -- fix-repos
  ```
- **Prefer to read before you run?** Clone the repo and run the script from it; it then uses the local files instead of downloading:

  ```bash
  git clone https://github.com/farruxx/pve-gateway && cd pve-gateway && sh install.sh --with-nginx
  ```

### Guest IPs

The guest picker fills in a VM's IP from the **QEMU guest agent** if one is running. Without the agent it falls back to the host's **ARP table**, matching the VM's MAC address, then to the **SDN IPAM** (guests on a DHCP VNet, see [Network](#network-dhcp-ipam-and-dns-proxmox-sdn)), and then to a **cloud-init** `ipconfig`.

A VM whose gateway is another router (for example a firewall VM) never talks to the host itself, so it isn't in the ARP table. For those, the picker briefly probes the addresses on the host's private bridges, at most every 5 minutes and never the uplink, so they answer ARP and show up. For containers, the IP comes from LXC or the container config. If a VM still shows *IP unknown*:
- install the agent in the VM (`apt install qemu-guest-agent`),
- turn on **Options → QEMU Guest Agent** for the VM in Proxmox, and restart the VM.

You can always type the IP by hand.

## Domains (nginx reverse proxy)

The **Domains** tab maps hostnames to guests: `cloud.example.com` → `10.10.10.13:80`, `git.example.com` → `https://10.10.10.10:443`, and so on. nginx on the host answers on ports 80 and 443 and proxies each request by its `Host` header, so many guests can share one public IP and the same ports.

- Everything goes into a single generated file, `/etc/nginx/conf.d/pve-gateway.conf`. Other nginx sites are left alone. Each change is checked with `nginx -t` before reload; if the check fails, the previous file is restored and the error is shown in the UI.
- **HTTP/2** is on for HTTPS domains by default. Turn it off in **Settings > Domains (nginx)** if a guest app or client has trouble with it; domains then use HTTP/1.1. With nginx older than 1.25.1 the setting is shared by every site on port 443, so another site with `listen 443 ssl http2` keeps it on.
- **Hardening** (also in **Settings > Domains (nginx)**): the nginx version is hidden (`server_tokens off`) and TLS session tickets are off (`ssl_session_tickets off`, CVE-2026-97629); both can be turned back on. **Debug** lists pending nginx security updates from apt (`apt list --upgradable`) and the [nginx.org advisories](https://nginx.org/en/security_advisories.html) that affect the installed version *and* a feature pve-gateway's config uses (HTTP/2, TLS 1.3, session tickets, HTTPS upstreams), with the fix or workaround. Debian and Ubuntu backport fixes without changing the version, so for their packages an advisory is only a hint; the apt check is what tells you an update is due.
- **Let's Encrypt** (optional, per domain) uses `certbot certonly --webroot`. The certificate is requested in the background right after saving, and certbot's own systemd timer renews it, reloading nginx through a deploy hook. *Cert* re-requests it on demand, and *Test* checks DNS, nginx, the upstream, the certificate and a real request through nginx.
- **Per domain options:**
  - aliases (extra hostnames), served as the same site or **redirected with a 301** to the main domain;
  - an HTTPS upstream (self-signed certificates are accepted);
  - redirect HTTP to HTTPS, and optional **HSTS**;
  - **security headers** (nosniff, same-origin framing, referrer policy);
  - max upload size, and allowed source IPs/CIDRs;
  - **Behind Cloudflare**: for domains behind the orange cloud, nginx trusts Cloudflare's address ranges, so logs, the guest and *Allowed sources* see the real visitor IP.
  - **Client IP**: the guest gets the visitor's IP in `X-Real-IP` and `X-Forwarded-For` (appended, as usual). `X-Forwarded-For` can instead carry **only the client IP**, so a client can't fake an earlier hop, or be switched off. The IP can also go in one more header, such as `True-Client-IP`. **Trusted proxies** handle the case where another proxy or load balancer forwards to this host: list its IPs and the header it uses (default `X-Forwarded-For`), and nginx uses the real visitor IP for logs, the guest and *Allowed sources*. Only list proxies you control.

  WebSockets always work.
- **Test** checks DNS (A, AAAA and Cloudflare-proxied records), nginx and the upstream. It also checks the certificate nginx **actually serves**: it must cover every name, not be close to expiry, and be the same over IPv4 and IPv6. Aliases set to redirect must answer with a 301.
- **Requirements:** each domain's DNS A record must point to the host's public IP. If the host sits behind a router, the router has to forward TCP 80 and 443 to it.
- While any domain is enabled, port-forward rules can't take TCP 80 or 443, because those ports belong to nginx. The reverse is enforced too.

### Wildcard certificates (`*.example.com`)

> Step-by-step setup (DNS records, API tokens, troubleshooting): see [wildcard.md](wildcard.md).

One certificate covers `example.com` and every `*.example.com` subdomain. Let's Encrypt only issues wildcards through a **DNS-01** check, so certbot creates a TXT record through your DNS provider's API. Port 80 doesn't have to be reachable for this.

1. Install the certbot plugin for your provider (they're all Debian packages):

   ```bash
   apt install python3-certbot-dns-cloudflare
   ```

2. Go to **Domains → Wildcard certificates → + Add wildcard** and enter the zone (`example.com`), the provider and the API token. It is issued right away (~30 s).
3. For each domain, choose **HTTPS: Wildcard certificate (DNS)**. The matching certificate is picked automatically, so a new subdomain is on HTTPS immediately.

| Provider | Package | Credentials |
|---|---|---|
| Cloudflare | `python3-certbot-dns-cloudflare` | API token with *Zone / DNS / Edit* |
| DigitalOcean | `python3-certbot-dns-digitalocean` | API token |
| Linode / Akamai | `python3-certbot-dns-linode` | API token |
| DNSimple | `python3-certbot-dns-dnsimple` | API token |
| OVH | `python3-certbot-dns-ovh` | endpoint + application key/secret + consumer key |
| RFC 2136 (BIND, PowerDNS, Knot) | `python3-certbot-dns-rfc2136` | server, TSIG key name/secret/algorithm |

- **Coverage:** a wildcard covers one level only. `*.example.com` matches `a.example.com` but not `a.b.example.com`; for that you'd add a wildcard for `b.example.com`.
- **Credentials** are written to `/etc/pve-gateway/dns/<id>.ini` (mode 0600, directory 0700). They're never returned by the API or included in the debug report. When editing, an empty field keeps the stored value.
- **Renewal:** certbot's timer renews wildcards through the same DNS plugin. A wildcard that domains still use can't be deleted or disabled.

## Typical setup

Guests sit on a private bridge (for example `vmbr1`, `10.10.10.0/24`), and the host does NAT for them. Add a rule like:

| Host port | Destination | Meaning |
|---|---|---|
| `8080` | `10.10.10.10:80` | `http://<host-ip>:8080` reaches VM 100's web server |
| `27015-27020` TCP+UDP | `10.10.10.12` | port range, same ports on the guest |

**Client IP.** Plain DNAT keeps the client's IP, so the guest sees who connects. Each rule picks one of four modes:

| Mode | The guest sees | Use it when |
|---|---|---|
| **Keep the client IP** (default) | the real client IP | the guest's default gateway is this host |
| **Masquerade private sources only** | the real IP for internet clients; this host for private sources (10/8, 172.16/12, 192.168/16, 100.64/10) | other guests, the LAN or VPN clients reach the service through the host's public IP (hairpin NAT) |
| **Masquerade all** | this host's IP | the guest's default gateway is *not* this host and the client IP doesn't matter |
| **PROXY protocol** (TCP) | this host's IP, plus the client IP in a [PROXY protocol](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt) v1 header | the guest's gateway is not this host, but the service needs the client IP |

With **PROXY protocol**, nginx on this host (stream module) takes the connection and forwards it to the guest with the header in front. The service on the guest must expect it, e.g. nginx `listen 443 proxy_protocol;` + `set_real_ip_from <host bridge IP>; real_ip_header proxy_protocol;`, HAProxy `accept-proxy`, Traefik `proxyProtocol.trustedIPs`, Postfix `smtpd_upstream_proxy_protocol = haproxy`. Connections straight to the guest without the header then fail. It needs nginx and its stream module: `apt install nginx libnginx-mod-stream` (the rule dialog offers an **Install stream module** button when it is missing, and an installed module that isn't enabled is loaded automatically); pve-gateway writes `/etc/nginx/modules-enabled/zz-pve-gateway-stream.conf` and checks it with `nginx -t` like the domains config. Such rules can't be limited to an incoming interface; the allowed source becomes an nginx `allow`, and the host firewall opens the port. For HTTP(S), use a domain instead: it passes the client IP in `X-Forwarded-For` / `X-Real-IP`.

## CLI

```
pve-gateway serve           # web UI (what systemd runs)
pve-gateway status          # rules, hit counters, hook status
pve-gateway test [NAME...]  # reachability test (rule id/name/host port or domain; default: all enabled)
pve-gateway ui-allow IP...  # web UI only from these IPs/networks ("any" = everyone, no args = show)
pve-gateway ui-host NAME..  # extra hostnames the web UI may be opened by ("none" = clear)
pve-gateway --version       # installed version
pve-gateway update [check]  # install the latest version from GitHub ("check" = only check)
pve-gateway monitors        # run every health check once
pve-gateway scan IP [PORTS] # TCP port scan from this host (common | 22,80,8000-8100)
pve-gateway domains         # list domains, wildcard certificates and expiry
pve-gateway cert NAME       # request / renew now: a domain, or '*.example.com' for a wildcard
pve-gateway backup [FILE]   # backup (config + secrets; --no-secrets, --certs) to FILE or /etc/pve-gateway/backups
pve-gateway backup list     # list local backups
pve-gateway restore NAME|FILE all|PART...   # parts: rules domains monitoring firewall fail2ban vpn access updates
pve-gateway debug           # full diagnostic report, paste it when asking for help
pve-gateway show            # print the generated iptables-restore payload
pve-gateway apply           # re-apply saved rules
pve-gateway flush           # remove all forwarding rules/chains (config kept)
pve-gateway passwd          # use a local user/password instead of Proxmox login
pve-gateway -v ...          # verbose: log every iptables command and HTTP request
pve-gateway --dry-run ...   # log iptables commands instead of running them (for testing)
```

## Debugging

**Debug tab** in the web UI:
- **Health checks:** root, iptables, `ip_forward`, whether each hook exists and where it sits in its chain, whether the kernel rules match the config, FORWARD policy, pve-firewall status, and host services listening on a forwarded port.
- **Raw output:** the generated ruleset, the loaded `PVEGW_*` rules with packet/byte counters, the full PREROUTING/POSTROUTING/FORWARD chains, tracked connections to the guests, interfaces, routes, listening sockets, and the config (password hash hidden).
- **Service log:** the last 500 lines kept in memory, plus a *Verbose logging* switch that takes effect immediately without a restart.
- **Copy report / Download report:** gives you the same text as `pve-gateway debug`.

**Test** button on each rule (or `pve-gateway test`): runs from the host and checks:
- the rule is loaded
- `ip_forward` is on
- the route to the guest (and whether it goes through a gateway)
- a ping to the guest
- a TCP connect to the guest port, which tells refused (nothing listening) apart from timeout (guest down or firewalled)
- the rule's hit counter

The tests check the guest side only. If the counter stays at 0 while you test from outside, traffic never reaches the host, so check your router, ISP or cloud firewall.

Service logs: `journalctl -u pve-gateway -f`. To keep verbose logging on permanently, change `ExecStart` in the unit to `... pve-gateway -v serve`.

## Local development (macOS)

`--mock` runs everything against a simulated Proxmox host. It needs no root, no iptables and no Proxmox. The mock fakes `iptables`, `iptables-restore`/`-save`, `ip`, `ping`, `ss`, `conntrack`, `pve-firewall`, `pvesh` (including SDN), `qm`, `pct`, `lxc-info`, `dnsmasq` and more. The mock code lives in [`dev/mock.py`](dev/mock.py) and is never installed on a host.

```bash
./dev.sh
```

Open http://127.0.0.1:8099 and log in as **admin / admin**.

You can run any CLI command against the same simulated host. The web UI and CLI share state through `.dev/mock-state.json`:

```bash
./dev.sh status
```
```bash
./dev.sh test
```
```bash
./dev.sh debug
```

To break the host on purpose, run a scenario. They're also available as buttons on the Debug tab:

```bash
./dev.sh mock unhook
```

| Scenario | What it does |
|---|---|
| `unhook` | removes our jump rules. The checks fail, and the watchdog repairs it within 10 s |
| `ip-forward-off` | sets `net.ipv4.ip_forward = 0` |
| `forward-drop` | sets the FORWARD policy to DROP |
| `pvefw-first` | moves pve-firewall's jump above ours (warning) |
| `foreign-dnat` | puts another DNAT rule above our hook (warning) |
| `dhcp-port-busy` | another DHCP server listens on UDP 67 on all interfaces (native DHCP refuses to start) |
| `rogue-dhcp` | a second DHCP server answers on `vmbr1` (shown by Check for other DHCP servers) |
| `ip-conflict` | another device answers ARP for `10.10.20.254` on `vmbr1` (adding that address is refused) |
| `net-drift` | a network reload drops the bridge addresses pve-gateway added (the watchdog adds them back) |
| `no-ifupdown2` | classic ifupdown instead of ifupdown2 (bridge addresses are not written to interfaces.d) |
| `dns-port-busy` | another DNS server (named) listens on port 53 on all addresses (the DNS server refuses to start) |
| `dnsmasq-perms` | `chmod 700 /etc/pvegw-dnsmasq`, then dnsmasq reloads and can no longer read its hosts files (Debug fails, the watchdog repairs it) |
| `nat-foreign-overlap` | adds an SDN-style SNAT for `10.20.30.0/24` out of `vmbr0` (warning next to a NAT rule for that network) |
| `traffic` | sends a burst of hits to the counters |
| `nginx-stopped` | stops nginx, so domain tests fail |
| `nginx-test-fails` | makes the next `nginx -t` fail, showing the rollback |
| `cert-expiring` | makes every certificate expire in 5 days |
| `nginx-outdated` | an nginx security update is waiting in apt (Debug warns) |
| `wg-up-fails` | the next WireGuard start fails like the 2026-12-02 incident (`RTNETLINK answers: File exists`, exit 2); shows the rollback |
| `wg-no-module` | the wireguard kernel module is missing |
| `wg-strip-fails` | `wg-quick strip` fails; peer changes are not applied blindly |
| `wg-port-busy` | another program (openvpn) listens on UDP 51821 |
| `wg-unmanaged` | a hand-made `wg1` that pve-gateway must not touch |
| `wg-lost` | tunnel `wg3` from pve-gateway 1.14 runs but is missing from the list (Adopt it on the VPN tab) |
| `wg-down` | WireGuard interfaces disappear while systemd says active (auto-recovery) |
| `no-stream-module` | nginx without its stream module, so PROXY protocol port rules can't be saved (Install button in the rule dialog) |
| `no-dnsmasq` | dnsmasq is missing, so SDN DHCP can't work (Install button on the Network tab) |
| `no-sdn` | an old Proxmox VE (7.4) without the SDN API |
| `sdn-pending` | an SDN change made elsewhere that isn't applied yet |
| `reset` | wipes the simulated iptables |

The simulated guests are 100 web, 101 db, 102 game (stopped), 103 nextcloud, 104 win11 (no guest agent, ignores ping), 105 office-gw (behind a gateway) and 108 builder (on the SDN VNet `labnet`, found through the IPAM). The sample SDN has zone `lab` (DHCP, PowerDNS plugin), VNet `labnet` and subnet `10.20.30.0/24`. The sample rules show every test outcome. The sample domains are `cloud.example.com` (HTTPS working), `app.example.com` (HTTP only, with an alias) and `broken.invalid` (no DNS and nothing listening upstream). The sample wildcard is `*.example.com` (Cloudflare), used by `status.example.com`. The mock certbot fails for names ending in `.invalid` and succeeds after 2 s for everything else. For wildcards, the API token `bad` gets Cloudflare's "invalid credentials" error, and only the Cloudflare, DigitalOcean and RFC 2136 plugins count as installed, so OVH shows the "plugin missing" message. Generated nginx files end up under `.dev/mock-fs/`. Delete `.dev/` to start over.

`--dry-run` is different. It's meant for a **real** host: read-only commands run for real, and changes are only logged.

## Monitoring

The **Monitor** tab watches your guests and domains:

- **Health checks:** HTTP(S) (expected status, certificate expiry), TCP port, and ping, every N seconds. Each check shows up / failing / down, response time, uptime and the last 60 results. **Add checks for my domains & ports** creates one check per domain and port rule.
- **Alerts:** sent when a check is down for N checks in a row, when it comes back up, and when a certificate expires within N days. Channels:
  - **e-mail**, through the host's mail system (Proxmox ships postfix);
  - a **webhook** (Slack, Discord or any URL; JSON with `text`/`content`);
  - **Telegram** (bot token + chat id).

  **Send test alert** checks the setup. Tokens are stored on the host only and never shown again.
- **Port scanner:** a TCP connect scan from the host (about 90 common ports, or ranges up to 5000), with service names and risk levels. It shows what the host itself can reach; the internet's view can differ. To prevent misuse, only this host, private networks and known guests can be scanned.

CLI: `pve-gateway monitors` runs every check once; `pve-gateway scan 10.10.10.11 1-1024` scans from the shell.

## WireGuard VPN

The **VPN** tab sets up WireGuard on the host:
- **Tunnels:** a new tunnel comes pre-filled with sensible defaults: a free `10.99.x.0/24` subnet, UDP 51820, this host's public address as the endpoint, and the guest bridges as the networks clients can reach. Keys are generated on the host, and the tunnel starts now and at boot (`wg-quick@wg0`).
- **Devices** (phone, laptop): keys are generated for them, and you get the **client config** to import into the WireGuard app (view, copy or download).
- **Sites** (another router or office): paste its public key, plus the networks behind it, its endpoint and keepalive.
- **Peer details:** optional pre-shared keys, and live status per peer: online, last handshake, endpoint and traffic.

Peer changes are applied with `wg syncconf`, so connected clients stay connected. There are no free-form `PostUp` lines. NAT for VPN clients (*NAT to guest networks*) and forwarding are pve-gateway iptables rules, and the WireGuard port opens automatically in pve-gateway's firewall. Private keys stay in `/etc/pve-gateway/wireguard/` and `/etc/wireguard/` (mode 0600); they never appear in `config.json`, the API or the debug report.

**How tunnels are run.** systemd (`wg-quick@<name>`) is the only owner of a tunnel's interface: pve-gateway starts, restarts and stops it through `systemctl` and never starts a running tunnel twice. A change only touches the tunnel it is about. Changes to other tunnels, DHCP, NAT, nginx or the firewall leave running tunnels alone. Peer, key and port changes are synced in place and the routes for a site's networks are updated; only an address change restarts the tunnel.

- **Before saving**, these are refused with an explanation:
  - an interface or `/etc/wireguard/<name>.conf` that pve-gateway doesn't manage (managed files start with `# pve-gateway managed tunnel <id>`);
  - a UDP port that another program uses;
  - a site network that overlaps the tunnel, another peer, a host network or an existing route (which would make `wg-quick` fail with `RTNETLINK answers: File exists`);
  - IPv6 networks when IPv6 is off;
  - a subnet change that would leave peers outside it.
- **If applying fails**, the previous `/etc/wireguard/<name>.conf` is restored (a copy stays in `<name>.conf.prev`) and the tunnel is brought back to how it was. Other tunnels are still applied. Keys of deleted tunnels and peers are removed only after everything worked, and a deleted tunnel's config is kept as `<name>.conf.removed`.
- **Health** (on each tunnel card and in Debug): the config file, the interface and its administrative state, the listen port, the routes, the systemd unit, the last apply with its error and rollback, and handshakes (information only).
- **Lost tunnels:** version 1.15 and older dropped a running tunnel from the list when the service restarted, while its interface kept running. The VPN tab lists such interfaces; **Adopt** takes one back as it runs (no restart), with its peers, preshared keys and site networks, and with the device keys pve-gateway still has. Interfaces made outside pve-gateway are left alone.
- **Auto-recovery** (optional, off by default) brings back an interface that disappeared. It waits 1, 5, 15 and 60 minutes between tries, makes at most 6 tries a day, and then sends an alert. Offline peers never cause a restart.
- **Logging.** The log records who changed what and why, a summary of the change without keys, the exit codes, and the rollback result. Keys never appear in the log, even with verbose logging.

## Outbound NAT

The **Network** tab lets guests on a private network reach the internet with this host's address, without a router VM. A rule has:
- a **source network** (the guests, e.g. `10.10.10.0/24`);
- the **outgoing interface** (usually the WAN bridge, e.g. `vmbr0`);
- **Masquerade** (the interface's current address, fine for DHCP uplinks) or **SNAT** to a fixed address of that interface.

The rule goes into pve-gateway's own chain (`PVEGW_POST`): `-s NET -o IF ! -d NET -m conntrack ! --ctstate DNAT -j MASQUERADE|SNAT`. Traffic inside the network and replies to forwarded ports are left alone. With *forward_accept* on, `PVEGW_FWD` also accepts the guests' outgoing traffic and its replies. The rules come back after a reboot together with the service.

- **Checks:** the interface must exist; the SNAT address must be on it; the source may not contain the host's own address on that interface or be `0.0.0.0/0`; it may not overlap another NAT rule on the same interface or a WireGuard tunnel that already masquerades.
- **Other tools' NAT:** source NAT rules in `POSTROUTING` that pve-gateway doesn't own (Proxmox SDN's *SNAT* option, a `post-up ... MASQUERADE` line in `/etc/network/interfaces`) that match the same traffic are shown as warnings on the Network tab and in Debug. They are never changed; pve-gateway's rule runs first.
- **Keep or revert:** a change on the WAN interface must be confirmed within 60 s (see below).
- **Preview:** saving shows the generated iptables lines first.

## Bridge addresses

The **Network** tab can add extra IPv4 addresses to existing bridges - a second guest network on `vmbr1`, another public IP on `vmbr0`. pve-gateway adds or removes only that one address (`ip addr add|del`) and sends a gratuitous ARP, so neighbours learn it at once. Networking is never restarted, and `/etc/network/interfaces` is never edited.

- **After a reboot:** the addresses are written to `/etc/network/interfaces.d/pve-gateway` as `iface vmbrN` stanzas, which ifupdown2 merges with the main file (the main file must contain `source /etc/network/interfaces.d/*`, as Proxmox's does). pve-gateway also adds missing addresses when it starts and every few minutes, for example after `ifreload -a` or Proxmox's *Apply Configuration*. Debug shows whether `ifquery` lists each address.
- **Checks:** the address is valid and not the network or broadcast address; it isn't on the host yet; its network doesn't overlap another interface's; and no other device answers ARP for it (tick *Add even if another device answers* only if that device is gone).
- **Keep or revert:** removing, disabling or changing an address, or adding one on the WAN bridge, takes a safety backup and must be confirmed within 60 s.
- **Protected:** the address you opened the UI through, a native DHCP gateway and an outbound NAT SNAT address can't be removed. Addresses pve-gateway didn't add are never touched.

## Native DHCP

The **Network** tab can run DHCP for guests on an ordinary Linux bridge (`vmbr1`, ...), without SDN. pve-gateway runs one dnsmasq per bridge as `pvegw-dhcp@<bridge>`: DHCP only (`port=0`, no DNS), bound to that bridge, with its config in `/etc/pvegw-dnsmasq/dhcp/<bridge>.conf` and its leases in `/var/lib/pve-gateway/dhcp/<bridge>.leases`. It doesn't touch Proxmox SDN's `dnsmasq@<zone>` instances or `dnsmasq.service`. dnsmasq itself comes from apt (**Install dnsmasq** on the tab turns its default service off).

- **Settings per bridge:** the range, excluded addresses, the gateway (default: the bridge's address), DNS servers (default: the host's), lease time, a domain, and *only guests with a reservation get an address*.
- **Checks before starting:** the bridge has an IPv4 address; the range is inside its subnet and leaves out the network, broadcast, gateway and bridge addresses; nothing else on this host listens on UDP 67; the bridge is not the WAN interface (unless you allow it) and not an SDN VNet with DHCP. The generated config is checked with `dnsmasq --test` first.
- **Reservations:** a MAC always gets the same IP (and hostname). Pick the guest's network device and the MAC is filled in. The guest's own hostname is never changed, and one VM with several NICs gets one reservation per MAC. Changing only reservations reloads dnsmasq (no restart).
- **Leases:** the table shows reservations, current leases and leases that expired in the last 30 days, with the VM / CT each MAC belongs to. Search by IP, MAC, hostname or VM. **Reserve** turns a lease into a reservation; **Release** frees a lease on the server (the device keeps the address until it renews - use it for devices that are gone).
- **Other DHCP servers:** a router VM or the provider's box on the same network would hand out addresses too. **Check for other DHCP servers** sends one DHCP request on the bridge (only when you click it) and lists every server that answers.
- **Import / export:** **Import…** reads reservations from another DHCP server: CSV (with an IP and a MAC column), JSON, XML (also Kerio Control's config export) or dnsmasq (lease file, `dhcp-host=` lines). The preview marks every row *add*, *update*, *unchanged*, *conflict* or *skip* and says why (bad IP or MAC, outside the subnet, the gateway or bridge address, a duplicate in the file, an IP reserved for another MAC, an expired entry, a dynamic lease). Options: only active entries, keep existing reservations, turn leases into reservations. Only the rows you select are imported, after a safety backup; importing the same file again changes nothing. XML is read by pve-gateway's own small parser, which refuses DOCTYPE, entities and processing instructions, so a file can't make it load anything. **Export…** downloads the reservations (optionally with leases) as CSV, JSON or `dhcp-host=` lines.
- The host firewall lets DHCP requests in on these bridges. Debug shows each instance's health, config, leases and journal.
- **Permissions:** dnsmasq drops root (to the `dnsmasq` user) before it reads reservations and names, so the files of both the DHCP and the DNS instances live in `/etc/pvegw-dnsmasq/` (root-owned, directories `0755`, files `0644`, nothing secret), not in `/etc/pve-gateway/` (`0700`: keys, password hash, backups). Each start and reload is checked: the file must be readable as that user, and dnsmasq must log that it loaded it. Otherwise DHCP is stopped rather than handing out pool addresses to reserved clients. Debug shows the result and every file's mode; the watchdog re-applies an instance that lost its files.

## DNS server

The **Network** tab can run a caching DNS server for guests: one more dnsmasq, `pvegw-dns.service`, listening only on the addresses of the bridges you choose (port 53). It is separate from the DHCP instances, which keep DNS off, so turning DNS on or off never touches DHCP. In the native DHCP dialog, *use this host's DNS server* hands it out to clients.

- **Settings:** upstream servers (default: the host's own), cache size, a local domain, conditional forwarding (`corp.example = 10.0.0.53`, also reverse zones such as `10.in-addr.arpa`), local records (`nas.lan 10.10.10.5`) and the hostnames of native DHCP reservations (as `web` and `web.<domain>`; dnsmasq reloads them without a restart).
- **Redirect:** per bridge, guests that ask another DNS server (8.8.8.8, the provider's) get the answer from this one (`gw:dns` DNAT rules in `PVEGW_PRE`).
- **Checks:** the WAN bridge is refused unless you allow it (an open resolver is abused for attacks); a server can't forward to itself; nothing else may listen on port 53 on all addresses or on ours (systemd-resolved's stub on 127.0.0.53 is fine). `dnsmasq --test` runs before anything is applied. The host firewall lets DNS in on these bridges.
- **Test:** look up any name on the tab. Debug runs a real query as a health check and shows the config, the names and the journal; *Log every query* helps with troubleshooting.

## Network: DHCP, IPAM and DNS (Proxmox SDN)

The **Network** tab manages [Proxmox SDN](https://pve.proxmox.com/pve-docs/chapter-pvesdn.html) through the Proxmox API, so everything also shows up under *Datacenter → SDN* in the Proxmox UI. pve-gateway keeps no copy of it. It needs Proxmox VE 8.1 or newer.

- **Zones:** new zones are *simple* zones: isolated bridges on this host, with no VLAN setup needed. Each zone can hand out **DHCP** (Proxmox runs one dnsmasq per zone; the **Install dnsmasq** button installs it and turns off the default instance). The built-in Proxmox IPAM keeps track of addresses. VLAN, VXLAN and EVPN zones made in the Proxmox UI are listed but not edited.
- **VNets** become bridges named after the VNet. To connect a guest, set its network device's bridge to the VNet (*Hardware → Network Device → Bridge*). The tab shows which guests use which VNet, and refuses to delete a VNet that still has guests.
- **Subnets:** gateway (this host's address on the VNet), **SNAT** (guests reach the internet through the host), DHCP ranges and the DNS server handed to DHCP clients. Subnets that overlap host networks, other subnets or WireGuard tunnels are refused.
- **IPAM:** every address Proxmox handed out (with the guest and hostname) or reserved. **+ Reservation** pins an IP to a MAC address, and you can pick the guest's NIC instead of typing the MAC.
- **DNS:** pick a Proxmox SDN DNS plugin (PowerDNS) and a domain per zone, and Proxmox registers the guests' names. Add the plugin itself in the Proxmox UI (*Datacenter → SDN → Options*), so its API key stays in Proxmox; pve-gateway never reads or shows it.

Changes are pending in Proxmox until you click **Apply SDN changes**, the same as in the Proxmox UI. Apply reloads the SDN networks. When pve-gateway's firewall is on, DHCP (UDP 67) is allowed on the DHCP VNets only, never on the uplink. Guests that got their address from SDN DHCP are found through the IPAM in the guest picker, so you can forward ports to them on the Ports tab. The Debug tab checks dnsmasq, `source /etc/network/interfaces.d/*`, pending changes, VNet bridges and the per-zone DHCP servers.

## Firewall

**Security → Firewall** protects the host itself (incoming traffic). You choose the backend:
- **pve-gateway**: its own `PVEGW_IN` chain for iptables and ip6tables, hooked first in `INPUT`.
- **Proxmox firewall**: pve-gateway creates its rules (comment `pvegw: …`) at the top of the node's firewall through the Proxmox API, so they also show in the Proxmox UI. Your own Proxmox rules are left alone and listed underneath.

Rules are ordered **allow / drop / reject** entries:
- protocol TCP, UDP, ICMP or any;
- port lists and ranges;
- an optional source network;
- a comment.

The default policy is *allow everything else* or *drop everything else*. Templates add common sets (web, mail, DNS, WireGuard, SSH, Proxmox, databases from private networks only). **Risky ports open right now → LAN only** uses the exposure check to keep services like rpcbind or databases off the internet.

**You can't lock yourself out:**
- **Always open:** SSH, the Proxmox UI (8006), pve-gateway's own port (from its allowed sources), 80/443 while you have domains, the cluster ports on clusters, and established connections. A drop rule for *everyone* on 22/8006/the UI port is refused.
- **Every change is temporary at first:** you have **60 seconds to click Keep**. If the page can't reach the server any more, the previous firewall comes back by itself. Unconfirmed changes are never saved, so a restart also brings back the old rules.

## Fail2ban

The **Security** tab shows fail2ban's jails with failed and banned counts. All banned IPs are in one searchable list (IP, jail, and how many bans come from the same network), with **Copy list**. You can **unban** one IP or all of them, and **ban** an IP by hand (never your own IP or localhost). **Install fail2ban** sets it up if it's missing.

Tick *Let pve-gateway manage fail2ban* to configure it from the UI: ban time, find time, failures before a ban, a **never ban** list, and these jails:
- **sshd**: SSH logins.
- **proxmox**: failed logins to the Proxmox web UI (port 8006), read from `pvedaemon` in the journal.
- **pve-gateway**: failed logins to this UI.
- **nginx-botsearch**: bots probing for missing pages. Requests for `/.well-known/acme-challenge/` are never counted, so Let's Encrypt's validation servers can't get banned after a failed certificate attempt.
- **recidive**: banned again within a day → banned for a week.

pve-gateway writes `/etc/fail2ban/jail.d/pve-gateway.local` (read last, so it overrides `jail.local`) plus its own `pvegw-*` filters. Each change is checked with `fail2ban-client -t`, and the previous files are restored on failure. Unticking the option removes the file.

## Securing the web UI

The UI runs as root, can change the host's firewall and nginx, and logs in with `root@pam`. Don't leave it open to the internet:

- **Restrict who can connect:** go to **Settings → Web UI access** and list the IPs/networks allowed to open the page, e.g. your office IP or VPN range. Everyone else is refused before they can even reach the login form.
  - Connections from the host itself (`localhost`, e.g. through an ssh tunnel) always work.
  - The UI refuses a list that would lock out the IP you're saving it from.
  - From an ssh session: `pve-gateway ui-allow 203.0.113.7 10.20.0.0/24`, or `pve-gateway ui-allow any` to undo.
- **Login protection:**
  - After 5 failed logins an IP is blocked for 15 minutes.
  - Only one login per IP is checked at a time, so parallel guessing doesn't help.
  - Proxmox accounts with **two-factor (TOTP)** work: the login asks for the code.
- **Sessions** are tied to the IP and browser they were created from, so a copied cookie is useless elsewhere. Browsers don't separate cookies by port, so a guest service you open on the same host IP could otherwise see it.
- **Allowed Proxmox users:** only `root@pam` by default. Add more users in **Settings** (format `name@realm`).
- **Exposure check:** the Debug tab warns about risky services (rpcbind, databases, Redis, Docker API, VNC, …) listening on all interfaces, and about enterprise repositories enabled without a subscription.
- **Hostname check:** the UI only answers to IP addresses, this host's own names, and hostnames you add (Settings, or `pve-gateway ui-host pve.example.com`). This blocks DNS-rebinding attacks.

## How changes are applied

Every change goes through the same steps, so a failed change leaves the host as it was:
1. **Check:** the input is validated (overlaps, ports in use, lock-out).
2. **Safety backup:** before firewall and VPN changes and before a restore, the current configuration is copied to Settings → Backups (`pre-change`: the last 20, `pre-restore`: the last 10).
3. **Test:** the generated iptables rules are checked with `iptables-restore --test` before anything is applied. nginx is checked with `nginx -t` when its file is written.
4. **Apply:** only the parts the change touches (iptables, nginx, WireGuard, firewall, fail2ban).
5. **Verify**, then **save** `config.json` (written atomically).

If a step fails, the parts already applied go back to the previous configuration and the error says what failed. If going back fails too, the error says that as well, and the Debug log has the details.

**Keep or revert:** firewall changes, outbound NAT changes on the WAN interface and bridge address changes are temporary for 60 seconds. A banner on every tab shows the countdown with **Keep** and **Revert now**. The timer runs on the server, so a closed browser or a lost connection still brings back the previous state. Until you keep the change, `config.json` holds the previous value, so a restart brings it back too.

**Preview:** the firewall's Apply dialog and the NAT dialog list what will change. In the API, add `?dry_run=1` to a change (`/api/rules`, `/api/nat`, `/api/domains`, `/api/firewall`, `/api/fail2ban`, `/api/settings`, `/api/wireguard/...`) to get the differences (secrets hidden), the parts it would apply, the test results and the generated files. Nothing is changed.

## Config: `/etc/pve-gateway/config.json`

Rules are stored here too. Restart the service after editing it by hand.

```json
{
  "listen": "0.0.0.0",
  "port": 8099,
  "allowed_users": ["root@pam"],
  "protected_ports": ["22", "8006", "3128", "111", "5405-5412"],
  "forward_accept": true
}
```

- `allowed_users`: Proxmox users allowed to log in. Accounts with TFA enabled aren't supported; use `passwd` instead.
- `forward_accept`: adds narrow `ACCEPT` rules in `FORWARD` for the forwarded flows. They're inserted before `PVEFW-FORWARD`, so if the Proxmox firewall is on for a guest, a forwarded port bypasses that guest's firewall. Use the rule's *Allowed source* field to restrict access.
- `listen`: set it to a LAN IP (e.g. `192.168.1.10`) to keep the UI off the public interface.
- `group` (on each rule and domain): the group it's listed under; missing or invalid means `default`.
- `locked` (on each rule and domain): `true` protects it against changes in the UI and API.
- `backup_daily`: keep a daily backup in `/etc/pve-gateway/backups` (default `true`).

## Trusted HTTPS (Let's Encrypt)

Out of the box Proxmox uses a self-signed certificate, so browsers show a warning on both `:8006` and `:8099`. Give Proxmox a real certificate and pve-gateway uses it too. Renewals are picked up within 5 minutes, with no restart needed.

Here's an example for a domain on Cloudflare DNS. It uses a DNS-01 challenge, so port 80 doesn't need to be open. Create a Cloudflare API token with *Zone → DNS → Edit* for the zone, then run on the host:

```bash
pvenode acme account register default you@example.com --directory https://acme-v02.api.letsencrypt.org/directory
printf 'CF_Token=<token>\n' > /root/cf.env
pvenode acme plugin add dns cloudflare --api cf --data /root/cf.env && rm /root/cf.env
pvenode config set --acmedomain0 pve.example.com,plugin=cloudflare
pvenode acme cert order
```

## Backup and restore

**Settings → Backups** saves everything pve-gateway knows in one `.tar.gz` file:
- the configuration: rules, domains, wildcards, health checks and alerts, firewall, fail2ban, VPN, and settings;
- optionally the secrets kept outside it: DNS API credentials, WireGuard keys, alert tokens and the login password hash. **A file with secrets must be kept private.**
- optionally the Let's Encrypt certificates of the domains.

Copies are kept on the host in `/etc/pve-gateway/backups` (folder 0700, files 0600):
- manual backups;
- a **daily automatic backup** (the last 7);
- a **safety copy taken before every restore**, so a restore can always be undone.
- a **safety copy taken before every firewall and VPN change** (the last 20).

Download a copy to keep it somewhere else. That's also how you move pve-gateway to a new host: install it there, upload the file, restore.

**Restore** shows what the backup contains and lets you pick parts: port rules, outbound NAT, bridge addresses, native DHCP, DNS server, domains and wildcards, checks and alerts, firewall, fail2ban, VPN, web UI access, update settings. Everything else stays as it is.
- **Never restored:** host-specific settings (listen port, the UI's TLS certificate, file paths).
- **Firewall:** a restored, enabled firewall must be confirmed within 60 s, like any firewall change.
- **Lock-out guard:** web UI access settings that would lock you out are refused.
- **On failure:** if applying fails (for example `nginx -t`), the previous config and secret files come back.
- **Certificates:** only restored where the host has none, so existing ones are never overwritten.
- **Backups without secrets:** the DNS credentials, WireGuard keys and password already on the host are kept.

Uploads are checked strictly: only known file names, no paths outside the backup, and symlinks only between certbot's `live/` and `archive/` folders.

## Uninstall

```bash
sh install.sh uninstall
```
