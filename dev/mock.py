"""
Simulated Proxmox host for local development (macOS, or anywhere without iptables / root).

Loaded only with `pve-gateway.py --mock`; never installed on the real host.

Fakes: iptables, iptables-restore, iptables-save, ip, ping, ss, conntrack,
pve-firewall, pvesh, qm, pct, lxc-info, plus net.ipv4.ip_forward and TCP probes.
The fake "kernel" state lives in <config-dir>/mock-state.json, so the web UI
and CLI commands (status / test / debug / flush / mock ...) all see the same thing.
"""
import base64
import hashlib
import ipaddress
import urllib.parse
import json
import os
import random
import re
import threading
import time

HOST_IP, BRIDGE_IP, PUBLIC_IP = "192.168.1.50", "10.10.10.1", "203.0.113.10"

# ports = what the guest listens on; agent = QEMU guest agent installed
GUESTS = [
    {"vmid": 100, "name": "web", "type": "qemu", "status": "running", "ip": "10.10.10.10", "ports": [80, 443], "agent": True},
    {"vmid": 101, "name": "db", "type": "lxc", "status": "running", "ip": "10.10.10.11", "ports": [22, 5432]},
    {"vmid": 102, "name": "game", "type": "qemu", "status": "stopped", "ip": "10.10.10.12", "ports": [27015], "agent": True},
    {"vmid": 103, "name": "nextcloud", "type": "lxc", "status": "running", "ip": "10.10.10.13", "ports": [80]},
    {"vmid": 104, "name": "win11", "type": "qemu", "status": "running", "ip": "10.10.10.14", "ports": [3389], "agent": False,
     "no_ping": True},
    {"vmid": 105, "name": "office-gw", "type": "qemu", "status": "running", "ip": "192.168.50.20", "ports": [443], "agent": True},
    # no guest agent and never talks to the host (gateway is another router): found by the ARP sweep
    {"vmid": 106, "name": "quiet-vm", "type": "qemu", "status": "running", "ip": "10.10.10.16", "ports": [22], "agent": False,
     "no_arp": True},
    # no guest agent, doesn't answer ARP, but cloud-init sets a static IP
    {"vmid": 107, "name": "ci-node", "type": "qemu", "status": "running", "ip": "10.10.10.17", "ports": [22, 9000],
     "agent": False, "no_arp": True, "silent": True, "cloudinit": True},
    # on the SDN VNet "labnet", got its address from the Proxmox DHCP (dnsmasq) - found through the SDN IPAM
    {"vmid": 108, "name": "builder", "type": "qemu", "status": "running", "ip": "10.20.30.101", "ports": [22], "agent": False,
     "no_arp": True, "silent": True, "bridge": "labnet"},
]


def _mac(vmid):
    return "bc:24:11:00:%02x:%02x" % (vmid // 256, vmid % 256)

SCENARIOS = {
    "reset": "fresh host: empty iptables, ip_forward on (rules are re-applied by the running server)",
    "unhook": "delete our jump rules, like `iptables -F PREROUTING` would (watchdog repairs it)",
    "ip-forward-off": "set net.ipv4.ip_forward = 0",
    "forward-drop": "set FORWARD policy to DROP",
    "pvefw-first": "move pve-firewall's jump above ours in FORWARD",
    "foreign-dnat": "insert someone else's DNAT rule at the top of PREROUTING",
    "dhcp-port-busy": "another DHCP server (isc-dhcp-server) listens on UDP 67 on all interfaces",
    "rogue-dhcp": "a second DHCP server (a forgotten router VM) answers on vmbr1 - shows up in Check for other DHCP servers",
    "ip-conflict": "another device (a forgotten router) answers ARP for 10.10.20.254 on vmbr1",
    "net-drift": "a network reload (ifreload -a) drops the addresses pve-gateway added to bridges (the watchdog adds them back)",
    "no-ifupdown2": "the host has classic ifupdown instead of ifupdown2 (interfaces.d is not used for bridge addresses)",
    "dns-port-busy": "another DNS server (named) listens on port 53 on all addresses",
    "dnsmasq-perms": "chmod 700 /etc/pvegw-dnsmasq, then dnsmasq reloads: it can no longer read its hosts files after dropping root (the watchdog repairs it)",
    "nat-foreign-overlap": "add an SDN-style SNAT for 10.20.30.0/24 out of vmbr0 to POSTROUTING (the sample host already masquerades 10.10.10.0/24 there)",
    "traffic": "simulate a burst of incoming connections on all rules",
    "nginx-stopped": "stop nginx (domains stop answering)",
    "nginx-test-fails": "make the next `nginx -t` fail (shows the automatic rollback)",
    "cert-expiring": "make all certificates expire in 5 days",
    "foreign-site": "install another panel's nginx site bound to the host IP that redirects everything to HTTPS",
    "le-blocked": "Let's Encrypt can't reach port 80 (provider firewall) although it works from the host itself",
    "f2b-ban": "fail2ban banned Let's Encrypt's validation servers on ports 80/443 (after failed challenges)",
    "pvefw-no-http": "Proxmox firewall enabled without a rule accepting HTTP/HTTPS",
    "no-fail2ban": "fail2ban is not installed (use the Install button)",
    "no-wireguard": "wireguard-tools is not installed (use the Install button)",
    "wg-up-fails": "the next WireGuard start fails like the 2026-12-02 incident (RTNETLINK answers: File exists, exit 2)",
    "wg-no-module": "the wireguard kernel module is missing (tunnels can't start)",
    "wg-strip-fails": "wg-quick strip fails (peer changes on a running tunnel must not be applied blindly)",
    "wg-port-busy": "another program (openvpn) listens on UDP 51821",
    "wg-unmanaged": "a hand-made WireGuard interface wg1 (not managed by pve-gateway) is running",
    "wg-lost": "tunnel wg3 runs, made by pve-gateway 1.14, but is missing from the config (what 1.15 and older did on a restart)",
    "wg-down": "every WireGuard interface disappears (systemd still says active) - for auto-recovery",
    "dnat-80": "another tool's iptables rule forwards ports 80/443 to a firewall VM instead of the host's nginx",
    "nginx-outdated": "a security update for nginx is waiting in apt (Debug shows it)",
    "no-stream-module": "nginx without its stream module (PROXY protocol port rules need: apt install libnginx-mod-stream)",
    "no-dnsmasq": "dnsmasq is not installed (SDN DHCP needs it; use the Install button on the Network tab)",
    "no-sdn": "old Proxmox VE (7.4) without the SDN API",
    "sdn-pending": "an SDN change was made in the Proxmox UI and not applied yet",
}


def default_sdn():
    """Proxmox SDN: one simple zone with DHCP, a VNet with a subnet, a PowerDNS plugin. cfg = edited, running = applied."""
    cfg = {"zones": [{"zone": "lab", "type": "simple", "ipam": "pve", "dhcp": "dnsmasq", "dns": "pdns",
                      "dnszone": "lab.example.com"}],
           "vnets": [{"vnet": "labnet", "zone": "lab", "alias": "lab network", "type": "vnet"}],
           "subnets": [{"subnet": "lab-10.20.30.0-24", "vnet": "labnet", "zone": "lab", "type": "subnet",
                        "gateway": "10.20.30.1", "snat": 1, "dhcp-dns-server": "1.1.1.1",
                        "dhcp-range": ["start-address=10.20.30.100,end-address=10.20.30.200"]}]}
    sub = {"zone": "lab", "vnet": "labnet", "subnet": "10.20.30.0/24"}
    return {"cfg": cfg, "running": json.loads(json.dumps(cfg)), "version": "8.2.4", "dnsmasq": True,
            "dns": [{"dns": "pdns", "type": "powerdns", "url": "http://10.10.10.53:8081/api/v1/servers/localhost",
                     "key": "mock-secret-api-key", "ttl": 300}],
            "ipam": [dict(sub, ip="10.20.30.1", gateway=1),
                     dict(sub, ip="10.20.30.101", mac=_mac(108), hostname="builder.lab.example.com", vmid=108),
                     dict(sub, ip="10.20.30.50", mac="52:54:00:12:34:56")]}


def _sdn_id(o):
    return o.get("subnet") if o.get("type") == "subnet" else o.get("vnet") if o.get("type") == "vnet" else o.get("zone")

PVEFW_OK = """[OPTIONS]
enable: 1

[RULES]
IN ACCEPT -p tcp -dport 22 -log nolog # ssh
IN ACCEPT -p tcp -dport 8006 -log nolog # web UI
IN HTTP(ACCEPT) -log nolog
IN HTTPS(ACCEPT) -log nolog
"""

# rules seeded into a fresh ./.dev config, chosen to show every test outcome
SAMPLE_RULES = [
    {"name": "web", "proto": "tcp", "ext_port": "8080", "ip": "10.10.10.10", "int_port": "80", "group": "web"},
    {"name": "db ssh", "proto": "tcp", "ext_port": "2222", "ip": "10.10.10.11", "int_port": "22", "source": "203.0.113.0/24"},
    {"name": "game", "proto": "both", "ext_port": "27015-27020", "ip": "10.10.10.12", "group": "games"},                # guest stopped
    {"name": "nextcloud tls", "proto": "tcp", "ext_port": "8443", "ip": "10.10.10.13", "int_port": "443", "group": "web"},  # refused
    {"name": "rdp", "proto": "tcp", "ext_port": "3389", "ip": "10.10.10.14", "iface": "vmbr0"},    # no ping, tcp ok
    {"name": "office", "proto": "tcp", "ext_port": "9443", "ip": "192.168.50.20", "int_port": "443", "masq": True,
     "locked": True},
    {"name": "old test", "proto": "udp", "ext_port": "5000", "ip": "10.10.10.10", "enabled": False},
]

# domains seeded into a fresh ./.dev config
SAMPLE_DOMAINS = [
    {"domain": "cloud.example.com", "ip": "10.10.10.13", "port": 80, "tls": "letsencrypt", "max_body": "10g",
     "headers": True, "group": "apps"},                                          # cert ok
    {"domain": "app.example.com", "aliases": "www.app.example.com", "ip": "10.10.10.10", "port": 80, "tls": "none",
     "alias_redirect": True},                                   # www -> 301 to app; has a stray AAAA record
    {"domain": "broken.invalid", "ip": "10.10.10.11", "port": 8080, "tls": "letsencrypt"},  # no DNS, nothing on 8080
    {"domain": "status.example.com", "ip": "10.10.10.10", "port": 80, "tls": "wildcard", "group": "apps"},  # uses *.example.com
    {"domain": "shop.example.com", "ip": "10.10.10.10", "port": 443, "upstream_https": True, "tls": "wildcard",
     "cloudflare": True, "headers": True, "hsts": True, "locked": True},       # behind the Cloudflare proxy
]

# wildcard certificates seeded into a fresh ./.dev config (token "bad" makes the mock DNS API reject it)
SAMPLE_WILDCARDS = [
    {"zone": "example.com", "provider": "cloudflare", "credentials": {"dns_cloudflare_api_token": "mock-token"}},
]

# health checks seeded into a fresh ./.dev config
SAMPLE_MONITORS = [
    {"name": "cloud", "type": "http", "target": "https://cloud.example.com/", "interval": 60},
    {"name": "status page", "type": "http", "target": "https://status.example.com/", "interval": 60},
    {"name": "postgres", "type": "tcp", "target": "10.10.10.11:5432", "interval": 60},
    {"name": "game server", "type": "tcp", "target": "10.10.10.12:27015", "interval": 60},   # VM stopped -> down
    {"name": "broken", "type": "http", "target": "http://broken.invalid/", "interval": 120},  # no DNS -> down
    {"name": "office gateway", "type": "ping", "target": "192.168.50.20", "interval": 60},
]

# certbot DNS plugins "installed" on the mock host (others report as missing)
DNS_PLUGINS = ["dns-cloudflare", "dns-digitalocean", "dns-rfc2136"]

TARGETS = {"ACCEPT", "DROP", "REJECT", "RETURN", "DNAT", "SNAT", "MASQUERADE", "LOG"}

SS_LINES = [
    ("tcp", "LISTEN", "0.0.0.0:22", 'users:(("sshd",pid=1021,fd=3))'),
    ("tcp", "LISTEN", "0.0.0.0:111", 'users:(("rpcbind",pid=812,fd=4))'),
    ("tcp", "LISTEN", "127.0.0.1:25", 'users:(("master",pid=1290,fd=13))'),
    ("tcp", "LISTEN", "127.0.0.1:85", 'users:(("pvedaemon",pid=1410,fd=6))'),
    ("tcp", "LISTEN", "*:3128", 'users:(("spiceproxy",pid=1502,fd=6))'),
    ("tcp", "LISTEN", "*:8006", 'users:(("pveproxy",pid=1488,fd=6))'),
    ("tcp", "LISTEN", "0.0.0.0:8099", 'users:(("python3",pid=2211,fd=3))'),
    ("tcp", "LISTEN", "0.0.0.0:9100", 'users:(("node_exporter",pid=990,fd=3))'),
    ("udp", "UNCONN", "0.0.0.0:111", 'users:(("rpcbind",pid=812,fd=5))'),
    ("udp", "UNCONN", "%s:5405" % HOST_IP, 'users:(("corosync",pid=1150,fd=27))'),
]


def default_state():
    return {
        "ip_forward": True,
        "tables": {
            "nat": {
                "policy": {"PREROUTING": "ACCEPT", "INPUT": "ACCEPT", "OUTPUT": "ACCEPT", "POSTROUTING": "ACCEPT"},
                "chains": {"PREROUTING": [], "INPUT": [], "OUTPUT": [],
                           "POSTROUTING": ["-s 10.10.10.0/24 -o vmbr0 -j MASQUERADE"]},
            },
            "filter6": {
                "policy": {"INPUT": "ACCEPT", "FORWARD": "ACCEPT", "OUTPUT": "ACCEPT"},
                "chains": {"INPUT": [], "FORWARD": [], "OUTPUT": []},
            },
            "filter": {
                "policy": {"INPUT": "ACCEPT", "FORWARD": "ACCEPT", "OUTPUT": "ACCEPT"},
                "chains": {"INPUT": ["-j PVEFW-INPUT"], "FORWARD": ["-j PVEFW-FORWARD"], "OUTPUT": ["-j PVEFW-OUTPUT"],
                           "PVEFW-INPUT": [], "PVEFW-OUTPUT": [],
                           "PVEFW-FORWARD": ["-m conntrack --ctstate INVALID -j DROP",
                                             "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"]},
            },
        },
        "counters": {},  # "table|chain|rule" -> [packets, bytes]
        "pvefw": {"options": {"enable": 0, "policy_in": "DROP"}, "node_enable": 1,
                  "rules": [{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "2222", "source": "198.51.100.0/24",
                             "comment": "admin jump host", "enable": 1},
                            {"type": "in", "action": "DROP", "proto": "tcp", "dport": "3306", "comment": "no db from outside",
                             "enable": 1}]},
        "nginx_active": True,
        "wg": {"installed": True, "up": []},
        "f2b": {"installed": True, "jails": {"sshd": {"failed": 3, "failed_total": 412, "banned_total": 57,
                                                       "ips": ["198.51.100.23", "203.0.113.99", "192.0.2.150"] +
                                                              ["198.51.100.%d" % i for i in (41, 42, 57, 77, 120, 133, 201)] +
                                                              ["203.0.113.%d" % i for i in (5, 18, 64, 200)] +
                                                              ["2001:db8:7::%x" % i for i in (16, 80)]},
                                              "nginx-botsearch": {"failed": 0, "failed_total": 31, "banned_total": 4,
                                                                  "ips": ["66.133.109.36"]}}},
        "nginx_test_fail": False,
        "sdn": default_sdn(),
        "issued": {"cloud.example.com": {"names": ["cloud.example.com"], "expires": time.time() + 61 * 86400},
                   "wildcard.example.com": {"names": ["example.com", "*.example.com"], "expires": time.time() + 75 * 86400}},
    }


def _read_text(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def _guest(ip):
    return next((g for g in GUESTS if g["ip"] == ip), None)


def _opt(rule, flag):
    m = re.search(r"(?:^| )%s (\S+)" % re.escape(flag), rule)
    return m.group(1) if m else None


class Mock:
    def __init__(self, conf_dir, node):
        self.path = os.path.join(conf_dir, "mock-state.json")
        self.root = os.path.join(conf_dir, "mock-fs")
        fw = os.path.join(self.root, "etc/pve/firewall/cluster.fw")
        if not os.path.exists(fw):
            os.makedirs(os.path.dirname(fw))
            with open(fw, "w") as f:
                f.write(PVEFW_OK)
        apt = os.path.join(self.root, "etc/apt/sources.list.d")
        if not os.path.isdir(apt):  # fresh PVE without subscription: enterprise repo still enabled
            os.makedirs(apt)
            with open(os.path.join(apt, "pve-enterprise.sources"), "w") as f:
                f.write("Types: deb\nURIs: https://enterprise.proxmox.com/debian/pve\nSuites: bookworm\n"
                        "Components: pve-enterprise\nSigned-By: /usr/share/keyrings/proxmox-archive-keyring.gpg\n")
        ifs = os.path.join(self.root, "etc/network/interfaces")
        if not os.path.exists(ifs):
            os.makedirs(os.path.dirname(ifs))
            with open(ifs, "w") as f:
                f.write("auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n\taddress %s/24\n"
                        "\tbridge-ports enp3s0\n\nsource /etc/network/interfaces.d/*\n" % HOST_IP)
        self.node = node
        self.lock = threading.RLock()
        os.makedirs(conf_dir, exist_ok=True)
        if not os.path.exists(self.path):
            self._save(default_state())

    # ------------------------------------------------------------------ state
    def _load(self):
        try:
            with open(self.path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return default_state()

    def _save(self, st):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(st, f, indent=1)
        os.replace(tmp, self.path)

    @property
    def ip_forward(self):
        return self._load()["ip_forward"]

    @ip_forward.setter
    def ip_forward(self, value):
        with self.lock:
            st = self._load()
            st["ip_forward"] = bool(value)
            self._save(st)

    def arp_sweep(self):
        """Guests that only answer ARP when asked appear in `ip neigh` after a sweep."""
        with self.lock:
            st = self._load()
            st["swept"] = True
            self._save(st)
        return True

    def remote_file(self, path):
        """Pretend GitHub: the local checkout, one minor version ahead, with a changelog entry for it."""
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, path), "rb") as f:
            data = f.read()
        if path == "pve-gateway.py":
            m = re.search(rb'^VERSION = "(\d+)\.(\d+)\.(\d+)"', data, re.M)
            if m:
                data = data.replace(m.group(0), b'VERSION = "%d.%d.0"' % (int(m.group(1)), int(m.group(2)) + 1), 1)
        elif path == "CHANGELOG.md":
            m = re.search(rb"^## (\d+)\.(\d+)\.", data, re.M)
            nxt = b"%d.%d.0" % (int(m.group(1)), int(m.group(2)) + 1) if m else b"9.9.0"
            data = data.replace(b"\n## ", b"\n## " + nxt + b" - upcoming\n- Release notes of the new version are listed here before you update.\n\n## ", 1)
        return data

    def path_for(self, real_path):
        """Map a real host path (e.g. /etc/nginx/conf.d/x.conf) into the mock filesystem under .dev."""
        return os.path.join(self.root, real_path.lstrip("/"))

    def sample_wildcards(self):
        return [dict(w) for w in SAMPLE_WILDCARDS]

    def sample_monitors(self):
        return [dict(m) for m in SAMPLE_MONITORS]

    def monitor_http(self, m):
        """HTTP check through the simulated DNS + nginx (or straight to a guest IP)."""
        u = urllib.parse.urlsplit(m["target"])
        tls, host = u.scheme == "https", u.hostname
        time.sleep(0.02)
        if self.resolve(host) == [] and not re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            return False, 3.0, "<urlopen error [Errno -2] Name or service not known>", None
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            res, ms = self.tcp_probe(host, u.port or (443 if tls else 80))
            return res == "ok", ms, "HTTP 200" if res == "ok" else res, None
        st, hdr, _ = self.http_get(HOST_IP, 443 if tls else 80, host, u.path or "/", tls)
        lo, _, hi = m["expect"].partition("-")
        ok = bool(st) and int(lo) <= st <= int(hi or lo)
        days = None
        if tls:
            c = self._load()["issued"].get(self._served_name(host) or "")
            days = int((c["expires"] - time.time()) // 86400) if c else None
        return ok, random.uniform(8, 60), ("HTTP %d" % st if st else "connection refused") + \
            ("" if ok or not st else " (expected %s)" % m["expect"]), days

    def port_open(self, ip, port):
        g = _guest(ip)
        if g:
            return g["status"] == "running" and port in g["ports"] + ([22] if g["type"] == "lxc" else [])
        if ip in (HOST_IP, BRIDGE_IP, "127.0.0.1"):
            return port in [int(a.rsplit(":", 1)[1]) for p_, s_, a, u_ in SS_LINES if p_ == "tcp"] + \
                ([80, 443] if self._load().get("nginx_active", True) else [])
        return False

    def sample_domains(self):
        return [dict(d) for d in SAMPLE_DOMAINS]

    def resolve(self, name):
        if name.endswith(".invalid") or name.startswith("nodns."):
            return []
        if name == "shop.example.com":
            return ["104.21.32.7", "172.67.150.2"]  # Cloudflare proxy addresses
        if name == "app.example.com":
            return [PUBLIC_IP, "2001:db8:ffff::10"]  # AAAA left over from an old server
        return [PUBLIC_IP]

    FOREIGN_SITE = """# another panel installed on the same host (e.g. its own setup script)
server {
    listen %(ip)s:80 default_server;
    server_name admin.example.net _;
    return 301 https://$host$request_uri;
}
server {
    listen %(ip)s:443 ssl default_server;
    server_name admin.example.net;
    ssl_certificate /etc/letsencrypt/live/admin.example.net/fullchain.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;
    return 403;
}
"""

    def _server_blocks(self):
        """[(file, listens, names, body)] for every server block nginx would load (ours + sites-enabled)."""
        files = [(self.path_for("/etc/nginx/conf.d"), "conf.d"), (self.path_for("/etc/nginx/sites-enabled"), "sites-enabled")]
        out = []
        for d, _ in files:
            for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                with open(os.path.join(d, f)) as fh:
                    text = fh.read()
                for block in re.split(r"(?m)^server \{", text)[1:]:
                    listens = [l.split()[0] for l in re.findall(r"listen ([^;]+);", block)]
                    names = " ".join(re.findall(r"server_name ([^;]+);", block)).split()
                    out.append(("/etc/nginx/%s/%s" % (os.path.basename(d), f), listens, names, block))
        return out

    def http_get(self, ip, port, host, path, tls):
        """Answer like nginx: servers bound to exactly ip:port win over wildcard listens, then server_name decides."""
        if not self._load().get("nginx_active", True):
            return 0, {}, b"[Errno 111] Connection refused"
        def binds(l):
            a, _, p = l.rpartition(":") if ":" in l else ("", "", l)
            return int(p) == port, a in ("", "[::]", "0.0.0.0") or a == ip
        blocks = [b for b in self._server_blocks() if any(all(binds(l)) for l in b[1])]
        exact = [b for b in blocks if any(binds(l)[0] and l.rpartition(":")[0] == ip for l in b[1])]
        cands = exact or blocks
        if not cands:
            return 0, {}, b"[Errno 111] Connection refused"
        block = next((b for b in cands if host in b[2]), None) or \
            next((b for b in cands if any("default_server" in x for x in re.findall(r"listen ([^;]+);", b[3]))), cands[0])
        body = block[3]
        srv = {"server": "nginx/1.26.3"}
        acme = re.search(r"location \^~ /\.well-known/acme-challenge/ \{\s*root (\S+);", body)
        if acme and path.startswith("/.well-known/acme-challenge/"):
            f = os.path.join(self.path_for(acme.group(1)), path.lstrip("/"))
            if os.path.isfile(f):
                with open(f, "rb") as fh:
                    return 200, srv, fh.read()
            return 404, srv, b"<html>404 Not Found</html>"
        ret = re.search(r"return 301 (\S+);", body)
        if ret:
            return 301, dict(srv, location=ret.group(1).replace("$host", host).replace("$request_uri", path)), b""
        if re.search(r"return 403;", body):
            return 403, srv, b"<html>403 Forbidden</html>"
        m = re.search(r"proxy_pass https?://([\d.]+):(\d+);", body)
        if not m:
            return 404, srv, b"<html>404 Not Found</html>"
        res, _ = self.tcp_probe(m.group(1), int(m.group(2)))
        return (200, srv, b"guest says hello") if res == "ok" else (502, srv, b"<html>502 Bad Gateway</html>")

    def _nginx_conf(self, dirs=("conf.d", "modules-enabled")):
        out = ""
        for name in dirs:
            d = self.path_for("/etc/nginx/" + name)
            for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                if f.endswith(".conf"):
                    with open(os.path.join(d, f)) as fh:
                        out += fh.read()
        return out

    def _stream_ports(self):
        """Ports nginx listens on for stream {} servers (PROXY protocol port rules)."""
        res = []
        for m in re.finditer(r"^\s*listen (\d+)(?:-(\d+))?;", self._nginx_conf(("modules-enabled",)), re.M):
            res += range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1)
        return res

    def sample_rules(self):
        return [dict(r) for r in SAMPLE_RULES]

    def scenarios(self):
        return dict(SCENARIOS)

    def ifaces(self):
        return ["enp3s0", "vmbr0", "vmbr1"] + [v["vnet"] for v in self._sdn(self._load())["running"]["vnets"]]

    def _sdn(self, st):
        return st.setdefault("sdn", default_sdn())

    def _sdn_addrs(self, st):
        """[(vnet, gateway/prefix, network)] for applied subnets - SDN puts the gateway on the VNet bridge."""
        sdn = self._sdn(st)
        if not sdn.get("version", "").startswith("8"):
            return []
        return [(s["vnet"], "%s/%s" % (s["gateway"], s["subnet"].rsplit("-", 1)[1]),
                 "%s/%s" % tuple(s["subnet"].split("-")[1:])) for s in sdn["running"]["subnets"] if s.get("gateway")]

    def tcp_probe(self, ip, port):
        """('ok'|'refused'|'timeout', ms) for a TCP connect from the host."""
        g = _guest(ip)
        if not g or g["status"] != "running":
            return "timeout", 3000
        return ("ok" if port in g["ports"] else "refused"), random.randint(1, 6)

    def scenario(self, name):
        if name not in SCENARIOS:
            raise ValueError("unknown scenario '%s' (available: %s)" % (name, ", ".join(SCENARIOS)))
        with self.lock:
            st = default_state() if name == "reset" else self._load()
            if name == "reset":
                foreign = os.path.join(self.path_for("/etc/nginx/sites-enabled"), "other-panel")
                if os.path.exists(foreign):
                    os.remove(foreign)
                with open(self.path_for("/etc/pve/firewall/cluster.fw"), "w") as f:
                    f.write(PVEFW_OK)
            nat, flt = st["tables"]["nat"]["chains"], st["tables"]["filter"]["chains"]
            if name == "unhook":
                for chains in (nat, flt):
                    for c in ("PREROUTING", "POSTROUTING", "FORWARD"):
                        if c in chains:
                            chains[c] = [r for r in chains[c] if not r.startswith("-j PVEGW_")]
            elif name == "ip-forward-off":
                st["ip_forward"] = False
            elif name == "forward-drop":
                st["tables"]["filter"]["policy"]["FORWARD"] = "DROP"
            elif name == "pvefw-first":
                flt["FORWARD"] = ["-j PVEFW-FORWARD"] + [r for r in flt["FORWARD"] if r != "-j PVEFW-FORWARD"]
            elif name == "foreign-dnat":
                nat["PREROUTING"].insert(0, "-p tcp -m tcp --dport 8443 -j DNAT --to-destination 10.10.10.99:443")
            elif name in ("dhcp-port-busy", "rogue-dhcp"):
                st.setdefault("dhcp", {})["port_busy" if name == "dhcp-port-busy" else "rogue"] = True
            elif name == "ip-conflict":
                st["arp_conflict"] = {"10.10.20.254": "00:0c:29:5a:11:fe"}
            elif name == "net-drift":
                st["addrs"] = {}
            elif name == "no-ifupdown2":
                st["no_ifupdown2"] = True
            elif name == "dns-port-busy":
                st["dns_busy"] = True
            elif name == "dnsmasq-perms":
                d = self.path_for("/etc/pvegw-dnsmasq")
                if os.path.isdir(d):
                    os.chmod(d, 0o700)
                for b, u in st.get("dhcp", {}).get("units", {}).items():
                    if u.get("active"):
                        self._dhcp_loaded(st, b, self._dhcp_conf(b)[1])
                if st.get("dns", {}).get("active"):
                    self._dns_loaded(st, self._dns_conf())
            elif name == "nat-foreign-overlap":
                nat["POSTROUTING"].append("-s 10.20.30.0/24 -o vmbr0 -j SNAT --to-source 192.168.1.50")
            elif name == "traffic":
                self._bump(st, burst=True)
            elif name == "nginx-stopped":
                st["nginx_active"] = False
            elif name == "nginx-outdated":
                st["nginx_update"] = True
            elif name == "no-stream-module":
                st["stream_module"] = False
            elif name == "nginx-test-fails":
                st["nginx_test_fail"] = True
            elif name == "foreign-site":
                d = self.path_for("/etc/nginx/sites-enabled")
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "other-panel"), "w") as f:
                    f.write(self.FOREIGN_SITE % {"ip": HOST_IP})
            elif name == "le-blocked":
                st["le_blocked"] = True
            elif name == "f2b-ban":
                st["le_blocked"] = True
                flt["f2b-nginx-botsearch"] = ["-s 66.133.109.36/32 -j REJECT --reject-with icmp-port-unreachable",
                                              "-s 64.78.149.164/32 -j REJECT --reject-with icmp-port-unreachable",
                                              "-j RETURN"]
                flt["INPUT"].insert(0, "-p tcp -m multiport --dports 80,443 -j f2b-nginx-botsearch")
            elif name == "dnat-80":
                nat["PREROUTING"].insert(0, "-d %s/32 -p tcp -m multiport --dports 80,443 -j DNAT --to-destination 10.10.10.254"
                                         % HOST_IP)
            elif name == "no-wireguard":
                st["wg"] = {"installed": False, "up": []}
            elif name == "wg-up-fails":
                st["wg"]["fail_next_up"] = True
            elif name == "wg-no-module":
                st["wg"]["no_module"] = True
            elif name == "wg-strip-fails":
                st["wg"]["strip_fails"] = True
            elif name == "wg-port-busy":
                st["wg"]["port_busy"] = True
            elif name == "wg-unmanaged":
                path = self.path_for("/etc/wireguard/wg1.conf")
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write("[Interface]\nAddress = 10.98.0.1/24\nListenPort = 51900\nPrivateKey = %s\n"
                            % base64.b64encode(os.urandom(32)).decode())
                st["wg"]["up"] = [n for n in st["wg"]["up"] if n != "wg1"] + ["wg1"]
                st["wg"]["foreign"] = ["wg1"]
            elif name == "wg-lost":
                # the old (<=1.15) format: header without the marker, peers named in comments; one device's private
                # key is still in <config dir>/wireguard, as the old version left it there
                keys = os.path.join(os.path.dirname(self.path), "wireguard")
                os.makedirs(keys, exist_ok=True)
                dev_priv = base64.b64encode(hashlib.sha256(b"lost-phone").digest()).decode()
                with open(os.path.join(keys, "0a1b2c3d.key"), "w") as f:
                    f.write(dev_priv + "\n")
                dev_pub = base64.b64encode(hashlib.sha256(dev_priv.encode()).digest()).decode()  # = mock `wg pubkey`
                site_pub = base64.b64encode(hashlib.sha256(b"lost-office").digest()).decode()
                path = self.path_for("/etc/wireguard/wg3.conf")
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write("# Generated by pve-gateway 1.14.0 - managed in the web UI (VPN tab); changes here are overwritten.\n"
                            "[Interface]\nAddress = 10.97.0.1/24\nListenPort = 51830\nPrivateKey = %s\n\n"
                            "# phone (device)\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.97.0.2/32\n\n"
                            "# office (site)\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.97.0.3/32, 192.168.77.0/24\n"
                            "Endpoint = office.example.com:51820\nPersistentKeepalive = 25\n"
                            % (base64.b64encode(hashlib.sha256(b"lost-wg3").digest()).decode(), dev_pub,
                               base64.b64encode(hashlib.sha256(b"lost-psk").digest()).decode(), site_pub))
                st["wg"]["up"] = [n for n in st["wg"]["up"] if n != "wg3"] + ["wg3"]
                st["wg"].setdefault("units", {})["wg3"] = "active"
            elif name == "wg-down":
                for n in st["wg"]["up"]:
                    st["wg"].setdefault("routes", {}).pop(n, None)
                st["wg"]["up"] = [n for n in st["wg"]["up"] if n in st["wg"].get("foreign", [])]
            elif name == "no-dnsmasq":
                self._sdn(st)["dnsmasq"] = False
            elif name == "no-sdn":
                self._sdn(st)["version"] = "7.4-17"
            elif name == "sdn-pending":
                self._sdn(st)["cfg"]["vnets"][0]["alias"] = "lab network (renamed)"
            elif name == "no-fail2ban":
                st["f2b"] = {"installed": False, "jails": {}}
            elif name == "pvefw-no-http":
                st["pvefw"]["options"]["enable"] = 1
                with open(self.path_for("/etc/pve/firewall/cluster.fw"), "w") as f:
                    f.write(PVEFW_OK.replace("IN HTTP(ACCEPT) -log nolog\n", "").replace("IN HTTPS(ACCEPT) -log nolog\n", ""))
            elif name == "cert-expiring":
                for c in st["issued"].values():
                    c["expires"] = time.time() + 5 * 86400 + 3600
            self._save(st)
        return SCENARIOS[name]

    # ------------------------------------------------------------------ dispatch
    def exec(self, cmd, data=None):
        cmd = list(cmd)
        if cmd[:1] == ["timeout"]:
            cmd = cmd[2:]
        fn = getattr(self, "c_" + cmd[0].replace("-", "_"), None)
        if not fn:
            return 127, "(mock) command not found: %s" % cmd[0]
        with self.lock:
            st = self._load()
            rc, out, changed = fn(st, cmd[1:], data)
            if changed:
                self._save(st)
        time.sleep(0.005)
        return rc, out

    # ------------------------------------------------------------------ iptables
    def _hooked(self, st, table, chain, target):
        return ("-j " + target) in st["tables"][table]["chains"].get(chain, [])

    def _bump(self, st, burst=False):
        """Fake incoming traffic on our DNAT rules (only if they'd really be hit)."""
        if not self._hooked(st, "nat", "PREROUTING", "PVEGW_PRE"):
            return
        for rule in st["tables"]["nat"]["chains"].get("PVEGW_PRE", []):
            to = (_opt(rule, "--to-destination") or "").split(":")[0]
            g = _guest(to)
            if not g or g["status"] != "running" or (not burst and random.random() < 0.5):
                continue
            pk = random.randint(20, 80) if burst else random.randint(1, 4)
            c = st["counters"].setdefault("nat|PVEGW_PRE|" + rule, [0, 0])
            c[0] += pk
            c[1] += pk * random.randint(52, 1400)
        if self._hooked(st, "nat", "POSTROUTING", "PVEGW_POST"):  # guests opening connections to the internet
            for rule in st["tables"]["nat"]["chains"].get("PVEGW_POST", []):
                if "gw:nat:" in rule and (burst or random.random() < 0.5):
                    c = st["counters"].setdefault("nat|PVEGW_POST|" + rule, [0, 0])
                    c[0] += random.randint(5, 40) if burst else random.randint(1, 3)
                    c[1] += c[0] and random.randint(60, 600)

    def c_iptables(self, st, a, data):
        if a == ["--version"]:
            return 0, "iptables v1.8.9 (nf_tables)  [mock]", False
        table = "filter"
        if a[:1] == ["-t"]:
            table, a = a[1], a[2:]
        if table not in st["tables"]:
            return 3, "iptables v1.8.9 (nf_tables): table '%s' does not exist" % table, False
        t = st["tables"][table]
        chains = t["chains"]
        op, chain = a[0], (a[1] if len(a) > 1 and not a[1].startswith("-") else None)
        if chain and chain not in chains:
            return 1, "iptables: No chain/target/match by that name.", False

        if op == "-S":
            out = []
            for c in ([chain] if chain else chains):
                out.append("-P %s %s" % (c, t["policy"][c]) if c in t["policy"] else "-N " + c)
            for c in ([chain] if chain else chains):
                out += ["-A %s %s" % (c, r) for r in chains[c]]
            return 0, "\n".join(out), False
        if op == "-L":
            return 0, self._list(st, table, chain), False
        if op in ("-C", "-D", "-I"):
            rest = a[2:]
            pos = 1
            if op == "-I" and rest and rest[0].isdigit():
                pos, rest = int(rest[0]), rest[1:]
            rule = " ".join(rest)
            target = _opt(rule, "-j")
            if target not in TARGETS and target not in chains:
                return 2, "iptables v1.8.9 (nf_tables): Chain '%s' does not exist" % target, False
            if op == "-I":
                chains[chain].insert(pos - 1, rule)
                return 0, "", True
            if rule not in chains[chain]:
                return 1, "iptables: Bad rule (does a matching rule exist in that chain?).", False
            if op == "-D":
                chains[chain].remove(rule)
                return 0, "", True
            return 0, "", False
        if op == "-F":
            chains[chain] = []
            st["counters"] = {k: v for k, v in st["counters"].items() if not k.startswith("%s|%s|" % (table, chain))}
            return 0, "", True
        if op == "-X":
            if chain in t["policy"]:
                return 1, "iptables: can't delete built-in chain", False
            if chains[chain] or any(("-j " + chain) in r for rs in chains.values() for r in rs):
                return 1, "iptables v1.8.9 (nf_tables): CHAIN_USER_DEL failed (Device or resource busy): chain %s" % chain, False
            del chains[chain]
            return 0, "", True
        return 2, "(mock) unsupported iptables call: %s" % " ".join(a), False

    def _list(self, st, table, chain):
        t = st["tables"][table]
        if chain in t["policy"]:
            head = "Chain %s (policy %s 0 packets, 0 bytes)" % (chain, t["policy"][chain])
        else:
            refs = sum(r.endswith("-j " + chain) for rs in t["chains"].values() for r in rs)
            head = "Chain %s (%d references)" % (chain, refs)
        out = [head, "num      pkts      bytes target         prot opt in     out     source               destination"]
        for i, r in enumerate(t["chains"][chain], 1):
            pk, by = st["counters"].get("%s|%s|%s" % (table, chain, r), [0, 0])
            extra = re.sub(r"(^| )(-[pjiosd]) \S+", "", r).strip()
            out.append("%-4d %9d %10d %-14s %-4s --  %-6s %-7s %-20s %-20s %s" % (
                i, pk, by, _opt(r, "-j"), _opt(r, "-p") or "all", _opt(r, "-i") or "*", _opt(r, "-o") or "*",
                _opt(r, "-s") or "0.0.0.0/0", _opt(r, "-d") or "0.0.0.0/0", extra))
        return "\n".join(out)

    def c_iptables_save(self, st, a, data):
        counts = "-c" in a
        tables = [a[a.index("-t") + 1]] if "-t" in a else list(st["tables"])
        if counts:
            self._bump(st)
        out = ["# Generated by iptables-save v1.8.9 (mock) on %s" % time.ctime()]
        for tn in tables:
            t = st["tables"][tn]
            out.append("*" + tn)
            out += [":%s %s [0:0]" % (c, t["policy"].get(c, "-")) for c in t["chains"]]
            for c, rules in t["chains"].items():
                for r in rules:
                    pk, by = st["counters"].get("%s|%s|%s" % (tn, c, r), [0, 0])
                    out.append(("[%d:%d] " % (pk, by) if counts else "") + "-A %s %s" % (c, r))
            out.append("COMMIT")
        return 0, "\n".join(out), counts

    def c_iptables_restore(self, st, a, data):
        new = json.loads(json.dumps(st))
        table = None
        for n, line in enumerate((data or "").splitlines(), 1):
            line = line.strip()
            fail = (1, "iptables-restore v1.8.9 (nf_tables): line %d failed: %s" % (n, line), False)
            if not line or line.startswith("#"):
                continue
            if line.startswith("*"):
                table = line[1:]
                if table not in new["tables"]:
                    return fail
            elif line == "COMMIT":
                table = None
            elif table is None:
                return fail
            elif line.startswith(":"):
                name = line[1:].split()[0]
                tb = new["tables"][table]
                tb["chains"][name] = []  # declared chains are flushed, even with --noflush
                new["counters"] = {k: v for k, v in new["counters"].items() if not k.startswith("%s|%s|" % (table, name))}
            else:
                m = re.match(r"^-A (\S+) (.+)$", line)
                chains = new["tables"][table]["chains"]
                if not m or m.group(1) not in chains:
                    return fail
                target = _opt(m.group(2), "-j")
                if target not in TARGETS and target not in chains:
                    return fail
                if line.count('"') % 2:
                    return fail
                chains[m.group(1)].append(m.group(2))
        if table is not None:
            return 1, "iptables-restore: COMMIT expected at line %d" % (n + 1), False
        if "--test" in a or "-t" in a:  # parse only
            return 0, "", False
        st.clear()
        st.update(new)
        return 0, "", True

    # ------------------------------------------------------------------ network tools
    def c_pvesubscription(self, st, a, data):
        return 0, "message: There is no subscription key\nserverid: 0123456789ABCDEF0123456789ABCDEF\nstatus: notfound", False

    def c_ip(self, st, a, data):
        w = st["wg"]
        if "link" in a and "show" in a:
            name = a[-1]
            if name in w["up"]:
                flags = "POINTOPOINT,NOARP" + ("" if name in w.get("admin_down", []) else ",UP,LOWER_UP")
                return 0, ("12: %s: <%s> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\\"
                           "    link/none" % (name, flags)), False
            if name in ("vmbr0", "vmbr1", "enp3s0", "lo"):
                return 0, "2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500" % name, False
            return 1, 'Device "%s" does not exist.' % name, False
        if "route" in a and ("replace" in a or "del" in a):
            dev, net = a[a.index("dev") + 1], a[a.index("replace" if "replace" in a else "del") + 1]
            if dev not in w["up"]:
                return 1, 'Cannot find device "%s"' % dev, False
            r = w.setdefault("routes", {}).setdefault(dev, [])
            if "replace" in a and net not in r:
                r.append(net)
            elif "del" in a:
                if net not in r:
                    return 2, "RTNETLINK answers: No such process", False
                r.remove(net)
            return 0, "", True
        if "route" in a and "show" in a and "dev" in a:
            dev = a[a.index("dev") + 1]
            if dev not in w["up"]:
                return 1, 'Cannot find device "%s"' % dev, False
            addr = self._wg_addr(dev)
            out = []
            if addr:
                itf = ipaddress.ip_interface(addr)
                out.append("%s proto kernel scope link src %s" % (itf.network, itf.ip))
            out += ["%s scope link" % n.replace("/32", "") if n.endswith("/32") else "%s scope link" % n
                    for n in w.get("routes", {}).get(dev, [])]
            return 0, "\n".join(out), False
        if "-6" in a and "addr" in a:
            return 0, "\n".join(["lo               UNKNOWN        ::1/128",
                                 "vmbr0            UP             fe80::be24:11ff:fe00:1/64",
                                 "vmbr1            UP             fe80::be24:11ff:fe00:2/64"]), False
        if "neigh" in a:
            out = ["192.168.1.1 dev vmbr0 lladdr 00:1a:2b:3c:4d:5e REACHABLE"]
            for g in GUESTS:
                visible = not g.get("no_arp") or (st.get("swept") and not g.get("silent"))
                if g["status"] == "running" and visible and g["ip"].startswith("10.10.10."):
                    out.append("%s dev vmbr1 lladdr %s %s" % (g["ip"], _mac(g["vmid"]), random.choice(["REACHABLE", "STALE"])))
            out.append("10.10.10.99 dev vmbr1 FAILED")
            return 0, "\n".join(out), False
        if a[:2] == ["route", "get"]:
            ip = a[2]
            if ip.startswith("10.10.10."):
                return 0, "%s dev vmbr1 src %s uid 0 \n    cache " % (ip, BRIDGE_IP), False
            if ip.startswith("192.168.50."):
                return 0, "%s via 10.10.10.254 dev vmbr1 src %s uid 0 \n    cache " % (ip, BRIDGE_IP), False
            if ip.startswith("192.168.1."):
                return 0, "%s dev vmbr0 src %s uid 0 \n    cache " % (ip, HOST_IP), False
            return 0, "%s via 192.168.1.1 dev vmbr0 src %s uid 0 \n    cache " % (ip, HOST_IP), False
        if "addr" in a and ("add" in a or "del" in a):
            dev, cidr = a[a.index("dev") + 1], a[a.index("add" if "add" in a else "del") + 1]
            if dev not in ("vmbr0", "vmbr1", "enp3s0"):
                return 1, 'Cannot find device "%s"' % dev, False
            extra = st.setdefault("addrs", {}).setdefault(dev, [])
            if "add" in a:
                if cidr in extra or cidr.split("/")[0] in (HOST_IP, BRIDGE_IP):
                    return 2, "RTNETLINK answers: File exists", False
                extra.append(cidr)
            else:
                if cidr not in extra:
                    return 2, "RTNETLINK answers: Cannot assign requested address", False
                extra.remove(cidr)
            return 0, "", True
        if "addr" in a:
            extra = st.get("addrs", {})
            lines = [
                "lo               UNKNOWN        127.0.0.1/8",
                "enp3s0           UP             " + " ".join(extra.get("enp3s0", [])),
                "vmbr0            UP             %s/24 %s" % (HOST_IP, " ".join(extra.get("vmbr0", []))),
                "vmbr1            UP             %s/24 %s" % (BRIDGE_IP, " ".join(extra.get("vmbr1", []))),
            ] + ["%-16s UP             %s" % (v, a) for v, a, n in self._sdn_addrs(st)] + [
                "tap100i0         UNKNOWN        ",
                "veth101i0@if2    UP             ",
            ] + ["%-16s UNKNOWN        %s" % (n, self._wg_addr(n)) for n in w["up"]]
            if "dev" in a:
                dev = a[a.index("dev") + 1]
                lines = [l for l in lines if l.split()[:1] == [dev]]
                if not lines:
                    return 1, 'Device "%s" does not exist.' % dev, False
            return 0, "\n".join(l.rstrip() for l in lines), False
        if "route" in a:
            return 0, "\n".join([
                "default via 192.168.1.1 dev vmbr0 proto kernel onlink",
                "10.10.10.0/24 dev vmbr1 proto kernel scope link src %s" % BRIDGE_IP,
                "192.168.1.0/24 dev vmbr0 proto kernel scope link src %s" % HOST_IP,
                "192.168.50.0/24 via 10.10.10.254 dev vmbr1",
            ] + ["%s dev %s proto kernel scope link src %s" % (n, v, a.split("/")[0]) for v, a, n in self._sdn_addrs(st)]
                + ["%s dev %s proto kernel scope link src %s" % (ipaddress.ip_interface(self._wg_addr(n)).network, n,
                                                                  self._wg_addr(n).split("/")[0]) for n in w["up"] if self._wg_addr(n)]
                + ["%s dev %s scope link" % (r, n) for n in w["up"] for r in w.get("routes", {}).get(n, [])]), False
        return 1, "(mock) unsupported ip call", False

    def c_ping(self, st, a, data):
        ip = a[-1]
        g = _guest(ip)
        if g and g["status"] == "running" and not g.get("no_ping"):
            ms = random.uniform(0.15, 0.6)
            return 0, ("PING {0} ({0}) 56(84) bytes of data.\n64 bytes from {0}: icmp_seq=1 ttl=64 time={1:.3f} ms\n\n"
                       "--- {0} ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss, time 0ms").format(ip, ms), False
        return 1, ("PING {0} ({0}) 56(84) bytes of data.\n\n--- {0} ping statistics ---\n"
                   "1 packets transmitted, 0 received, 100% packet loss, time 0ms").format(ip), False

    def c_ss(self, st, a, data):
        procs = "p" in (a[0] if a else "")
        lines = list(SS_LINES)
        lines += [("udp", "UNCONN", "0.0.0.0:%d" % self._wg_port(n), "") for n in st["wg"]["up"]]
        dn = st.get("dns", {})
        for i, ip in enumerate(dn.get("listen", []) if dn.get("active") else []):
            lines += [("udp", "UNCONN", "%s:53" % ip, 'users:(("dnsmasq",pid=4300,fd=%d))' % (4 + 2 * i)),
                      ("tcp", "LISTEN", "%s:53" % ip, 'users:(("dnsmasq",pid=4300,fd=%d))' % (5 + 2 * i))]
        lines.append(("udp", "UNCONN", "127.0.0.53%lo:53", 'users:(("systemd-resolve",pid=612,fd=13))'))
        if st.get("dns_busy"):
            lines += [("udp", "UNCONN", "0.0.0.0:53", 'users:(("named",pid=930,fd=512))'),
                      ("tcp", "LISTEN", "0.0.0.0:53", 'users:(("named",pid=930,fd=513))')]
        d = st.get("dhcp", {})
        lines += [("udp", "UNCONN", "0.0.0.0%%%s:67" % b, 'users:(("dnsmasq",pid=%d,fd=4))' % (4100 + i))
                  for i, (b, u) in enumerate(sorted(d.get("units", {}).items())) if u.get("active")]
        if d.get("port_busy"):
            lines.append(("udp", "UNCONN", "0.0.0.0:67", 'users:(("dhcpd",pid=902,fd=7))'))
        if st["wg"].get("port_busy"):
            lines.append(("udp", "UNCONN", "0.0.0.0:51821", 'users:(("openvpn",pid=1777,fd=6))'))
        if st.get("nginx_active", True):
            lines += [("tcp", "LISTEN", "0.0.0.0:80", 'users:(("nginx",pid=3010,fd=6))'),
                      ("tcp", "LISTEN", "0.0.0.0:443", 'users:(("nginx",pid=3010,fd=8))')]
            lines += [("tcp", "LISTEN", "0.0.0.0:%d" % p, 'users:(("nginx",pid=3010,fd=%d))' % (10 + i))
                      for i, p in enumerate(self._stream_ports()[:50])]
        return 0, "\n".join("%-5s %-6s 0      4096  %21s %21s %s" % (
            p, s, addr, "*:*" if addr.startswith("*") else "0.0.0.0:*", u if procs else "") for p, s, addr, u in lines), False

    # ------------------------------------------------------------------ nginx / certbot / systemd
    STREAM_SO = "/usr/lib/nginx/modules/ngx_stream_module.so"
    STREAM_LOADER = "/etc/nginx/modules-enabled/50-mod-stream.conf"

    def _stream_files(self, st):
        """Debian's libnginx-mod-stream: the .so plus a modules-enabled file that loads it."""
        so, loader = self.path_for(self.STREAM_SO), self.path_for(self.STREAM_LOADER)
        if st.get("stream_module", True):
            for path, text in ((so, "(mock module)"), (loader, "load_module modules/ngx_stream_module.so;\n")):
                if not os.path.exists(path):
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w") as f:
                        f.write(text)
        else:
            for path in (so, loader):
                if os.path.exists(path):
                    os.remove(path)

    def c_nginx(self, st, a, data):
        self._stream_files(st)
        if a == ["-V"]:
            return 0, ("nginx version: nginx/1.22.1\nbuilt with OpenSSL 3.0.11 19 Sep 2023\nTLS SNI support enabled\n"
                       "configure arguments: --with-cc-opt='-g -O2' --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf "
                       "--with-http_ssl_module --with-http_v2_module --with-http_realip_module "
                       "--with-stream=dynamic --with-stream_ssl_module --with-mail=dynamic"), False
        if a == ["-v"]:
            return 0, "nginx version: nginx/1.22.1", False
        if a == ["-T"]:
            out = ["nginx: the configuration file /etc/nginx/nginx.conf syntax is ok",
                   "# configuration file /etc/nginx/nginx.conf:",
                   "include /etc/nginx/modules-enabled/*.conf;\n"
                   "http {\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}"]
            for d in ("modules-enabled", "conf.d", "sites-enabled"):
                p = self.path_for("/etc/nginx/" + d)
                for f in sorted(os.listdir(p)) if os.path.isdir(p) else []:
                    with open(os.path.join(p, f)) as fh:
                        out += ["# configuration file /etc/nginx/%s/%s:" % (d, f), fh.read()]
            return 0, "\n".join(out), False
        if a == ["-t"]:
            conf = self._nginx_conf()
            if st.get("nginx_test_fail"):
                st["nginx_test_fail"] = False
                return 1, ('nginx: [emerg] unknown directive "proxy_pas" in /etc/nginx/conf.d/pve-gateway.conf:42\n'
                           "nginx: configuration file /etc/nginx/nginx.conf test failed  [mock: nginx-test-fails]"), True
            mods = self._nginx_conf(("modules-enabled",))
            if re.search(r"^stream \{", mods, re.M) and "ngx_stream_module" not in mods:
                n = mods[:mods.index("stream {")].count("\n") + 1
                return 1, ('nginx: [emerg] unknown directive "stream" in /etc/nginx/modules-enabled/zz-pve-gateway-stream.conf:%d\n'
                           "nginx: configuration file /etc/nginx/nginx.conf test failed" % n), False
            if mods.count("ngx_stream_module") > 1:
                return 1, ('nginx: [emerg] module "ngx_stream_module" is already loaded in '
                           "/etc/nginx/modules-enabled/zz-pve-gateway-stream.conf:4\n"
                           "nginx: configuration file /etc/nginx/nginx.conf test failed"), False
            if conf.count("{") != conf.count("}"):
                return 1, "nginx: [emerg] unexpected end of file, expecting \"}\" in /etc/nginx/conf.d/pve-gateway.conf", False
            for path in re.findall(r"ssl_certificate (\S+);", conf):
                if self._cert_name(path) not in st["issued"]:
                    return 1, ('nginx: [emerg] cannot load certificate "%s": BIO_new_file() failed\n'
                               "nginx: configuration file /etc/nginx/nginx.conf test failed" % path), False
            return 0, ("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
                       "nginx: configuration file /etc/nginx/nginx.conf test is successful"), False
        return 1, "(mock) unsupported nginx call", False

    def _dns01(self, a, names):
        """Simulate certbot's DNS plugin talking to the provider API. Returns error text or None."""
        auth = a[a.index("--authenticator") + 1]
        if auth not in DNS_PLUGINS:
            return "Could not choose appropriate plugin: The requested %s plugin does not appear to be installed" % auth
        cred = a[a.index("--%s-credentials" % auth) + 1]
        try:
            with open(cred) as f:
                text = f.read()
        except OSError:
            return "Error: File not found: %s" % cred
        if re.search(r"=\s*bad\s*$", text, re.M):
            return ("Encountered exception during recovery: certbot.errors.PluginError: Error determining zone_id: "
                    "6003 Invalid request headers. Please confirm that you have supplied valid Cloudflare API credentials. "
                    "(Did you copy your entire API token/key? To use Cloudflare tokens, you'll need the python package "
                    "cloudflare>=2.3.1. This certbot is running cloudflare 2.11.1)")
        zone = names[0]
        if zone.endswith(".invalid"):
            return ("Encountered exception during recovery: certbot.errors.PluginError: Unable to determine zone identifier "
                    "for %s using zone names: ['%s', 'invalid']" % (zone, zone))
        time.sleep(1)  # "Waiting 10 seconds for DNS changes to propagate"
        return None

    def _le_log(self, domain, kind, detail):
        """A letsencrypt.log like certbot writes it (incl. lines that must be filtered out of the Debug view)."""
        p = self.path_for("/var/log/letsencrypt/letsencrypt.log")
        os.makedirs(os.path.dirname(p), exist_ok=True)
        t = time.strftime("%Y-%m-%d %H:%M:%S,000")
        with open(p, "w") as f:
            f.write("\n".join([
                "%s:DEBUG:certbot._internal.main:certbot version: 4.0.0" % t,
                "%s:DEBUG:acme.client:Sending POST request to https://acme-v02.api.letsencrypt.org/acme/new-acct:" % t,
                '{"contact": ["mailto:someone@example.com"], "termsOfServiceAgreed": true}',
                '  "payload": "eyJjb250YWN0IjpbIm1haWx0bzpzb21lb25lQGV4YW1wbGUuY29tIl19",',
                "%s:INFO:certbot._internal.auth_handler:Performing the following challenges:" % t,
                "%s:INFO:certbot._internal.auth_handler:http-01 challenge for %s" % (t, domain),
                "%s:INFO:certbot._internal.auth_handler:Waiting for verification..." % t,
                '{', '  "identifier": {"type": "dns", "value": "%s"},' % domain, '  "status": "invalid",',
                '  "challenges": [{', '      "type": "http-01", "status": "invalid",',
                '      "error": {', '        "type": "urn:ietf:params:acme:error:%s",' % kind,
                '        "detail": "%s",' % detail, '        "status": 400', "      }", "  }]", "}",
                "%s:INFO:certbot._internal.auth_handler:Cleaning up challenges" % t,
                "%s:DEBUG:certbot._internal.log:Exiting abnormally:" % t,
                "certbot.errors.AuthorizationError: Some challenges have failed.",
                "%s:ERROR:certbot._internal.log:Some challenges have failed." % t, ""]))

    def c_fail2ban_client(self, st, a, data):
        f = st["f2b"]
        if not f["installed"]:
            return 127, "(mock) command not found: fail2ban-client", False
        if a == ["--version"]:
            return 0, "Fail2Ban v1.1.0", False
        if a == ["ping"]:
            return 0, "Server replied: pong", False
        if a == ["-t"]:
            conf = _read_text(self.path_for("/etc/fail2ban/jail.d/pve-gateway.local"))
            if "maxretry = 0" in conf:
                return 1, "ERROR  Failed during configuration: maxretry must be > 0", False
            return 0, "OK: configuration test is successful", False
        if a == ["reload"]:  # enable exactly the jails our file turns on
            conf = _read_text(self.path_for("/etc/fail2ban/jail.d/pve-gateway.local"))
            if conf:
                on = re.findall(r"^\[([\w-]+)\]\nenabled = true", conf, re.M)
                f["jails"] = {j: f["jails"].get(j, {"failed": 0, "failed_total": 0, "banned_total": 0, "ips": []}) for j in on}
            return 0, "OK", True
        if a == ["status"]:
            return 0, "Status\n|- Number of jail:\t%d\n`- Jail list:\t%s" % (len(f["jails"]), ", ".join(f["jails"])), False
        if a[0] == "status" and len(a) == 2:
            j = f["jails"].get(a[1])
            if not j:
                return 255, "Sorry but the jail '%s' does not exist" % a[1], False
            return 0, ("Status for the jail: %s\n|- Filter\n|  |- Currently failed:\t%d\n|  |- Total failed:\t%d\n"
                       "`- Actions\n   |- Currently banned:\t%d\n   |- Total banned:\t%d\n   `- Banned IP list:\t%s"
                       % (a[1], j["failed"], j["failed_total"], len(j["ips"]), j["banned_total"], " ".join(j["ips"]))), False
        if a[:2] == ["unban", "--all"]:
            n = sum(len(j["ips"]) for j in f["jails"].values())
            for j in f["jails"].values():
                j["ips"] = []
            return 0, str(n), True
        if a[0] == "set" and len(a) == 4 and a[2] in ("banip", "unbanip"):
            j = f["jails"].get(a[1])
            if not j:
                return 255, "Sorry but the jail '%s' does not exist" % a[1], False
            if a[2] == "banip" and a[3] not in j["ips"]:
                j["ips"].append(a[3])
                j["banned_total"] += 1
            elif a[2] == "unbanip":
                if a[3] not in j["ips"]:
                    return 255, "IP %s is not banned" % a[3], False
                j["ips"].remove(a[3])
            return 0, "1", True
        return 1, "(mock) unsupported fail2ban-client call", False

    def c_wg(self, st, a, data):
        if not st["wg"]["installed"]:
            return 127, "(mock) command not found: wg", False
        if a == ["--version"]:
            return 0, "wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/", False
        if a in (["genkey"], ["genpsk"]):
            return 0, base64.b64encode(os.urandom(32)).decode(), False
        if a == ["pubkey"]:
            return 0, base64.b64encode(hashlib.sha256((data or "").strip().encode()).digest()).decode(), False
        if a[:1] == ["syncconf"]:
            return (0, "", False) if a[1] in st["wg"]["up"] else (1, "Unable to access interface: No such device", False)
        if a[:2] == ["show", "interfaces"]:
            return 0, " ".join(st["wg"]["up"]), False
        if a[:1] == ["show"]:
            if len(a) == 1:
                return 0, "\n".join("interface: %s\n  public key: (mock)\n  private key: (hidden)\n  listening port: 51820"
                                    % n for n in st["wg"]["up"]), False
            if a[1] not in st["wg"]["up"]:
                return 1, "Unable to access interface: No such device", False
            if a[2:] == ["listen-port"]:
                return 0, str(self._wg_port(a[1])), False
            if a[2:] == ["dump"]:
                conf = _read_text(self.path_for("/etc/wireguard/%s.conf" % a[1]))
                port = re.search(r"ListenPort = (\d+)", conf)
                out = ["(hidden)\t(mock-public)\t%s\toff" % (port.group(1) if port else "51820")]
                for i, block in enumerate(conf.split("[Peer]")[1:]):
                    pub = re.search(r"PublicKey = (\S+)", block).group(1)
                    allowed = re.search(r"AllowedIPs = (.+)", block).group(1).replace(" ", "")
                    online = i % 2 == 0
                    seed = int(hashlib.md5(pub.encode()).hexdigest()[:6], 16)
                    out.append("\t".join([pub, "(none)", "198.51.100.%d:%d" % (seed % 200 + 20, 40000 + seed % 20000) if online else "(none)",
                                          allowed, str(int(time.time()) - 25 - seed % 60) if online else "0",
                                          str(seed * 913 if online else 0), str(seed * 211 if online else 0), "off"]))
                return 0, "\n".join(out), False
            return 0, "interface: %s" % a[1], False
        return 1, "(mock) unsupported wg call", False

    def _wg_conf(self, name):
        return _read_text(self.path_for("/etc/wireguard/%s.conf" % name))

    def _wg_port(self, name):
        m = re.search(r"ListenPort = (\d+)", self._wg_conf(name))
        return int(m.group(1)) if m else 51820

    def _wg_addr(self, name):
        m = re.search(r"^Address = (\S+)", self._wg_conf(name), re.M)
        return m.group(1) if m else ""

    def _wg_allowed(self, name):
        return [x.strip() for m in re.findall(r"^AllowedIPs = (.+)$", self._wg_conf(name), re.M) for x in m.split(",")]

    def _base_routes(self, st):
        return ["192.168.1.0/24", "10.10.10.0/24", "192.168.50.0/24"] + [n for v, a_, n in self._sdn_addrs(st)]

    def _wg_up(self, st, name):
        """wg-quick up: like the real one, a failing step deletes the interface it just created."""
        w = st["wg"]
        conf = self._wg_conf(name)
        if name in w["up"]:
            return 1, "wg-quick: `%s' already exists" % name
        if not conf:
            return 1, "wg-quick: `/etc/wireguard/%s.conf' does not exist" % name
        if w.get("no_module"):
            return 2, ("[#] ip link add %s type wireguard\nError: Unknown device type.\n"
                       "Unable to access interface: Protocol not supported\n[#] ip link delete dev %s" % (name, name))
        steps = ["[#] ip link add %s type wireguard" % name, "[#] wg setconf %s /dev/fd/63" % name,
                 "[#] ip -4 address add %s dev %s" % (self._wg_addr(name), name), "[#] ip link set mtu 1420 up dev %s" % name]
        net = self._wg_addr(name)
        taken = set(self._base_routes(st)) | {r for k, v in w.get("routes", {}).items() if k != name for r in v}
        for n in self._wg_allowed(name):
            steps.append("[#] ip -4 route add %s dev %s" % (n, name))
            if w.pop("fail_next_up", False) or n in taken:
                return 2, "\n".join(steps + ["RTNETLINK answers: File exists", "[#] ip link delete dev %s" % name])
        w["up"].append(name)
        w.setdefault("routes", {})[name] = [n for n in self._wg_allowed(name) if n != net]
        return 0, "\n".join(steps)

    def c_wg_quick(self, st, a, data):
        if not st["wg"]["installed"]:
            return 127, "(mock) command not found: wg-quick", False
        verb, name = a[0], a[1]
        conf = self._wg_conf(name)
        if verb == "up":
            rc, out = self._wg_up(st, name)
            return rc, out, True
        if verb == "down":
            if name not in st["wg"]["up"]:
                return 1, "wg-quick: `%s' is not a WireGuard interface" % name, False
            st["wg"]["up"].remove(name)
            st["wg"].setdefault("routes", {}).pop(name, None)
            return 0, "[#] ip link delete dev %s" % name, True
        if verb == "strip":
            if st["wg"].get("strip_fails"):
                return 1, "wg-quick: Line unrecognized: `MTU=auto'", False
            if not conf:
                return 1, "wg-quick: `/etc/wireguard/%s.conf' does not exist" % name, False
            return 0, "\n".join(l for l in conf.splitlines() if not re.match(r"^(Address|DNS|MTU|Table|PreUp|PostUp|PreDown|PostDown)\s*=", l)), False
        return 1, "(mock) unsupported wg-quick call", False

    def _wg_unit(self, st, verb, name):
        """systemd's wg-quick@<name>: a oneshot that stays "active" even if the interface is deleted behind its back."""
        w = st["wg"]
        units = w.setdefault("units", {})
        state = units.get(name, "inactive")
        if verb == "is-active":
            return (0 if state == "active" else 3), state
        if verb == "is-enabled":
            return (0, "enabled") if name in w.get("enabled", []) else (1, "disabled")
        if verb in ("enable", "disable"):
            en = set(w.get("enabled", []))
            (en.add if verb == "enable" else en.discard)(name)
            w["enabled"] = sorted(en)
            return 0, ""
        if verb == "reset-failed":
            if state == "failed":
                units[name] = "inactive"
            return 0, ""
        if verb in ("stop", "restart"):
            if name in w["up"]:
                w["up"].remove(name)
                w.setdefault("routes", {}).pop(name, None)
            units[name] = "inactive"
            if verb == "stop":
                return 0, ""
        if verb in ("start", "restart"):
            if units.get(name) == "active":
                return 0, ""  # systemd: starting an active unit does nothing
            rc, out = self._wg_up(st, name)
            w.setdefault("journal", {})[name] = out
            if rc != 0:
                units[name] = "failed"
                return 1, ("Job for wg-quick@%s.service failed because the control process exited with error code.\n"
                           "See \"systemctl status wg-quick@%s.service\" and \"journalctl -xeu wg-quick@%s.service\" for details."
                           % (name, name, name))
            units[name] = "active"
            return 0, ""
        return 1, "(mock) unsupported systemctl call for wg-quick@%s" % name

    def c_journalctl(self, st, a, data):
        unit = a[a.index("-u") + 1] if "-u" in a else ""
        if unit.startswith("wg-quick@"):
            return 0, st["wg"].get("journal", {}).get(unit.split("@", 1)[1], "-- No entries --"), False
        if unit == "pvegw-dns":
            return 0, st.get("dns", {}).get("journal", "-- No entries --"), False
        if unit.startswith("pvegw-dhcp@"):
            return 0, st.get("dhcp", {}).get("journal", {}).get(unit.split("@", 1)[1], "-- No entries --"), False
        return 0, "-- No entries --", False

    def c_modprobe(self, st, a, data):
        if "wireguard" in a and st["wg"].get("no_module"):
            return 1, "modprobe: FATAL: Module wireguard not found in directory /lib/modules/6.8.12-4-pve", False
        return 0, "", False

    def c_apt(self, st, a, data):
        if a[:2] == ["list", "--upgradable"]:
            lines = ["Listing... Done"]
            if st.get("nginx_update"):
                lines += ["nginx/stable-security 1.22.1-9+deb12u4 amd64 [upgradable from: 1.22.1-9+deb12u3]",
                          "nginx-common/stable-security 1.22.1-9+deb12u4 all [upgradable from: 1.22.1-9+deb12u3]"]
            return 0, "\n".join(lines), False
        return 1, "(mock) unsupported apt call", False

    def c_dpkg_query(self, st, a, data):
        if a[-1] == "ifupdown2":
            return (1, "dpkg-query: no packages found matching ifupdown2", False) if st.get("no_ifupdown2") else \
                (0, "3.2.0-1+pmx11", False)
        if a[-1] == "nginx":
            return 0, "1.22.1-9+deb12u4" if st.get("nginx_update") is False else "1.22.1-9+deb12u3", False
        return 1, "dpkg-query: no packages found matching %s" % a[-1], False

    def c_apt_get(self, st, a, data):
        time.sleep(1.5)
        if "--only-upgrade" in a and "nginx" in a:
            st["nginx_update"] = False
            return 0, "Setting up nginx (1.22.1-9+deb12u4) ...", True
        if "libnginx-mod-stream" in a:
            st["stream_module"] = True
            self._stream_files(st)
            return 0, "Setting up libnginx-mod-stream (1.22.1-9) ...", True
        if "dnsmasq" in a:
            self._sdn(st)["dnsmasq"] = True
            return 0, "Setting up dnsmasq (2.90-4) ...", True
        if "wireguard-tools" in a:
            st["wg"]["installed"] = True
            return 0, "Setting up wireguard-tools (1.0.20210914-1.1) ...", True
        if "fail2ban" in a:
            st["f2b"] = {"installed": True, "jails": {"sshd": {"failed": 0, "failed_total": 0, "banned_total": 0, "ips": []}}}
            return 0, "Setting up fail2ban (1.1.0-7) ...", True
        return 0, "", False

    def c_sendmail(self, st, a, data):
        return 0, "", False

    def c_systemctl(self, st, a, data):
        if a == ["daemon-reload"]:
            return 0, "", False
        if a[-1].startswith("pvegw-dhcp@"):
            return self._dhcp_unit(st, a)
        if a[-1] in ("pvegw-dns", "pvegw-dns.service"):
            return self._dns_unit(st, a)
        if a[-1].startswith("dnsmasq@") and a[0] == "is-active" and not self._sdn(st)["dnsmasq"]:
            return 4, "inactive", False
        if a[-1].startswith("wg-quick@"):
            rc, out = self._wg_unit(st, a[0], a[-1].split("@", 1)[1])
            return rc, out, a[0] not in ("is-active", "is-enabled")
        if a[-1].startswith("dnsmasq"):
            return 0, "", False
        if a[-1] != "nginx":
            return 1, "(mock) only nginx is simulated", False
        if a[0] == "is-active":
            return (0, "active", False) if st.get("nginx_active", True) else (3, "inactive", False)
        if a[0] in ("reload", "reload-or-restart", "restart", "start"):
            if a[0] == "reload" and not st.get("nginx_active", True):
                return 1, "nginx.service is not active, cannot reload.", False
            st["nginx_active"] = True
            return 0, "", True
        return 1, "(mock) unsupported systemctl call", False

    def _cert_name(self, path):
        m = re.search(r"/live/([^/]+)/", path)
        return m.group(1) if m else ""

    def _served_name(self, host):
        """Cert name nginx would serve for host on 443 (SNI match, else the first TLS server = default)."""
        first = None
        for block in re.split(r"\nserver \{", self._nginx_conf())[1:]:
            if "listen 443" not in block:
                continue
            crt = re.search(r"ssl_certificate (\S+);", block)
            name = self._cert_name(crt.group(1)) if crt else None
            first = first or name
            names = re.search(r"server_name ([^;]+);", block)
            if names and host in names.group(1).split():
                return name
        return first

    def c_openssl(self, st, a, data):
        if a[:1] == ["s_client"]:
            host = a[a.index("-servername") + 1]
            if not st.get("nginx_active", True):
                return 1, "connect:errno=111\n40C7F3C4DF7F0000:error:8000006F:system library:BIO_connect:Connection refused", False
            name = self._served_name(host)
            if not name:
                return 1, "CONNECTED(00000003)\n40C7F3C4DF7F0000:error:0A000410:SSL routines:ssl3_read_bytes:" \
                          "sslv3 alert handshake failure\nno peer certificate available", False
            return 0, ("CONNECTED(00000003)\n---\nServer certificate\n-----BEGIN CERTIFICATE-----\nMOCK %s\n"
                       "-----END CERTIFICATE-----\nsubject=CN = %s\n---" % (name, name)), False
        if a[:1] == ["x509"] and "-in" not in a:
            m = re.search(r"MOCK (\S+)", data or "")
            c = st["issued"].get(m.group(1)) if m else None
            if not c:
                return 1, "Could not find certificate from <stdin>", False
            fp = ":".join("%02X" % b for b in hashlib.sha256(m.group(1).encode()).digest())
            return 0, ("notAfter=%s\nsha256 Fingerprint=%s\nX509v3 Subject Alternative Name: \n    %s" % (
                time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(c["expires"])), fp,
                ", ".join("DNS:" + n for n in c["names"]))), False
        path = a[a.index("-in") + 1] if "-in" in a else ""
        c = st["issued"].get(self._cert_name(path))
        if not c:
            return 1, "Could not open file or uri for loading certificate from %s" % path, False
        out = "notAfter=" + time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(c["expires"]))
        if "-ext" in a:
            out += "\nX509v3 Subject Alternative Name: \n    " + ", ".join("DNS:" + n for n in c["names"])
        return 0, out, False

    def c_certbot(self, st, a, data):
        if a == ["--version"]:
            return 0, "certbot 2.1.0", False
        if a[:1] == ["certificates"]:
            if not st["issued"]:
                return 0, "No certificates found.", False
            out = ["Found the following certs:"]
            for name, c in sorted(st["issued"].items()):
                days = int((c["expires"] - time.time()) // 86400)
                out += ["  Certificate Name: " + name, "    Domains: " + " ".join(c["names"]),
                        "    Expiry Date: %s (VALID: %d days)" % (time.strftime("%Y-%m-%d %H:%M:%S+00:00", time.gmtime(c["expires"])), days),
                        "    Certificate Path: /etc/letsencrypt/live/%s/fullchain.pem" % name]
            return 0, "\n".join(out), False
        if a[:1] == ["plugins"]:
            out = ["Saving debug log to /var/log/letsencrypt/letsencrypt.log", "- " * 40]
            for p in ["standalone", "webroot"] + DNS_PLUGINS:
                out += ["* " + p, "Description: (mock)", "Interfaces: Authenticator, Plugin", "- " * 40]
            return 0, "\n".join(out), False
        if a[:1] != ["certonly"]:
            return 1, "(mock) unsupported certbot call", False
        names = [a[i + 1] for i, x in enumerate(a) if x == "-d"]
        name = a[a.index("--cert-name") + 1]
        if st.get("le_blocked") and "--webroot" in a:
            time.sleep(1)
            why = "Connection refused" if "f2b-nginx-botsearch" in st["tables"]["filter"]["chains"] else \
                "Timeout during connect (likely firewall problem)"
            self._le_log(names[0], "connection", "%s: Fetching http://%s/.well-known/acme-challenge/kQ9r2x: %s"
                         % (PUBLIC_IP, names[0], why))
            # like certbot 4: the short summary only, the details are in letsencrypt.log
            return 1, ("Saving debug log to /var/log/letsencrypt/letsencrypt.log\nSome challenges have failed.\n"
                       "Ask for help or search for solutions at https://community.letsencrypt.org. See the logfile "
                       "/var/log/letsencrypt/letsencrypt.log or re-run Certbot with -v for more details."), False
        if "--authenticator" in a:
            err = self._dns01(a, names)
            if err:
                return 1, err, False
        time.sleep(2)  # ACME round trips take a moment
        bad = [n for n in names if self.resolve(n) == []]
        if bad:
            return 1, ("Saving debug log to /var/log/letsencrypt/letsencrypt.log\n"
                       "Certbot failed to authenticate some domains (authenticator: webroot). "
                       "The Certificate Authority reported these problems:\n"
                       "  Domain: %s\n  Type:   dns\n  Detail: DNS problem: NXDOMAIN looking up A for %s - "
                       "check that a DNS record exists for this domain\n\n"
                       "Hint: The Certificate Authority failed to download the temporary challenge files "
                       "created by the --webroot plugin.\nSome challenges have failed." % (bad[0], bad[0])), False
        cur = st["issued"].get(name)
        if cur and set(names) <= set(cur["names"]) and cur["expires"] - time.time() > 30 * 86400:
            return 0, "Certificate not yet due for renewal; no action taken.", False
        st["issued"][name] = {"names": names, "expires": time.time() + 90 * 86400}
        return 0, ("Successfully received certificate.\nCertificate is saved at: /etc/letsencrypt/live/%s/fullchain.pem\n"
                   "Key is saved at:         /etc/letsencrypt/live/%s/privkey.pem\n"
                   "Certbot has set up a scheduled task to automatically renew this certificate in the background." % (name, name)), True

    def c_conntrack(self, st, a, data):
        out = []
        for rule in st["tables"]["nat"]["chains"].get("PVEGW_PRE", []):
            if not st["counters"].get("nat|PVEGW_PRE|" + rule):
                continue
            proto, dport = _opt(rule, "-p"), (_opt(rule, "--dport") or "0").split(":")[0]
            to = _opt(rule, "--to-destination") or ""
            ip, _, tport = to.partition(":")
            for _ in range(random.randint(1, 3)):
                cli, sp = "203.0.113.%d" % random.randint(2, 250), random.randint(40000, 65000)
                state = "ESTABLISHED " if proto == "tcp" else ""
                out.append("%s      %d %d %ssrc=%s dst=%s sport=%d dport=%s src=%s dst=%s sport=%s dport=%d [ASSURED] mark=0 use=1"
                           % (proto, 6 if proto == "tcp" else 17, random.randint(100, 431999), state, cli, HOST_IP,
                              sp, dport, ip, cli, tport or dport, sp))
        return 0, "\n".join(out), False

    def c_pve_firewall(self, st, a, data):
        return 0, "Status: %s/running" % ("enabled" if st["pvefw"]["options"].get("enable") else "disabled"), False

    # ------------------------------------------------------------------ proxmox tools
    def c_pvesh(self, st, a, data):
        verb, path = a[0], a[1] if len(a) > 1 else ""
        fw = st["pvefw"]
        opts = {a[i][2:]: a[i + 1] for i in range(2, len(a) - 1) if a[i].startswith("--")}
        if path == "/cluster/resources":
            return 0, json.dumps([{"id": "%s/%d" % (g["type"], g["vmid"]), "vmid": g["vmid"], "name": g["name"],
                                   "type": g["type"], "status": g["status"], "node": self.node, "template": 0}
                                  for g in GUESTS]), False
        if re.match(r"^/nodes/[^/]+/firewall/rules$", path):
            if verb == "get":
                return 0, json.dumps([dict(r, pos=i) for i, r in enumerate(fw["rules"])]), False
            if verb == "create":
                rule = {k: v for k, v in opts.items() if k != "pos"}
                rule["enable"] = int(rule.get("enable", 1))
                fw["rules"].insert(int(opts.get("pos", len(fw["rules"]))), rule)
                return 0, "", True
        m = re.match(r"^/nodes/[^/]+/firewall/rules/(\d+)$", path)
        if m and verb == "delete":
            if int(m.group(1)) >= len(fw["rules"]):
                return 1, "no rule at position %s" % m.group(1), False
            fw["rules"].pop(int(m.group(1)))
            return 0, "", True
        if path == "/cluster/firewall/options":
            if verb == "get":
                return 0, json.dumps(fw["options"]), False
            fw["options"].update({k: (int(v) if v.isdigit() else v) for k, v in opts.items()})
            return 0, "", True
        if re.match(r"^/nodes/[^/]+/firewall/options$", path) and verb == "set":
            fw["node_enable"] = int(opts.get("enable", 1))
            return 0, "", True
        if path == "/version" or path.startswith("/cluster/sdn") or "/tasks/UPID:" in path:
            return self._pvesh_sdn(st, verb, path, a)
        return 1, "(mock) unsupported pvesh call: %s %s" % (verb, path), False

    def _pvesh_sdn(self, st, verb, path, a):
        sdn = self._sdn(st)
        if path == "/version":
            return 0, json.dumps({"version": sdn["version"], "release": sdn["version"][:3], "repoid": "0123abcd"}), False
        if "/tasks/UPID:" in path:
            return 0, json.dumps({"status": "stopped", "exitstatus": "OK", "type": "reloadnetworkall"}), False
        if not sdn["version"].startswith("8"):
            return 255, "No '%s' handler defined for '%s'" % (verb, path), False
        o, i = {}, 2
        while i < len(a) - 1:
            if a[i].startswith("--"):
                if a[i] == "--dhcp-range":
                    o.setdefault("dhcp-range", []).append(a[i + 1])
                else:
                    o[a[i][2:]] = a[i + 1]
                i += 2
            else:
                i += 1
        o.pop("output-format", None)
        pending = o.pop("pending", None) == "1"
        cfg, running = sdn["cfg"], sdn["running"]
        if path == "/cluster/sdn" and verb == "set":
            sdn["running"] = json.loads(json.dumps(cfg))
            out = ["#version:%d" % int(time.time())]
            for v in cfg["vnets"]:
                out += ["", "auto %s" % v["vnet"], "iface %s" % v["vnet"]]
                for x in cfg["subnets"]:
                    if x["vnet"] == v["vnet"] and x.get("gateway"):
                        out.append("\taddress %s/%s" % (x["gateway"], x["subnet"].rsplit("-", 1)[1]))
                        if x.get("snat"):
                            out.append("\tpost-up iptables -t nat -A POSTROUTING -s '%s/%s' -o vmbr0 -j SNAT --to-source %s"
                                       % (tuple(x["subnet"].split("-")[1:]) + (HOST_IP,)))
                out += ["\tbridge_ports none", "\tbridge_stp off", "\tbridge_fd 0"]
            p = self.path_for("/etc/network/interfaces.d/sdn")
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("\n".join(out) + "\n")
            time.sleep(1)
            return 0, "UPID:%s:0001F2A3:00C0FFEE:6530A1B2:reloadnetworkall::root@pam:" % self.node, True
        if path == "/cluster/sdn/dns" and verb == "get":
            return 0, json.dumps(sdn["dns"]), False
        if path == "/cluster/sdn/ipams/pve/status" and verb == "get":
            return 0, json.dumps(sdn["ipam"]), False

        def listing(kind, keep=lambda x: True):
            items = [x for x in cfg[kind] if keep(x)]
            if not pending:
                return 0, json.dumps([dict(x, cidr="%s/%s" % tuple(x["subnet"].split("-")[1:])) if kind == "subnets" else x
                                      for x in items]), False
            run_ = {_sdn_id(x): x for x in running[kind] if keep(x)}
            now = {_sdn_id(x): x for x in items}
            out = []
            for k in sorted(set(run_) | set(now)):
                if k not in run_:
                    out.append({"type": now[k].get("type"), kind[:-1]: k, "state": "new", "pending": now[k]})
                elif k not in now:
                    out.append(dict(run_[k], state="deleted"))
                elif run_[k] != now[k]:
                    out.append(dict(run_[k], state="changed", pending={x: y for x, y in now[k].items() if run_[k].get(x) != y}))
                else:
                    out.append(dict(run_[k]))
            return 0, json.dumps(out), False

        def find(kind, oid):
            return next((x for x in cfg[kind] if _sdn_id(x) == oid), None)

        def update(obj):
            for k in o.pop("delete", "").split(","):
                obj.pop(k, None)
            obj.update({k: (int(v) if k == "snat" else v) for k, v in o.items()})
            return 0, "", True

        if path == "/cluster/sdn/zones":
            if verb == "get":
                return listing("zones")
            if find("zones", o.get("zone")):
                return 255, "sdn 'zones' config - zone ID '%s' already defined" % o.get("zone"), False
            cfg["zones"].append(dict(o))
            return 0, "", True
        m = re.match(r"^/cluster/sdn/zones/([^/]+)$", path)
        if m:
            z = find("zones", m.group(1))
            if not z:
                return 255, "sdn zone '%s' does not exist" % m.group(1), False
            if verb == "delete":
                if any(v["zone"] == z["zone"] for v in cfg["vnets"]):
                    return 255, "Can't delete zone %s: vnets are still using it" % z["zone"], False
                cfg["zones"].remove(z)
                return 0, "", True
            return update(z)
        if path == "/cluster/sdn/vnets":
            if verb == "get":
                return listing("vnets")
            if find("vnets", o.get("vnet")):
                return 255, "sdn 'vnets' config - vnet ID '%s' already defined" % o.get("vnet"), False
            cfg["vnets"].append(dict(o, type="vnet"))
            return 0, "", True
        m = re.match(r"^/cluster/sdn/vnets/([^/]+)(?:/(subnets|ips)(?:/([^/]+))?)?$", path)
        if not m or not find("vnets", m.group(1)):
            return 255, "sdn vnet '%s' does not exist" % (m.group(1) if m else path), False
        v = find("vnets", m.group(1))
        if not m.group(2):
            if verb == "delete":
                if any(s["vnet"] == v["vnet"] for s in cfg["subnets"]):
                    return 255, "Can't delete vnet %s: subnets are still defined" % v["vnet"], False
                cfg["vnets"].remove(v)
                return 0, "", True
            return update(v)
        if m.group(2) == "subnets" and not m.group(3):
            if verb == "get":
                return listing("subnets", lambda x: x["vnet"] == v["vnet"])
            net, _, plen = o.pop("subnet").partition("/")
            sid = "%s-%s-%s" % (v["zone"], net, plen)
            if find("subnets", sid):
                return 255, "sdn 'subnets' config - subnet ID '%s' already defined" % sid, False
            cfg["subnets"].append(dict(o, subnet=sid, vnet=v["vnet"], zone=v["zone"], type="subnet",
                                       snat=int(o.get("snat", 0))))
            if o.get("gateway"):
                sdn["ipam"].append({"zone": v["zone"], "vnet": v["vnet"], "subnet": "%s/%s" % (net, plen),
                                    "ip": o["gateway"], "gateway": 1})
            return 0, "", True
        if m.group(2) == "subnets":
            sub = find("subnets", m.group(3))
            if not sub:
                return 255, "sdn subnet '%s' does not exist" % m.group(3), False
            cidr = "%s/%s" % tuple(sub["subnet"].split("-")[1:])
            if verb == "delete":
                if any(e["subnet"] == cidr and not e.get("gateway") for e in sdn["ipam"]):
                    return 255, "cannot delete subnet '%s', not empty" % cidr, False
                sdn["ipam"] = [e for e in sdn["ipam"] if e["subnet"] != cidr]
                cfg["subnets"].remove(sub)
                return 0, "", True
            old_gw = sub.get("gateway")
            update(sub)
            for e in sdn["ipam"]:
                if e["subnet"] == cidr and e.get("gateway"):
                    e["ip"] = sub.get("gateway", old_gw)
            return 0, "", True
        if m.group(2) == "ips":
            if verb == "create":
                sub = next((x for x in cfg["subnets"] if x["vnet"] == v["vnet"] and
                            o["ip"].startswith(x["subnet"].split("-")[1].rsplit(".", 1)[0] + ".")), None)
                if any(e["ip"] == o["ip"] for e in sdn["ipam"]):
                    return 255, "IP '%s' already exist" % o["ip"], False
                e = {"zone": o["zone"], "vnet": v["vnet"], "subnet": "%s/%s" % tuple(sub["subnet"].split("-")[1:]) if sub else "",
                     "ip": o["ip"], "mac": o["mac"]}
                if o.get("vmid"):
                    e["vmid"] = int(o["vmid"])
                sdn["ipam"].append(e)
                return 0, "", True
            if verb == "delete":
                before = len(sdn["ipam"])
                sdn["ipam"] = [e for e in sdn["ipam"] if not (e["vnet"] == v["vnet"] and e["ip"] == o.get("ip"))]
                return (0, "", True) if len(sdn["ipam"]) < before else (255, "IP '%s' not found" % o.get("ip"), False)
        return 1, "(mock) unsupported pvesh call: %s %s" % (verb, path), False

    def c_dnsmasq(self, st, a, data):
        if not self._sdn(st)["dnsmasq"]:
            return 127, "(command not found: dnsmasq)", False
        if "--test" in a:
            try:
                conf = open(a[a.index("-C") + 1]).read()
            except (OSError, IndexError, ValueError):
                return 1, "dnsmasq: cannot read config file", False
            for n, line in enumerate(conf.splitlines(), 1):
                if line and not line.startswith("#") and not re.match(r"^[a-z-]+(=.*)?$", line):
                    return 1, "dnsmasq: bad option at line %d of %s" % (n, a[a.index("-C") + 1]), False
            return 0, "dnsmasq: syntax check OK.", False
        return 0, "Dnsmasq version 2.90  Copyright (c) 2000-2024 Simon Kelley", False

    # ------------------------------------------------------------------ dnsmasq after dropping root
    def _fs(self, p):
        """A path from a unit / dnsmasq conf -> the file here: /etc/... maps into mock-fs, <config dir>/... stays."""
        return p if p.startswith(os.path.dirname(self.root)) else self.path_for(p)

    def _svc_read(self, path):
        """Can dnsmasq's user (not root, not the owner) read <path>? Like the kernel: x on every directory below the
        config dir (stands in for /), r on the file - the bug of 1.22.1: <config dir>/dhcp was 0700."""
        fp, base = self._fs(path), os.path.dirname(self.root)
        if not os.path.exists(fp):
            return "No such file or directory"
        d = os.path.dirname(fp)
        while d.startswith(base + os.sep):
            if not os.stat(d).st_mode & 0o001:
                return "Permission denied"
            d = os.path.dirname(d)
        return None if os.stat(fp).st_mode & 0o004 else "Permission denied"

    def c_runuser(self, st, a, data):
        if a[:1] != ["-u"] or a[2:6] != ["--", "head", "-c", "0"]:
            return 1, "(mock) unsupported runuser call", False
        err = self._svc_read(a[6])
        return (0, "", False) if not err else (1, "head: cannot open '%s' for reading: %s" % (a[6], err), False)

    def _prestart(self, unit_text, inst=""):
        """The unit's ExecStartPre runuser check (units of 1.22.1 and older have none)."""
        m = re.search(r"ExecStartPre=\S*runuser -u \S+ -- \S*head -c 0 (\S+)", unit_text)
        if not m:
            return None
        path = m.group(1).replace("%i", inst)
        err = self._svc_read(path)
        return "head: cannot open '%s' for reading: %s" % (path, err) if err else None

    def _dhcp_loaded(self, st, bridge, conf):
        """dnsmasq (re)reads its dhcp-hostsfile after dropping root: log it like dnsmasq does."""
        j = st.setdefault("dhcp", {}).setdefault("journal", {})
        for hp in [l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("dhcp-hostsfile=")]:
            err = self._svc_read(hp)
            line = "dnsmasq-dhcp: read %s" % hp if not err else "dnsmasq: cannot read %s: %s" % (hp, err)
            j[bridge] = "\n".join((j.get(bridge, "").splitlines() + [line])[-40:])

    # ------------------------------------------------------------------ native DHCP (pvegw-dhcp@<bridge>)
    def _dhcp_unit_text(self):
        p = self.path_for("/etc/systemd/system/pvegw-dhcp@.service")
        return open(p).read() if os.path.exists(p) else ""

    def _dhcp_conf(self, bridge):
        m = re.search(r"dnsmasq -k -C (\S+)", self._dhcp_unit_text())
        path = m.group(1).replace("%i", bridge) if m else ""
        return path, (open(self._fs(path)).read() if path and os.path.exists(self._fs(path)) else "")

    def _dhcp_leases(self, st, bridge, conf):
        """Running guests on the bridge (and one phone) get leases; reservations win, known-only skips the rest."""
        opt = lambda k: [l.split("=", 1)[1] for l in conf.splitlines() if l.startswith(k + "=")]
        hosts = {}
        for hp in opt("dhcp-hostsfile"):
            for line in open(self._fs(hp)).read().splitlines() if not self._svc_read(hp) else []:
                f = line.split(",")
                hosts[f[0]] = (f[1], f[2] if len(f) > 2 else "")
        lf = self.path_for(opt("dhcp-leasefile")[0])
        old = {}
        for line in open(lf).read().splitlines() if os.path.exists(lf) else []:
            f = line.split()
            old[f[1]] = f[2]
        ranges = [r.split(",")[:2] for r in opt("dhcp-range")]
        pool = [str(ipaddress.IPv4Address(i)) for a, b in ranges
                for i in range(int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b)) + 1)]
        known_only = "dhcp-ignore=tag:!known" in conf
        clients = [(_mac(g["vmid"]) if g["type"] == "qemu" else "bc:24:11:00:01:%02x" % (g["vmid"] % 256), g["name"]) for g in GUESTS if g.get("bridge", "vmbr1") == bridge and g["status"] == "running"]
        clients.append(("3a:1f:5c:7e:22:91", "android-5c7e"))
        out, used, now = [], set(h[0] for h in hosts.values()), int(time.time())
        for mac, name in clients:
            if mac in hosts:
                ip, hn = hosts[mac][0], hosts[mac][1] or name
            elif known_only:
                continue
            else:
                ip = old.get(mac) if old.get(mac) in pool and old.get(mac) not in used else \
                    next((x for x in pool if x not in used and x not in old.values()), None)
                hn = name
            if not ip:
                continue
            used.add(ip)
            out.append("%d %s %s %s 01:%s" % (now + 43200, mac, ip, hn, mac))
        out.append("%d 52:54:00:aa:bb:cc %s old-laptop *" % (now - 3600, pool[-1] if pool else "0.0.0.0"))
        os.makedirs(os.path.dirname(lf), exist_ok=True)
        with open(lf, "w") as f:
            f.write("\n".join(out) + "\n")

    def _dhcp_unit(self, st, a):
        d = st.setdefault("dhcp", {})
        units, verb, bridge = d.setdefault("units", {}), a[0], a[-1].split("@", 1)[1]
        u = units.setdefault(bridge, {"active": False, "enabled": False})
        if verb == "is-active":
            return (0, "active", False) if u["active"] else (3, "failed" if u.get("failed") else "inactive", False)
        if verb == "is-enabled":
            return (0, "enabled", False) if u["enabled"] else (1, "disabled", False)
        if verb in ("enable", "disable"):
            u["enabled"] = verb == "enable"
            if "--now" in a:
                u["active"] = verb == "enable"
            return 0, "", True
        if verb == "stop":
            u["active"] = False
            return 0, "", True
        if verb == "reload":
            if not u["active"]:
                return 1, "Job for %s failed: the unit is not active." % a[-1], False
            self._dhcp_loaded(st, bridge, self._dhcp_conf(bridge)[1])
            self._dhcp_leases(st, bridge, self._dhcp_conf(bridge)[1])
            return 0, "", True
        if verb in ("start", "restart"):
            path, conf = self._dhcp_conf(bridge)
            if not conf:
                u.update(active=False, failed=True)
                d.setdefault("journal", {})[bridge] = "dnsmasq: cannot read %s: No such file or directory" % path
                return 1, "Job for %s failed because the control process exited with error code." % a[-1], True
            pre = self._prestart(self._dhcp_unit_text(), bridge)
            if pre:
                u.update(active=False, failed=True)
                d.setdefault("journal", {})[bridge] = pre + "\n%s.service: Control process exited, code=exited, status=1/FAILURE" % a[-1]
                return 1, "Job for %s failed because the control process exited with error code." % a[-1], True
            if d.get("port_busy"):
                u.update(active=False, failed=True)
                d.setdefault("journal", {})[bridge] = ("dnsmasq: failed to bind DHCP server socket: Address already in use\n"
                                                       "pvegw-dhcp@%s.service: Failed with result 'exit-code'." % bridge)
                return 1, "Job for %s failed because the control process exited with error code." % a[-1], True
            u.update(active=True, failed=False)
            d.setdefault("journal", {})[bridge] = "dnsmasq: started, version 2.90 DNS disabled\ndnsmasq-dhcp: DHCP, IP range %s" % (
                ", ".join(l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("dhcp-range=")))
            self._dhcp_loaded(st, bridge, conf)
            self._dhcp_leases(st, bridge, conf)
            return 0, "", True
        return 1, "(mock) unsupported systemctl call", False

    def c_ifquery(self, st, a, data):
        """ifupdown2 merges the main file's stanza with ours from interfaces.d."""
        dev = a[-1]
        main = {"vmbr0": ["address %s/24" % HOST_IP, "gateway 192.168.1.1", "bridge-ports enp3s0", "bridge-stp off", "bridge-fd 0"],
                "vmbr1": ["address %s/24" % BRIDGE_IP, "bridge-ports none", "bridge-stp off", "bridge-fd 0"]}.get(dev)
        if main is None:
            return 1, "error: %s: no iface found" % dev, False
        ours = []
        p = self.path_for("/etc/network/interfaces.d/pve-gateway")
        if os.path.exists(p) and not st.get("no_ifupdown2"):
            cur = None
            for line in open(p).read().splitlines():
                if line.startswith("iface "):
                    cur = line.split()[1]
                elif cur == dev and line.strip().startswith("address"):
                    ours.append(line.strip().split("#")[0].strip())
        return 0, "auto %s\niface %s inet static\n%s\n" % (dev, dev, "\n".join("\t" + l for l in ours + main)), False

    def garp(self, bridge, ip):
        with self.lock:
            st = self._load()
            st.setdefault("garp", []).append("%s %s" % (bridge, ip))
            st["garp"] = st["garp"][-20:]
            self._save(st)

    def arp_probe(self, bridge, ip):
        with self.lock:
            st = self._load()
        time.sleep(0.2)
        return st.get("arp_conflict", {}).get(ip)

    def _dns_unit(self, st, a):
        d, verb = st.setdefault("dns", {"active": False, "enabled": False}), a[0]
        if verb == "is-active":
            return (0, "active", False) if d.get("active") else (3, "failed" if d.get("failed") else "inactive", False)
        if verb in ("enable", "disable"):
            d["enabled"] = verb == "enable"
            if "--now" in a:
                d["active"] = verb == "enable"
            return 0, "", True
        if verb == "stop":
            d["active"] = False
            return 0, "", True
        if verb == "reload":
            if not d.get("active"):
                return 1, "Job for pvegw-dns.service failed: the unit is not active.", False
            self._dns_loaded(st, self._dns_conf())
            return 0, "", True
        if verb in ("start", "restart"):
            conf = self._dns_conf()
            pre = self._prestart(self._dns_unit_text()) if conf else None
            if pre:
                d.update(active=False, failed=True, journal=pre + "\npvegw-dns.service: Control process exited, code=exited, status=1/FAILURE")
                return 1, "Job for pvegw-dns.service failed because the control process exited with error code.", True
            if not conf or st.get("dns_busy"):
                d.update(active=False, failed=True, journal="dnsmasq: failed to create listening socket for port 53: Address already in use"
                         if conf else "dnsmasq: cannot read the config file")
                return 1, "Job for pvegw-dns.service failed because the control process exited with error code.", True
            listen = [l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("listen-address=")]
            d.update(active=True, failed=False, listen=listen[0].split(",") if listen else [],
                     journal="dnsmasq: started, version 2.90 cachesize %s\ndnsmasq: using nameserver %s" % (
                         next((l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("cache-size=")), "150"),
                         ", ".join(l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("server="))))
            self._dns_loaded(st, conf)
            return 0, "", True
        return 1, "(mock) unsupported systemctl call", False

    def _dns_unit_text(self):
        p = self.path_for("/etc/systemd/system/pvegw-dns.service")
        return open(p).read() if os.path.exists(p) else ""

    def _dns_conf(self):
        m = re.search(r"dnsmasq -k -C (\S+)", self._dns_unit_text())
        return open(self._fs(m.group(1))).read() if m and os.path.exists(self._fs(m.group(1))) else ""

    def _dns_loaded(self, st, conf):
        d = st.setdefault("dns", {})
        for hp in [l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("addn-hosts=")]:
            err = self._svc_read(hp)
            line = "dnsmasq: read %s - %d names" % (hp, len(open(self._fs(hp)).read().splitlines())) if not err else \
                "dnsmasq: failed to load names from %s: %s" % (hp, err)
            d["journal"] = "\n".join((d.get("journal", "").splitlines() + [line])[-40:])
        d["names_ok"] = all(not self._svc_read(l.split("=", 1)[1]) for l in conf.splitlines() if l.startswith("addn-hosts="))

    def dns_query(self, server, name, qtype=1):
        """Our pvegw-dns: local names from its hosts file, everything else 'from upstream'."""
        with self.lock:
            st = self._load()
        d = st.get("dns", {})
        if not d.get("active") or server not in d.get("listen", []):
            raise OSError("timed out")
        conf = self._dns_conf()
        hosts = next((l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("addn-hosts=")), "")
        domain = next((l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("domain=")), "")
        names = {}
        for line in open(self._fs(hosts)).read().splitlines() if hosts and d.get("names_ok", True) else []:
            f = line.split()
            if len(f) >= 2:
                for n in (f[1], f[1] + "." + domain if domain and "." not in f[1] else None):
                    if n:
                        names.setdefault(n, []).append(f[0])
        if name in names:
            return 0, [ip for ip in names[name] if (":" in ip) == (qtype == 28)]
        if domain and (name == domain or name.endswith("." + domain)):
            return 3, []
        if "." not in name:
            return 3, []
        return 0, (["93.184.215.14"] if qtype == 1 else ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"])

    def c_dhcp_release(self, st, a, data):
        if len(a) < 3:
            return 1, "Usage: dhcp_release <interface> <addr> <MAC> [<client_id>]", False
        _, conf = self._dhcp_conf(a[0])
        lf = [l.split("=", 1)[1] for l in conf.splitlines() if l.startswith("dhcp-leasefile=")]
        if lf and os.path.exists(self.path_for(lf[0])):
            p = self.path_for(lf[0])
            keep = [l for l in open(p).read().splitlines() if not (l.split()[1:3] == [a[2], a[1]])]
            with open(p, "w") as f:
                f.write("\n".join(keep) + "\n")
        return 0, "", False

    def dhcp_probe(self, bridge):
        with self.lock:
            st = self._load()
        d, offers = st.get("dhcp", {}), []
        if d.get("units", {}).get(bridge, {}).get("active"):
            offers.append({"server": BRIDGE_IP if bridge == "vmbr1" else "10.20.30.1", "offer": "10.10.10.150"})
        if d.get("rogue") and bridge == "vmbr1":
            offers.append({"server": "10.10.10.254", "offer": "10.10.10.199"})
        time.sleep(0.3)
        return offers

    def c_ip6tables(self, st, a, data):
        return self.c_iptables(st, ["-t", "filter6"] + (a[2:] if a[:2] == ["-t", "filter"] else a), data)

    def c_ip6tables_restore(self, st, a, data):
        return self.c_iptables_restore(st, a, (data or "").replace("*filter", "*filter6"))

    def c_qm(self, st, a, data):
        if a[0] == "config":
            g = next((x for x in GUESTS if x["vmid"] == int(a[1]) and x["type"] == "qemu"), None)
            if not g:
                return 2, "Configuration file 'nodes/%s/qemu-server/%s.conf' does not exist" % (self.node, a[1]), False
            lines = ["boot: order=scsi0", "cores: 2", "memory: 4096", "name: " + g["name"],
                     "net0: virtio=%s,bridge=%s,firewall=1" % (_mac(g["vmid"]).upper(), g.get("bridge", "vmbr1")), "ostype: l26",
                     "scsi0: local-lvm:vm-%d-disk-0,size=32G" % g["vmid"]]
            if g.get("agent"):
                lines.insert(0, "agent: 1")
            if g.get("cloudinit"):
                lines.append("ipconfig0: ip=%s/24,gw=%s" % (g["ip"], BRIDGE_IP))
            return 0, "\n".join(sorted(lines)), False
        vmid = int(a[2])
        g = next((x for x in GUESTS if x["vmid"] == vmid), None)
        if not g:
            return 2, "Configuration file 'nodes/%s/qemu-server/%d.conf' does not exist" % (self.node, vmid), False
        if g["status"] != "running":
            return 2, "VM %d is not running" % vmid, False
        if not g.get("agent"):
            return 2, "QEMU guest agent is not running", False
        return 0, json.dumps([
            {"name": "lo", "ip-addresses": [{"ip-address-type": "ipv4", "ip-address": "127.0.0.1", "prefix": 8}]},
            {"name": "eth0", "hardware-address": "bc:24:11:00:00:%02x" % (vmid % 256),
             "ip-addresses": [{"ip-address-type": "ipv4", "ip-address": g["ip"], "prefix": 24},
                              {"ip-address-type": "ipv6", "ip-address": "fe80::be24:11ff:fe00:%x" % vmid, "prefix": 64}]},
        ]), False

    def c_pct(self, st, a, data):
        g = next((x for x in GUESTS if x["vmid"] == int(a[1]) and x["type"] == "lxc"), None)
        if not g:
            return 2, "Configuration file does not exist", False
        return 0, ("arch: amd64\ncores: 2\nhostname: {name}\nmemory: 1024\n"
                   "net0: name=eth0,bridge=vmbr1,gw={gw},hwaddr=BC:24:11:00:01:{v:02X},ip={ip}/24,type=veth\n"
                   "ostype: debian\nrootfs: local-lvm:vm-{vmid}-disk-0,size=8G").format(
            name=g["name"], gw=BRIDGE_IP, v=g["vmid"] % 256, ip=g["ip"], vmid=g["vmid"]), False

    def c_lxc_info(self, st, a, data):
        g = next((x for x in GUESTS if str(x["vmid"]) == a[a.index("-n") + 1]), None)
        if not g or g["status"] != "running":
            return 1, "", False
        return 0, g["ip"], False
