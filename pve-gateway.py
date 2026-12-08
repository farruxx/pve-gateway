#!/usr/bin/env python3
"""
pve-gateway - web UI that makes a Proxmox host the gateway for its guests:
forward ports (iptables DNAT) and route domains (nginx reverse proxy, Let's Encrypt
and wildcard certificates).

Zero dependencies: Python 3 standard library + iptables (both ship with Proxmox VE);
nginx + certbot only if you use domains.

Port rules live in their own iptables chains (PVEGW_PRE / PVEGW_POST / PVEGW_FWD)
and are swapped atomically with iptables-restore, so nothing else on the host
(pve-firewall, your own rules) is touched.

Usage:
  pve-gateway.py [serve]        run the web UI (default)
  pve-gateway.py apply          (re)apply saved rules and exit
  pve-gateway.py flush          remove all forwarding rules + chains
  pve-gateway.py passwd         set a local password (instead of Proxmox login)
  pve-gateway.py --dry-run ...  print iptables commands instead of running them
  pve-gateway.py --help         all commands (status, test, debug, domains, cert, ...)
"""
import argparse
import base64
import calendar
import csv
import getpass
import hashlib
import hmac
import io
import ipaddress
import json
import os
import pwd
import random
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.22.2"  # semantic version; bump it (and CHANGELOG.md) with every user-visible change
REPO_URL = "https://github.com/farruxx/pve-gateway"
REPO_RAW = "https://raw.githubusercontent.com/farruxx/pve-gateway"
CONF_DIR = os.environ.get("PVE_GATEWAY_DIR") or "/etc/pve-gateway"
CH_PRE, CH_POST, CH_FWD = "PVEGW_PRE", "PVEGW_POST", "PVEGW_FWD"
JUMPS = (("nat", "PREROUTING", CH_PRE), ("nat", "POSTROUTING", CH_POST), ("filter", "FORWARD", CH_FWD))

DEFAULTS = {
    "listen": "0.0.0.0",
    "port": 8099,
    # Web UI access: source IPs/networks allowed to connect (empty = anyone; loopback always works),
    # and extra hostnames the UI may be opened by (IP addresses and this host's own names always work).
    "ui_allow": [],
    "allowed_hosts": [],
    # Proxmox accounts allowed to log in (checked against the local PVE API).
    "allowed_users": ["root@pam"],
    # If set (via `passwd`), use a local password instead of Proxmox login.
    "local_user": "admin",
    "pass_hash": "",
    # Empty = reuse the Proxmox web certificate automatically.
    "cert": "",
    "key": "",
    # Ports that may never be forwarded away from the host (SSH, PVE UI, spice, rpcbind, corosync).
    "protected_ports": ["22", "8006", "3128", "111", "5405-5412"],
    # Add ACCEPT rules in FORWARD for forwarded traffic (needed if FORWARD policy is DROP).
    "forward_accept": True,
    "rules": [],
    # Outbound NAT: guests' networks reach the internet with the host's address (masquerade / SNAT)
    "nat": [],
    # Extra IPv4 addresses on bridges (also written to /etc/network/interfaces.d/pve-gateway)
    "bridge_ips": [],
    # DNS server for guests (pvegw-dns: dnsmasq on the chosen bridges' addresses)
    "dns": {"enabled": False, "bridges": [], "upstream": [], "cache_size": 1000, "domain": "", "forwards": [], "hosts": [],
            "dhcp_names": True, "redirect": [], "log_queries": False, "allow_wan": False},
    # Native DHCP: one dnsmasq per bridge (pvegw-dhcp@<bridge>), with reservations
    "dhcp": {"networks": []},
    # Domains: nginx reverse proxy (+ optional Let's Encrypt via certbot).
    "domains": [],
    "wildcards": [],  # wildcard certificates via DNS-01 (credentials in <config dir>/dns/<id>.ini)
    "acme_email": "",
    "nginx_conf": "/etc/nginx/conf.d/pve-gateway.conf",
    # port rules with "PROXY protocol": a stream {} block in main context (Debian's nginx.conf includes
    # modules-enabled/*.conf at the top; "zz-" sorts it after the stream module is loaded)
    "nginx_stream_conf": "/etc/nginx/modules-enabled/zz-pve-gateway-stream.conf",
    "acme_webroot": "/var/lib/pve-gateway/acme",
    "letsencrypt_dir": "/etc/letsencrypt/live",
    "nginx_ipv6": True,  # also listen on [::]:80/443
    "nginx_http2": True,  # HTTP/2 on 443 for the domains (Settings > Domains)
    "nginx_server_tokens": False,  # False: server_tokens off - don't tell scanners the nginx version
    "nginx_session_tickets": False,  # False: ssl_session_tickets off (CVE-2026-97629; the session cache still works)
    # Updates: branch/tag on GitHub to check and install from; daily background check.
    "update_ref": "master",
    "update_check": True,
    "auto_update": False,  # install new versions automatically after the daily check
    "backup_daily": True,  # keep a daily local backup in <config dir>/backups (last 7)
    # Monitoring: health checks of guests/domains and where to send alerts (secrets masked in the API/debug)
    "monitors": [],
    "alerts": {"email": "", "webhook": "", "telegram_token": "", "telegram_chat": "", "fail_after": 2, "cert_days": 14},
    # fail2ban: pve-gateway writes /etc/fail2ban/jail.d/pve-gateway.local only after "managed" is switched on
    # Host firewall (inbound): backend "custom" = pve-gateway's own iptables/ip6tables chain, "pve" = Proxmox firewall
    "firewall": {"backend": "custom", "enabled": False, "policy": "accept", "allow_ping": True, "rules": []},
    # WireGuard tunnels; private keys live in <config dir>/wireguard/*.key (0600), never in config.json
    "wireguard": {"tunnels": [], "auto_recover": False},
    "fail2ban": {"managed": False, "bantime": "1h", "findtime": "10m", "maxretry": 5, "ignoreip": [],
                 "jails": {"sshd": True, "proxmox": True, "pve-gateway": True, "nginx-botsearch": True, "recidive": True}},
}

LOCK = threading.RLock()
STATE = {"cfg": None, "last_apply": None, "last_error": None}
SESSIONS = {}  # token -> [user, expires]
FAILS = {}     # ip -> [count, first_ts]
LOGIN_LOCK = threading.Lock()
LOGIN_INFLIGHT = set()   # IPs with a login being checked right now
TFA_PENDING = {}         # id -> {"user", "ticket", "ip", "exp"}
LOGIN_MAX_FAILS, LOGIN_WINDOW = 5, 900
SESSION_TTL = 8 * 3600
DRY_RUN = False
MOCK = None  # dev/mock.py instance when started with --mock (simulated host for local development)


class ApiError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


# --------------------------------------------------------------------------- config

def conf_file():
    return os.path.join(CONF_DIR, "config.json")


def _loose_group(item, what):
    """A bad group name in a hand-edited config only affects the listing - keep the item, put it in "default"."""
    if not isinstance(item, dict):
        return item
    try:
        clean_group(item.get("group"))
        return item
    except ApiError as e:
        log("%s %r: %s - using the default group" % (what, item.get("name") or item.get("domain") or item.get("id"), e), "warn")
        return dict(item, group=DEFAULT_GROUP)


def load_config():
    raw = {}
    try:
        with open(conf_file()) as f:
            raw = json.load(f)
    except FileNotFoundError:
        pass
    return normalize_config(raw)


def normalize_config(raw):
    """Defaults + saved values, every entry re-validated (invalid ones dropped with a warning). Used for the
    config file and for configs coming from a backup."""
    cfg = json.loads(json.dumps(DEFAULTS))
    cfg.update(raw if isinstance(raw, dict) else {})
    try:
        cfg["ui_allow"] = parse_networks(cfg.get("ui_allow", []))
    except ApiError as e:
        log("ignoring invalid ui_allow (%s) - web UI is open to everyone" % e, "warn")
        cfg["ui_allow"] = []
    try:
        cfg["allowed_hosts"] = parse_hostnames(cfg.get("allowed_hosts", []))
    except ApiError as e:
        log("ignoring invalid allowed_hosts (%s)" % e, "warn")
        cfg["allowed_hosts"] = []
    rules = []
    for r in cfg.get("rules", []):
        try:
            rules.append(validate_rule(_loose_group(r, "rule"), [], cfg, r.get("id")))
        except (ApiError, ValueError) as e:
            log("skipping invalid rule %r: %s" % (r.get("name") or r.get("id"), e), "warn")
    cfg["rules"] = rules
    nat = []
    for n in cfg.get("nat", []):
        try:
            nat.append(validate_nat(n, nat, cfg, n.get("id") if isinstance(n, dict) else None, checks=False))
        except (ApiError, ValueError) as e:
            log("skipping invalid NAT rule %r: %s" % (n.get("name") or n.get("source") if isinstance(n, dict) else n, e), "warn")
    cfg["nat"] = nat
    bips = []
    for b in cfg.get("bridge_ips", []) if isinstance(cfg.get("bridge_ips"), list) else []:
        try:
            bips.append(validate_bridge_ip(b, bips, cfg, b.get("id") if isinstance(b, dict) else None, checks=False))
        except (ApiError, ValueError) as e:
            log("skipping invalid bridge address %r: %s" % (b.get("cidr") if isinstance(b, dict) else b, e), "warn")
    cfg["bridge_ips"] = bips
    try:
        cfg["dns"] = validate_dns(dict(DEFAULTS["dns"], **(cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {})), cfg, checks=False)
    except ApiError as e:
        log("DNS server settings invalid (%s) - DNS server off" % e, "error")
        cfg["dns"] = json.loads(json.dumps(DEFAULTS["dns"]))
    dhcp = {"networks": []}
    for n in (cfg.get("dhcp") or {}).get("networks", []) if isinstance(cfg.get("dhcp"), dict) else []:
        try:
            dhcp["networks"].append(validate_dhcp_net(n, dhcp["networks"], cfg, n.get("id") if isinstance(n, dict) else None,
                                                      checks=False))
        except (ApiError, ValueError) as e:
            log("skipping invalid DHCP network %r: %s" % (n.get("bridge") if isinstance(n, dict) else n, e), "warn")
    cfg["dhcp"] = dhcp
    wildcards = []
    for w in cfg.get("wildcards", []):
        try:
            wildcards.append(validate_wildcard(w, wildcards, w.get("id")))
        except (ApiError, ValueError) as e:
            log("skipping invalid wildcard %r: %s" % (w.get("zone") or w.get("id"), e), "warn")
    cfg["wildcards"] = wildcards
    mons = []
    for m in cfg.get("monitors", []):
        try:
            mons.append(validate_monitor(m, mons, m.get("id")))
        except (ApiError, ValueError) as e:
            log("skipping invalid check %r: %s" % (m.get("name") or m.get("id"), e), "warn")
    cfg["monitors"] = mons
    cfg["alerts"] = dict(DEFAULTS["alerts"], **(cfg.get("alerts") or {}))
    try:
        cfg["firewall"] = validate_fw(dict(DEFAULTS["firewall"], **(cfg.get("firewall") or {})),
                                      json.loads(json.dumps(DEFAULTS["firewall"])), cfg)
    except ApiError as e:
        log("firewall settings invalid (%s) - firewall disabled" % e, "error")
        cfg["firewall"] = json.loads(json.dumps(DEFAULTS["firewall"]))
    wg = {"tunnels": [], "auto_recover": bool((cfg.get("wireguard") or {}).get("auto_recover", False))}
    for t in (cfg.get("wireguard") or {}).get("tunnels", []):
        try:  # checks=False: the tunnel's own running interface / port must not get it dropped (v1.15 and older did)
            nt = validate_wg_tunnel(t, wg["tunnels"], cfg, t.get("id"), checks=False)
            nt["public_key"] = t.get("public_key", "")
            for p in t.get("peers", []):
                np_ = validate_wg_peer(p, nt, p.get("id"), checks=False)
                np_["public_key"] = p.get("public_key", "")
                nt["peers"].append(np_)
            wg["tunnels"].append(nt)
        except (ApiError, ValueError) as e:
            log("skipping invalid WireGuard tunnel %r: %s" % (t.get("name"), e), "warn")
    cfg["wireguard"] = wg
    f2b = json.loads(json.dumps(DEFAULTS["fail2ban"]))
    f2b.update({k: v for k, v in (cfg.get("fail2ban") or {}).items() if k != "jails"})
    f2b["jails"].update((cfg.get("fail2ban") or {}).get("jails") or {})
    try:
        cfg["fail2ban"] = validate_f2b(f2b, json.loads(json.dumps(DEFAULTS["fail2ban"])))
    except ApiError as e:
        log("ignoring invalid fail2ban settings: %s" % e, "warn")
        cfg["fail2ban"] = json.loads(json.dumps(DEFAULTS["fail2ban"]))
    domains = []
    for d in cfg.get("domains", []):
        try:
            domains.append(validate_domain(_loose_group(d, "domain"), domains, cfg, d.get("id"), check_rules=False))
        except (ApiError, ValueError) as e:
            log("skipping invalid domain %r: %s" % (d.get("domain") or d.get("id"), e), "warn")
    cfg["domains"] = domains
    return cfg


def save_config(cfg):
    """Atomic, 0600. Parts waiting for confirmation (PENDING) are saved with their previous, confirmed value."""
    atomic_write(conf_file(), json.dumps(persisted(cfg), indent=2), 0o600, 0o700)


LOGS = deque(maxlen=500)  # recent log lines, shown in the Debug tab
VERBOSE = False           # log every command / request (toggle: --verbose or Debug tab)


def log(msg, level="info"):
    if level == "debug" and not VERBOSE:
        return
    LOGS.append("%s %-5s %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), level.upper(), msg))
    sys.stderr.write("[pve-gateway] %s%s\n" % ("" if level == "info" else level.upper() + ": ", msg))
    sys.stderr.flush()


# --------------------------------------------------------------------------- validation

NAME_RE = re.compile(r"^[A-Za-z0-9 _.:/@+-]{0,40}$")
PORT_RE = re.compile(r"^(\d{1,5})(?:[-:](\d{1,5}))?$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")  # no leading "-": it is an iptables argument
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")


def _as_list(v):
    return re.split(r"[\s,]+", v) if isinstance(v, str) else list(v or [])


def parse_networks(v):
    """IP addresses / CIDRs (IPv4 or IPv6) -> normalised list."""
    out = []
    for x in _as_list(v):
        x = str(x).strip()
        if not x:
            continue
        try:
            n = str(ipaddress.ip_network(x, strict=False))
        except ValueError:
            raise ApiError("invalid IP address or network '%s' (e.g. 203.0.113.7 or 10.20.0.0/24)" % x)
        if n not in out:
            out.append(n)
    return out


def parse_hostnames(v):
    out = []
    for x in _as_list(v):
        x = str(x).strip().lower().rstrip(".")
        if not x:
            continue
        if not HOSTNAME_RE.match(x):
            raise ApiError("invalid hostname '%s'" % x)
        if x not in out:
            out.append(x)
    return out


def norm_ip(ip):
    """'::ffff:1.2.3.4' -> '1.2.3.4' (dual-stack sockets)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(a.ipv4_mapped) if getattr(a, "ipv4_mapped", None) else str(a)


def ui_client_allowed(ip, cfg):
    """Web UI source filter. Loopback always works (ssh tunnel / recovery)."""
    try:
        a = ipaddress.ip_address(norm_ip(ip))
    except ValueError:
        return False
    if a.is_loopback or not cfg.get("ui_allow"):
        return True
    return any(a in ipaddress.ip_network(n) for n in cfg["ui_allow"])


def own_hostnames():
    names = {"localhost"}
    hn = socket.gethostname().lower()
    names |= {hn, hn.split(".")[0]}
    try:
        names.add(socket.getfqdn().lower())
    except OSError:
        pass
    return {n for n in names if n and not n.endswith(".arpa")}  # getfqdn() may return a reverse-DNS name


def host_allowed(host, cfg):
    """Host header check against DNS rebinding: IP literals, this host's names, allowed_hosts."""
    h = (host or "").strip().lower()
    if not h:
        return True  # no browser omits Host; scripts (HTTP/1.0) may
    if h.startswith("["):
        h = h[1:h.find("]")] if "]" in h else h
    elif h.count(":") == 1:
        h = h.split(":")[0]
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    h = h.rstrip(".")
    return h in own_hostnames() or h in cfg.get("allowed_hosts", [])


def parse_ports(s):
    m = PORT_RE.match(str(s).strip())
    if not m:
        raise ApiError("invalid port '%s' (use 8080 or 8000-8010)" % s)
    a, b = int(m.group(1)), int(m.group(2) or m.group(1))
    if not 1 <= a <= b <= 65535:
        raise ApiError("port out of range: %s" % s)
    return a, b


def protos(p):
    return ["tcp", "udp"] if p == "both" else [p]


GROUP_RE = re.compile(r"^[A-Za-z0-9 _.:/@+-]{1,30}$")
DEFAULT_GROUP = "default"


def clean_group(v):
    """Rules and domains are shown in groups; anything without one (older configs too) is in "default"."""
    g = re.sub(r"\s+", " ", str(v or "").strip())
    if not g or g.lower() == DEFAULT_GROUP:
        return DEFAULT_GROUP
    if not GROUP_RE.match(g):
        raise ApiError("group: up to 30 chars, letters/digits/space/_.:/@+- only")
    return g


def check_unlocked(item, what):
    """Locked rules / domains can't be changed, switched or deleted until they are unlocked (POST .../lock)."""
    if item and item.get("locked"):
        raise ApiError("%s is locked - unlock it first" % what, 423)


# keep: plain DNAT, the guest sees the client (its gateway must be this host); private: masquerade only private /
# CGNAT sources (other guests, LAN, VPN - hairpin), internet clients keep their IP; all: masquerade everything, the
# guest sees this host; proxy: nginx stream proxies TCP and sends the client IP in a PROXY protocol header
CLIENT_IP_MODES = ("keep", "private", "all", "proxy")
MASQ_PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")


def validate_rule(data, others, cfg, rid=None):
    if not isinstance(data, dict):
        raise ApiError("rule must be an object")
    r = {"id": rid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", r["id"]):
        raise ApiError("invalid id")

    r["name"] = str(data.get("name", "")).strip()
    if not NAME_RE.match(r["name"]):
        raise ApiError("name: max 40 chars, letters/digits/space/_.:/@+- only")
    r["group"] = clean_group(data.get("group"))
    r["locked"] = bool(data.get("locked", False))

    r["enabled"] = bool(data.get("enabled", True))
    r["proto"] = str(data.get("proto", "tcp")).lower()
    if r["proto"] not in ("tcp", "udp", "both"):
        raise ApiError("protocol must be tcp, udp or both")

    ea, eb = parse_ports(data.get("ext_port", ""))
    r["ext_port"] = str(ea) if ea == eb else "%d-%d" % (ea, eb)

    try:
        ip = ipaddress.IPv4Address(str(data.get("ip", "")).strip())
    except ValueError:
        raise ApiError("destination must be an IPv4 address")
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise ApiError("destination IP is not usable")
    r["ip"] = str(ip)

    ip_port = str(data.get("int_port", "") or "").strip()
    if ip_port:
        ia, ib = parse_ports(ip_port)
        if ia != ib:
            raise ApiError("destination port must be a single port (leave empty to keep the same ports)")
        if ea != eb:
            raise ApiError("for a port range leave the destination port empty (ports are kept as-is)")
        ip_port = str(ia)
    r["int_port"] = ip_port

    src = str(data.get("source", "") or "").strip()
    if src:
        try:
            src = str(ipaddress.IPv4Network(src, strict=False))
        except ValueError:
            raise ApiError("source must be an IPv4 address or CIDR, e.g. 203.0.113.0/24")
    r["source"] = src

    iface = str(data.get("iface", "") or "").strip()
    if iface and not IFACE_RE.match(iface):
        raise ApiError("invalid interface name")
    r["iface"] = iface
    # how the guest learns the client's IP; older configs only have the masq flag
    mode = str(data.get("client_ip") or ("all" if data.get("masq") else "keep")).strip().lower()
    if mode not in CLIENT_IP_MODES:
        raise ApiError("client IP mode must be one of: %s" % ", ".join(CLIENT_IP_MODES))
    if mode == "proxy":
        if r["proto"] != "tcp":
            raise ApiError("PROXY protocol works with TCP only - set the protocol to TCP")
        if iface:
            raise ApiError("PROXY protocol rules can't be limited to an interface - leave the interface empty "
                           "(use the source filter or the firewall)")
    r["client_ip"] = mode
    r["masq"] = mode in ("private", "all")  # kept for older versions (downgrade) and the CLI

    # never hijack ports the host itself needs
    for p in list(cfg.get("protected_ports", [])) + [str(cfg.get("port", 8099))]:
        pa, pb = parse_ports(p)
        if ea <= pb and pa <= eb:
            raise ApiError("external port %s overlaps protected host port %s" % (r["ext_port"], p))
    if r["enabled"] and any(d["enabled"] for d in cfg.get("domains", [])) and "tcp" in protos(r["proto"]):
        for p in (80, 443):
            if ea <= p <= eb:
                raise ApiError("port %d is used by nginx for your domains - add a domain instead of a port rule" % p)

    if r["enabled"]:
        for o in others:
            if not o["enabled"]:
                continue
            oa, ob = parse_ports(o["ext_port"])
            same_proto = set(protos(o["proto"])) & set(protos(r["proto"]))
            same_if = not o["iface"] or not r["iface"] or o["iface"] == r["iface"]
            same_src = not o["source"] or not r["source"] or o["source"] == r["source"]
            if same_proto and same_if and same_src and ea <= ob and oa <= eb:
                raise ApiError("port %s conflicts with rule '%s' (%s)" % (r["ext_port"], o["name"] or o["id"], o["ext_port"]))
    return r


NAT_MODES = ("masquerade", "snat")


def validate_nat(data, others, cfg, nid=None, checks=True):
    """An outbound NAT rule: guests in `source` reach the network behind `out_iface` with the host's address.
    checks=False (loading the config) only normalises: an interface that is missing right now must not drop it."""
    if not isinstance(data, dict):
        raise ApiError("NAT rule must be an object")
    n = {"id": nid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", n["id"]):
        raise ApiError("invalid id")
    n["name"] = str(data.get("name", "")).strip()
    if not NAME_RE.match(n["name"]):
        raise ApiError("name: max 40 chars, letters/digits/space/_.:/@+- only")
    n["enabled"] = bool(data.get("enabled", True))
    n["comment"] = " ".join(str(data.get("comment", "") or "").split())[:120]
    try:
        src = ipaddress.IPv4Network(str(data.get("source", "")).strip(), strict=False)
    except ValueError:
        raise ApiError("source must be an IPv4 network, e.g. 10.10.10.0/24")
    if src.prefixlen == 0:
        raise ApiError("source 0.0.0.0/0 would also rewrite the host's own traffic - give the guests' network, "
                       "e.g. 10.10.10.0/24")
    n["source"] = str(src)
    n["out_iface"] = str(data.get("out_iface", "") or "").strip()
    if not IFACE_RE.match(n["out_iface"]):
        raise ApiError("choose the outgoing interface (the one towards the internet, e.g. vmbr0)")
    n["mode"] = str(data.get("mode", "masquerade") or "masquerade").strip().lower()
    if n["mode"] not in NAT_MODES:
        raise ApiError("mode must be masquerade or snat")
    n["snat_ip"] = ""
    if n["mode"] == "snat":
        try:
            n["snat_ip"] = str(ipaddress.IPv4Address(str(data.get("snat_ip", "")).strip()))
        except ValueError:
            raise ApiError("SNAT needs the address to use, e.g. 203.0.113.10")
    if not checks:
        return n
    if n["out_iface"] not in list_ifaces():
        raise ApiError("interface %s does not exist on this host" % n["out_iface"])
    own = [x for x in host_networks() if x["iface"] == n["out_iface"]]
    if n["mode"] == "snat" and n["snat_ip"] not in [x["ip"] for x in own]:
        raise ApiError("%s is not an address of %s - SNAT needs one of: %s" % (
            n["snat_ip"], n["out_iface"], ", ".join(x["ip"] for x in own) or "(it has no IPv4 address)"))
    for x in host_networks():
        if ipaddress.IPv4Address(x["ip"]) in src and x["iface"] == n["out_iface"]:
            raise ApiError("source %s contains %s, the host's own address on %s - it would rewrite the host's own "
                           "traffic; give the guests' network" % (n["source"], x["ip"], x["iface"]))
    if n["enabled"]:
        for o in others:
            if o["enabled"] and o["out_iface"] == n["out_iface"] and \
                    ipaddress.IPv4Network(o["source"]).overlaps(src):
                raise ApiError("source %s overlaps NAT rule '%s' (%s) on %s" % (
                    n["source"], o["name"] or o["id"], o["source"], o["out_iface"]))
        for t in cfg.get("wireguard", {}).get("tunnels", []):
            if t["enabled"] and t["nat"] and ipaddress.ip_interface(t["address"]).network.overlaps(src):
                raise ApiError("source %s overlaps WireGuard tunnel %s, which already masquerades its clients"
                               % (n["source"], t["name"]))
    return n


# --------------------------------------------------------------------------- iptables

def run(cmd, data=None, check_only=False, timeout=30, secret=False):
    """Run a command. check_only=True: a non-zero exit is an expected answer, not an error.
    secret=True: stdin and output carry keys - they never reach the log (only the exit code does)."""
    line = " ".join(cmd)
    if DRY_RUN and not check_only:  # read-only queries (check_only) still run for real
        log("[dry-run] $ %s%s" % (line, "\n" + data.rstrip() if data and not secret else ""))
        return 0, ""
    t = time.time()
    if MOCK:
        rc, out = MOCK.exec(cmd, data)
    else:
        try:
            p = subprocess.run(cmd, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=timeout)
            rc = p.returncode
            out = (p.stdout if rc == 0 else "\n".join(x for x in (p.stderr.strip(), p.stdout.strip()) if x)).strip()
        except (OSError, subprocess.TimeoutExpired) as e:
            rc, out = 1, str(e)
    if rc != 0 and not check_only:
        log("$ %s -> exit %d: %s" % (line, rc, scrub(out) if secret else out), "warn")
    else:
        log("$ %s -> exit %d (%dms)%s" % (line, rc, (time.time() - t) * 1000,
                                         ("\n" + data.rstrip()) if data and not secret else ""), "debug")
    return rc, out


KEYISH_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=(?![A-Za-z0-9+/=])")


def scrub(text):
    """Hide anything shaped like a WireGuard key (private, preshared or public) in text bound for a log."""
    return KEYISH_RE.sub("(key hidden)", text or "")


def sh(cmd, timeout=10):
    """Read-only diagnostic command: returns (rc, combined output)."""
    if MOCK:
        return MOCK.exec(cmd)
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=timeout)
        return p.returncode, p.stdout.rstrip() or "(no output, exit %d)" % p.returncode
    except FileNotFoundError:
        return 127, "(command not found: %s)" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "(timed out after %ss)" % timeout


def view_wants_ports(handler):
    """port_checks() runs several commands - only when the Domains tab asks for it (?ports=1)."""
    return "ports=1" in (urllib.parse.urlsplit(handler.path).query or "")


def rule_client_ip(r):
    return r.get("client_ip") or ("all" if r.get("masq") else "keep")


def proxy_rules(cfg):
    """Enabled rules that nginx (stream) proxies with the PROXY protocol."""
    return [r for r in cfg.get("rules", []) if r["enabled"] and rule_client_ip(r) == "proxy"]


def owns_web_ports(cfg):
    return any(d["enabled"] for d in cfg.get("domains", []))


def build_ruleset(cfg):
    nat = ["*nat", ":%s - [0:0]" % CH_PRE, ":%s - [0:0]" % CH_POST]
    flt = ["*filter", ":%s - [0:0]" % CH_FWD]
    if owns_web_ports(cfg):
        # Domains: 80/443 to this host belong to nginx here. ACCEPT in nat PREROUTING ends NAT processing, so a DNAT
        # rule from another tool further down can't forward these ports to a guest. (Our hook is kept at #1.)
        nat.append('-A %s -p tcp -m addrtype --dst-type LOCAL -m multiport --dports 80,443 '
                   '-m comment --comment "gw:domains" -j ACCEPT' % CH_PRE)
    for t in cfg.get("wireguard", {}).get("tunnels", []):
        if t["enabled"]:  # VPN clients may reach guests; replies come back as established traffic
            net = str(ipaddress.ip_interface(t["address"]).network)
            flt.append('-A %s -i %s -m comment --comment "gw:wg" -j ACCEPT' % (CH_FWD, t["name"]))
            flt.append('-A %s -o %s -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment "gw:wg" -j ACCEPT'
                       % (CH_FWD, t["name"]))
            if t["nat"]:  # guests see the host's bridge address, so they don't need a route back to the VPN
                nat.append('-A %s -s %s ! -d %s -m comment --comment "gw:wg" -j MASQUERADE' % (CH_POST, net, net))
    nat += dns_redirect_rules(cfg)
    for n in cfg.get("nat", []):
        if not n["enabled"]:
            continue
        # outbound NAT: not for traffic inside the network, and not for replies of forwarded ports (ctstate DNAT)
        cm = '-m comment --comment "gw:nat:%s"' % n["id"]
        target = "MASQUERADE" if n["mode"] == "masquerade" else "SNAT --to-source %s" % n["snat_ip"]
        nat.append("-A %s -s %s -o %s ! -d %s -m conntrack ! --ctstate DNAT %s -j %s"
                   % (CH_POST, n["source"], n["out_iface"], n["source"], cm, target))
        if cfg.get("forward_accept", True):
            flt.append("-A %s -s %s -o %s %s -j ACCEPT" % (CH_FWD, n["source"], n["out_iface"], cm))
            flt.append("-A %s -d %s -i %s -m conntrack --ctstate RELATED,ESTABLISHED %s -j ACCEPT"
                       % (CH_FWD, n["source"], n["out_iface"], cm))
    for r in cfg["rules"]:
        if not r["enabled"]:
            continue
        ea, eb = parse_ports(r["ext_port"])
        dport = str(ea) if ea == eb else "%d:%d" % (ea, eb)
        to = "%s:%s" % (r["ip"], r["int_port"]) if r["int_port"] else r["ip"]
        iport = r["int_port"] or dport
        cm = '-m comment --comment "gw:%s"' % r["id"]
        mode = rule_client_ip(r)
        for p in protos(r["proto"]):
            pre = "-A %s -p %s" % (CH_PRE, p)
            if r["iface"]:
                pre += " -i " + r["iface"]
            if r["source"]:
                pre += " -s " + r["source"]
            if mode == "proxy":
                # nginx on this host takes the connection: ACCEPT ends NAT processing, so no other DNAT rule
                # forwards the port away, and the rule still counts hits
                nat.append(pre + " -m addrtype --dst-type LOCAL -m %s --dport %s %s -j ACCEPT" % (p, dport, cm))
                continue
            # only traffic addressed to the host itself - never hijack guests' outbound traffic
            pre += " -m addrtype --dst-type LOCAL -m %s --dport %s %s -j DNAT --to-destination %s" % (p, dport, cm, to)
            nat.append(pre)
            for src in {"all": [""], "private": [" -s " + n for n in MASQ_PRIVATE_NETS]}.get(mode, []):
                nat.append("-A %s%s -d %s/32 -p %s -m %s --dport %s -m conntrack --ctstate DNAT %s -j MASQUERADE"
                           % (CH_POST, src, r["ip"], p, p, iport, cm))
            if cfg.get("forward_accept", True):
                flt.append("-A %s -d %s/32 -p %s -m %s --dport %s -m conntrack --ctstate DNAT %s -j ACCEPT"
                           % (CH_FWD, r["ip"], p, p, iport, cm))
                flt.append("-A %s -s %s/32 -p %s -m %s --sport %s -m conntrack --ctstate DNAT %s -j ACCEPT"
                           % (CH_FWD, r["ip"], p, p, iport, cm))
    return "\n".join(nat + ["COMMIT"] + flt + ["COMMIT"]) + "\n"


def ensure_ip_forward():
    path = "/proc/sys/net/ipv4/ip_forward"
    if MOCK and not MOCK.ip_forward:
        MOCK.ip_forward = True
        log("enabled net.ipv4.ip_forward")
    if MOCK or DRY_RUN or not os.path.exists(path):
        return
    with open(path) as f:
        if f.read().strip() == "1":
            return
    with open(path, "w") as f:
        f.write("1")
    log("enabled net.ipv4.ip_forward")


def apply_rules(cfg=None):
    """Atomically replace our chains. Returns error string or None."""
    with LOCK:
        cfg = cfg or STATE["cfg"]
        rc, out = run(["iptables-restore", "--noflush"], build_ruleset(cfg))
        if rc != 0:
            STATE["last_error"] = "iptables-restore failed: " + out
            log(STATE["last_error"], "error")
            return STATE["last_error"]
        for table, chain, target in JUMPS:
            if run(["iptables", "-t", table, "-C", chain, "-j", target], check_only=True)[0] != 0:
                rc, out = run(["iptables", "-t", table, "-I", chain, "1", "-j", target])
                if rc != 0:
                    STATE["last_error"] = "cannot hook %s/%s: %s" % (table, chain, out)
                    log(STATE["last_error"], "error")
                    return STATE["last_error"]
        if owns_web_ports(cfg) and not DRY_RUN and hook_position("nat", "PREROUTING", CH_PRE) not in (None, 1):
            # a DNAT above our hook would still forward 80/443 away from nginx
            log("moving pve-gateway's nat hook to the top of PREROUTING (ports 80/443 belong to nginx here)", "warn")
            run(["iptables", "-t", "nat", "-D", "PREROUTING", "-j", CH_PRE])
            run(["iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", CH_PRE])
        try:
            ensure_ip_forward()
        except OSError as e:
            STATE["last_error"] = "cannot enable ip_forward: %s" % e
            return STATE["last_error"]
        STATE["last_apply"] = time.time()
        STATE["last_error"] = None
        log("applied %d rule(s)" % sum(r["enabled"] for r in cfg["rules"]))
        return None


def flush_rules():
    for table, chain, target in JUMPS:
        while run(["iptables", "-t", table, "-D", chain, "-j", target])[0] == 0 and not DRY_RUN:
            pass
        run(["iptables", "-t", table, "-F", target])
        run(["iptables", "-t", table, "-X", target])


def hooks_active():
    return all(run(["iptables", "-t", t, "-C", c, "-j", tg], check_only=True)[0] == 0 for t, c, tg in JUMPS)


def counters():
    res = {}
    rc, out = run(["iptables-save", "-c", "-t", "nat"], check_only=True)
    if rc != 0:
        return res
    for line in out.splitlines():
        m = re.match(r"^\[(\d+):(\d+)\] -A %s .*gw:([0-9a-f]+)(?![0-9a-z])" % CH_PRE, line)
        if m:
            c = res.setdefault(m.group(3), [0, 0])
            c[0] += int(m.group(1))
            c[1] += int(m.group(2))
    return res


def ip_forward_on():
    if MOCK:
        return MOCK.ip_forward
    try:
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            return f.read().strip() == "1"
    except OSError:
        return DRY_RUN


def watchdog():
    """Re-hook our chains if something (iptables -F, network restart) removed them."""
    tick = 0
    while True:
        time.sleep(10 if MOCK else 30)
        tick += 1
        try:
            if not DRY_RUN and not hooks_active():
                log("hooks missing (iptables flushed?), re-applying rules", "warn")
                apply_rules()
            wg_recover_tick()
            if tick % 10 == 5 and not DRY_RUN:
                bridge_ips_repair()
            if tick % 10 == 7 and not DRY_RUN:
                dnsmasq_guard()
            fw = STATE["cfg"]["firewall"]
            if not DRY_RUN and fw["enabled"] and fw["backend"] == "custom" and \
                    run(["iptables", "-C", "INPUT", "-j", CH_IN], check_only=True)[0] != 0:
                log("firewall hook missing, re-applying", "warn")
                apply_fw(STATE["cfg"])
            if not DRY_RUN and owns_web_ports(STATE["cfg"]) and hook_position("nat", "PREROUTING", CH_PRE) not in (None, 1):
                # another tool inserted rules above ours; they could DNAT 80/443 away from nginx
                log("moving pve-gateway's nat hook back to the top of PREROUTING", "warn")
                with LOCK:
                    run(["iptables", "-t", "nat", "-D", "PREROUTING", "-j", CH_PRE])
                    run(["iptables", "-t", "nat", "-I", "PREROUTING", "1", "-j", CH_PRE])
            # every ~5 min: another nginx site bound to a specific IP (installed later) would hide our domains
            if tick % 10 == 0 and any(d["enabled"] for d in STATE["cfg"]["domains"]) and \
                    explicit_listens(nginx_sites(STATE["cfg"])) != NGINX.get("extra"):
                log("another nginx site changed its listen addresses, re-applying domains", "warn")
                apply_nginx()
        except Exception as e:
            log("watchdog: %s" % e, "error")


def nat_counters():
    """{nat rule id: [packets, bytes]} of the outbound NAT rules (new connections, POSTROUTING sees only those)."""
    res = {}
    rc, out = run(["iptables-save", "-c", "-t", "nat"], check_only=True)
    for line in out.splitlines() if rc == 0 else []:
        m = re.match(r"^\[(\d+):(\d+)\] -A %s .*gw:nat:([0-9a-f]+)" % CH_POST, line)
        if m:
            res[m.group(3)] = [int(m.group(1)), int(m.group(2))]
    return res


def nat_foreign(cfg):
    """Source NAT rules in POSTROUTING that pve-gateway doesn't own (Proxmox SDN's SNAT, hand-written MASQUERADE)
    which match the same traffic as one of ours. They are never changed - only shown. Ours run first (hook #1)."""
    rc, out = run(["iptables-save", "-t", "nat"], check_only=True)
    res = []
    for line in out.splitlines() if rc == 0 else []:
        if not line.startswith("-A POSTROUTING ") or not re.search(r"-j (MASQUERADE|SNAT)\b", line):
            continue
        m_s, m_o = re.search(r"(!\s+)?-s (\S+)", line), re.search(r"(!\s+)?-o (\S+)", line)
        if (m_s and m_s.group(1)) or (m_o and m_o.group(1)):
            continue  # negated matches: too loose to compare
        try:
            fsrc = ipaddress.IPv4Network(m_s.group(2), strict=False) if m_s else None
        except ValueError:
            continue
        for n in cfg.get("nat", []):
            if n["enabled"] and (not m_o or m_o.group(2) == n["out_iface"]) and \
                    (fsrc is None or fsrc.overlaps(ipaddress.IPv4Network(n["source"]))):
                res.append({"nat": n["id"], "name": n["name"] or n["source"], "rule": line})
    return res


def nat_checks(add, cfg):
    """Each enabled outbound NAT rule: interface and SNAT address still there, rule loaded, other tools' overlaps."""
    rules = [n for n in cfg.get("nat", []) if n["enabled"]]
    if not rules:
        return
    ifaces, nets = list_ifaces(), host_networks()
    rc, out = run(["iptables-save", "-t", "nat"], check_only=True)
    foreign = nat_foreign(cfg)
    for n in rules:
        name = "outbound NAT %s" % (n["name"] or n["source"])
        if n["out_iface"] not in ifaces:
            add(name, "fail", "interface %s does not exist - edit the rule on the Network tab" % n["out_iface"])
        elif n["mode"] == "snat" and n["snat_ip"] not in [x["ip"] for x in nets if x["iface"] == n["out_iface"]]:
            add(name, "fail", "%s is no longer an address of %s - SNAT sends packets the network can't answer; edit "
                "the rule or switch it to masquerade" % (n["snat_ip"], n["out_iface"]))
        elif rc == 0 and "gw:nat:%s" % n["id"] not in out:
            add(name, "fail", "the rule is not loaded - click Re-apply")
        else:
            add(name, "ok", "%s -> %s (masquerade)" % (n["source"], n["out_iface"]) if n["mode"] == "masquerade" else
                "%s -> %s (SNAT to %s)" % (n["source"], n["out_iface"], n["snat_ip"]))
        for c in foreign:
            if c["nat"] == n["id"]:
                add(name + ": other NAT rule", "warn", "%s - matches the same traffic; the pve-gateway rule runs first, "
                    "remove the other one if it is not needed" % c["rule"])


def nat_needs_confirm(old, new):
    """Outbound NAT on the WAN interface is kept only when confirmed in time (keep-or-revert)."""
    wan = {x["iface"] for x in host_networks() if x["wan"]}
    ob, nb = {n["id"]: n for n in old.get("nat", [])}, {n["id"]: n for n in new.get("nat", [])}
    touched = [n for i, n in list(ob.items()) + list(nb.items()) if ob.get(i) != nb.get(i)]
    return any(n["out_iface"] in wan for n in touched)


# --------------------------------------------------------------------------- guests / interfaces

GUEST_CACHE = {"t": 0, "data": []}


def list_ifaces():
    if MOCK:
        return MOCK.ifaces()
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return []
    skip = ("lo", "fwbr", "fwpr", "fwln", "tap", "veth", "docker")
    return [n for n in names if not n.startswith(skip) and os.path.isdir(os.path.join("/sys/class/net", n))]


IPV4_RE = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
NET_CACHE = {"t": 0, "data": None}


def host_networks():
    """Host IPv4 addresses per interface, flagging public ones and the default-route (WAN) interface."""
    if NET_CACHE["data"] is not None and time.time() - NET_CACHE["t"] < 30:
        return NET_CACHE["data"]
    rc, out = sh(["ip", "-4", "-br", "addr"])
    wan = set()
    rc2, routes = sh(["ip", "-4", "route"])
    for line in routes.splitlines() if rc2 == 0 else []:
        m = re.match(r"^default\b.*\bdev (\S+)", line)
        if m:
            wan.add(m.group(1))
    skip = ("lo", "fwbr", "fwpr", "fwln", "tap", "veth", "docker")
    nets = []
    for f in (line.split() for line in out.splitlines()) if rc == 0 else []:
        name = f[0].split("@")[0] if f else ""
        if len(f) < 3 or name.startswith(skip):
            continue
        for cidr in f[2:]:
            try:
                itf = ipaddress.IPv4Interface(cidr)
            except ValueError:
                continue
            nets.append({"iface": name, "state": f[1], "cidr": cidr, "ip": str(itf.ip),
                         "network": str(itf.network), "public": itf.ip.is_global, "wan": name in wan})
    nets.sort(key=lambda n: (not n["wan"], n["iface"]))
    NET_CACHE.update(t=time.time(), data=nets)
    return nets


def host_ipv6():
    """Public (global) IPv6 addresses of the host."""
    rc, out = sh(["ip", "-6", "-br", "addr"])
    res = []
    for f in (line.split() for line in out.splitlines()) if rc == 0 else []:
        for cidr in f[2:]:
            try:
                a = ipaddress.IPv6Interface(cidr).ip
            except ValueError:
                continue
            if a.is_global:
                res.append(str(a))
    return res


def neighbors():
    """{mac: [ipv4, ...]} from the host's ARP table - finds guests without a guest agent."""
    rc, out = sh(["ip", "-4", "neigh"])
    res = {}
    for line in out.splitlines() if rc == 0 else []:
        m = re.match(r"^(\S+) dev \S+ lladdr ([0-9a-f:]{17}) (\S+)", line.strip(), re.I)
        if m and m.group(3) not in ("FAILED", "INCOMPLETE"):
            res.setdefault(m.group(2).lower(), []).append(m.group(1))
    return res


ARP_SWEEP = {"t": 0}


def arp_sweep():
    """Make the kernel ARP every address on the host's private bridges (one empty UDP datagram each), so guests
    that never talk to the host itself - e.g. behind a router VM - show up in `ip neigh`. At most every 5 min."""
    if MOCK:
        return MOCK.arp_sweep()
    if time.time() - ARP_SWEEP["t"] < 300:
        return False
    ARP_SWEEP["t"] = time.time()
    sent = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    try:
        for n in host_networks():
            net = ipaddress.IPv4Network(n["network"])
            if n["public"] or n["wan"] or net.num_addresses > 1024:  # guest bridges only, never the uplink
                continue
            for ip in net.hosts():
                if str(ip) != n["ip"]:
                    try:
                        s.sendto(b"", (str(ip), 9))  # discard port; only the ARP lookup matters
                        sent += 1
                    except OSError:
                        pass
    finally:
        s.close()
    if sent:
        log("arp sweep: probed %d addresses on guest bridges" % sent, "debug")
        time.sleep(1.5)  # let ARP replies arrive
    return sent > 0


def _clean(ips):
    return [i for i in dict.fromkeys(ips) if IPV4_RE.match(i) and not i.startswith(("127.", "169.254."))]


def _guest_ips(g, neigh, ipam=None):
    """{"ips", "source", "hint"}: guest agent / lxc first, then ARP by MAC, SDN IPAM by MAC, then static config."""
    ipam = ipam or {}
    vmid, running = str(g["vmid"]), g.get("status") == "running"
    if g["type"] == "lxc":
        if running:
            rc, out = run(["lxc-info", "-n", vmid, "-iH"], check_only=True)
            ips = _clean(out.split()) if rc == 0 else []
            if ips:
                return {"ips": ips, "source": "lxc", "hint": ""}
        rc, out = run(["pct", "config", vmid], check_only=True)
        ips = _clean(re.findall(r"\bip=(\d+\.\d+\.\d+\.\d+)", out)) if rc == 0 else []
        if not ips and rc == 0:
            ips = _clean(ip for mac in re.findall(r"hwaddr=([0-9A-Fa-f:]{17})", out) for ip in ipam.get(mac.lower(), []))
            if ips:
                return {"ips": ips, "source": "ipam", "hint": ""}
        return {"ips": ips, "source": "config" if ips else None,
                "hint": "" if ips else "container uses DHCP and is not running"}
    rc, conf = run(["qm", "config", vmid], check_only=True)
    conf = conf if rc == 0 else ""
    agent = bool(re.search(r"^agent:\s*(1|enabled=1)", conf, re.M))
    macs = [m.lower() for m in re.findall(r"^net\d+:\s*\w+=([0-9A-Fa-f:]{17})", conf, re.M)]
    if running and agent:
        rc, out = run(["timeout", "3", "qm", "guest", "cmd", vmid, "network-get-interfaces"], check_only=True)
        ips = []
        if rc == 0:
            try:
                ips = _clean(a["ip-address"] for itf in json.loads(out) for a in itf.get("ip-addresses", [])
                             if a.get("ip-address-type") == "ipv4")
            except (ValueError, KeyError, TypeError):
                pass
        if ips:
            return {"ips": ips, "source": "agent", "hint": ""}
    if running:
        ips = _clean(ip for mac in macs for ip in neigh.get(mac, []))
        if ips:
            return {"ips": ips, "source": "arp", "hint": ""}
    ips = _clean(ip for mac in macs for ip in ipam.get(mac, []))
    if ips:
        return {"ips": ips, "source": "ipam", "hint": ""}
    ips = _clean(re.findall(r"^ipconfig\d+:.*\bip=(\d+\.\d+\.\d+\.\d+)", conf, re.M))
    if ips:
        return {"ips": ips, "source": "cloud-init", "hint": ""}
    if not running:
        hint = "VM is stopped"
    elif not agent:
        hint = "install qemu-guest-agent in the VM and enable Options > QEMU Guest Agent (or type the IP)"
    else:
        hint = "guest agent not responding - is qemu-guest-agent running inside the VM?"
    return {"ips": [], "source": None, "hint": hint}


def list_guests():
    if time.time() - GUEST_CACHE["t"] < 30:
        return GUEST_CACHE["data"]
    rc, out = run(["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"], check_only=True)
    if rc != 0:
        return []
    node = socket.gethostname().split(".")[0]
    try:
        items = [g for g in json.loads(out) if g.get("node") == node and not g.get("template")]
    except ValueError:
        return []
    neigh = neighbors()
    ipam = {}
    for e in sdn_ipam() if SDN_CACHE["data"] is None or SDN_CACHE["data"]["available"] else []:
        if e["mac"]:
            ipam.setdefault(e["mac"], []).append(e["ip"])
    with ThreadPoolExecutor(8) as ex:
        found = list(ex.map(lambda g: _guest_ips(g, neigh, ipam), items))
        missing = [i for i, (g, f) in enumerate(zip(items, found))
                   if not f["ips"] and g["type"] == "qemu" and g.get("status") == "running"]
        if missing and arp_sweep():
            neigh = neighbors()
            for i, f in zip(missing, ex.map(lambda i: _guest_ips(items[i], neigh, ipam), missing)):
                found[i] = f
    data = sorted((dict({"vmid": g["vmid"], "name": g.get("name", ""), "type": g["type"],
                         "status": g.get("status", "")}, **f) for g, f in zip(items, found)),
                  key=lambda x: x["vmid"])
    GUEST_CACHE.update(t=time.time(), data=data)
    return data


# --------------------------------------------------------------------------- domains (nginx)

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[a-z]{2,}$", re.I)
BODY_RE = re.compile(r"^\d{1,5}[kmg]?$")
NGINX = {"last_apply": None, "last_error": None}
CERT_JOBS = {}    # domain id -> {"state": "pending"|"ok"|"error", "msg": str, "t": ts}
CERT_CACHE = {}   # cert name -> (checked_at, info)


def _names(d):
    return [d["domain"]] + d["aliases"]


HEADER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,39}$")
RESERVED_HEADERS = {"host", "connection", "upgrade", "content-length", "transfer-encoding", "x-real-ip",
                    "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"}


def validate_client_ip(d, data):
    """How the visitor's IP reaches the guest: headers nginx sends, and proxies in front that nginx trusts."""
    d["ip_real"] = bool(data.get("ip_real", True))                     # X-Real-IP
    d["ip_xff"] = str(data.get("ip_xff", "append") or "append")       # X-Forwarded-For
    if d["ip_xff"] not in ("append", "replace", "off"):
        raise ApiError("X-Forwarded-For must be append, replace or off")
    d["ip_header"] = str(data.get("ip_header", "") or "").strip()     # extra header, e.g. True-Client-IP
    if d["ip_header"] and (not HEADER_RE.match(d["ip_header"]) or d["ip_header"].lower() in RESERVED_HEADERS):
        raise ApiError("extra client IP header: a header name like True-Client-IP or CF-Connecting-IP "
                       "(not Host, X-Real-IP, X-Forwarded-For ...)")
    proxies = data.get("trusted_proxies", [])
    d["trusted_proxies"] = []
    for c in re.split(r"[\s,]+", proxies) if isinstance(proxies, str) else proxies:
        c = str(c).strip()
        if c:
            try:
                d["trusted_proxies"].append(str(ipaddress.ip_network(c, strict=False)))
            except ValueError:
                raise ApiError("invalid trusted proxy '%s' (IP or CIDR)" % c)
    if any(ipaddress.ip_network(c).prefixlen == 0 for c in d["trusted_proxies"]):
        raise ApiError("trusting every address would let anyone fake their IP - list only your proxies' IPs")
    d["trusted_header"] = str(data.get("trusted_header", "") or "").strip() or "X-Forwarded-For"
    if not HEADER_RE.match(d["trusted_header"]):
        raise ApiError("header of the trusted proxies: a header name like X-Forwarded-For or X-Real-IP")
    if d["trusted_proxies"] and d.get("cloudflare") and d["trusted_header"].lower() != "cf-connecting-ip":
        raise ApiError("with 'Behind Cloudflare' the client IP comes from CF-Connecting-IP - set the trusted proxies' "
                       "header to CF-Connecting-IP, or turn one of them off")


def validate_domain(data, others, cfg, did=None, check_rules=True):
    if not isinstance(data, dict):
        raise ApiError("domain must be an object")
    d = {"id": did or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", d["id"]):
        raise ApiError("invalid id")
    d["domain"] = str(data.get("domain", "")).strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d["domain"]):
        raise ApiError("invalid domain name '%s' (e.g. cloud.example.com)" % d["domain"])
    d["group"] = clean_group(data.get("group"))
    d["locked"] = bool(data.get("locked", False))
    aliases = data.get("aliases", [])
    if isinstance(aliases, str):
        aliases = re.split(r"[\s,]+", aliases)
    d["aliases"] = []
    for a in aliases:
        a = str(a).strip().lower().rstrip(".")
        if not a or a == d["domain"] or a in d["aliases"]:
            continue
        if not DOMAIN_RE.match(a):
            raise ApiError("invalid alias '%s'" % a)
        d["aliases"].append(a)
    if len(d["aliases"]) > 20:
        raise ApiError("max 20 aliases")
    try:
        ip = ipaddress.IPv4Address(str(data.get("ip", "")).strip())
    except ValueError:
        raise ApiError("target must be an IPv4 address")
    if ip.is_multicast or ip.is_unspecified:
        raise ApiError("target IP is not usable")
    d["ip"] = str(ip)
    try:
        d["port"] = int(data.get("port", 80))
    except (TypeError, ValueError):
        raise ApiError("target port must be a number")
    if not 1 <= d["port"] <= 65535:
        raise ApiError("target port out of range")
    d["upstream_https"] = bool(data.get("upstream_https", False))
    d["tls"] = str(data.get("tls", "none"))
    if d["tls"] not in ("none", "letsencrypt", "wildcard"):
        raise ApiError("tls must be 'none', 'letsencrypt' or 'wildcard'")
    d["force_https"] = bool(data.get("force_https", True))
    d["alias_redirect"] = bool(data.get("alias_redirect", False))  # aliases 301 to the main domain instead of serving
    d["cloudflare"] = bool(data.get("cloudflare", False))          # behind Cloudflare proxy: trust CF-Connecting-IP
    d["headers"] = bool(data.get("headers", False))                # nosniff / frame / referrer headers
    d["hsts"] = bool(data.get("hsts", False))
    d["max_body"] = str(data.get("max_body", "100m") or "100m").strip().lower()
    if not BODY_RE.match(d["max_body"]):
        raise ApiError("max upload size: number with optional k/m/g, 0 = unlimited (e.g. 100m)")
    src = data.get("source", [])
    if isinstance(src, str):
        src = re.split(r"[\s,]+", src)
    d["source"] = []
    for c in src:
        c = str(c).strip()
        if c:
            try:
                d["source"].append(str(ipaddress.ip_network(c, strict=False)))
            except ValueError:
                raise ApiError("invalid source '%s' (IP or CIDR)" % c)
    d["enabled"] = bool(data.get("enabled", True))
    validate_client_ip(d, data)

    taken = {n: o for o in others for n in _names(o)}
    for n in _names(d):
        if n in taken:
            raise ApiError("%s is already used by domain %s" % (n, taken[n]["domain"]))
    if check_rules and d["enabled"] and d["tls"] == "wildcard" and not wildcard_for(cfg, d):
        raise ApiError("no wildcard certificate covers %s - add one for its parent zone (a wildcard covers one level: "
                       "*.example.com matches a.example.com, not a.b.example.com)" % ", ".join(_names(d)))
    if check_rules and d["enabled"]:
        for r in cfg.get("rules", []):
            if r["enabled"] and "tcp" in protos(r["proto"]):
                ea, eb = parse_ports(r["ext_port"])
                for p in (80, 443):
                    if ea <= p <= eb:
                        raise ApiError("port rule '%s' (%s) forwards port %d away from nginx - disable it first"
                                       % (r["name"] or r["id"], r["ext_port"], p))
    return d


# DNS-01 providers: certbot plugin "dns-<key>" from Debian package, credentials written to an .ini file
DNS_PROVIDERS = {
    "cloudflare": {"label": "Cloudflare", "package": "python3-certbot-dns-cloudflare",
                   "help": "API token with Zone / DNS / Edit permission for the zone",
                   "fields": [{"key": "dns_cloudflare_api_token", "label": "API token", "secret": True}]},
    "digitalocean": {"label": "DigitalOcean", "package": "python3-certbot-dns-digitalocean",
                     "help": "Personal access token with write scope",
                     "fields": [{"key": "dns_digitalocean_token", "label": "API token", "secret": True}]},
    "linode": {"label": "Linode / Akamai", "package": "python3-certbot-dns-linode", "extra": {"dns_linode_version": "4"},
               "help": "Personal access token with Domains read/write",
               "fields": [{"key": "dns_linode_key", "label": "API token", "secret": True}]},
    "dnsimple": {"label": "DNSimple", "package": "python3-certbot-dns-dnsimple", "help": "Account API token",
                 "fields": [{"key": "dns_dnsimple_token", "label": "API token", "secret": True}]},
    "ovh": {"label": "OVH", "package": "python3-certbot-dns-ovh",
            "help": "Create keys at https://api.ovh.com/createToken/ with GET/POST/PUT/DELETE on /domain/zone/*",
            "fields": [{"key": "dns_ovh_endpoint", "label": "Endpoint", "default": "ovh-eu"},
                       {"key": "dns_ovh_application_key", "label": "Application key", "secret": True},
                       {"key": "dns_ovh_application_secret", "label": "Application secret", "secret": True},
                       {"key": "dns_ovh_consumer_key", "label": "Consumer key", "secret": True}]},
    "rfc2136": {"label": "RFC 2136 (BIND, PowerDNS, Knot...)", "package": "python3-certbot-dns-rfc2136",
                "help": "Dynamic DNS updates signed with a TSIG key",
                "fields": [{"key": "dns_rfc2136_server", "label": "DNS server IP"},
                           {"key": "dns_rfc2136_port", "label": "Port", "default": "53"},
                           {"key": "dns_rfc2136_name", "label": "TSIG key name"},
                           {"key": "dns_rfc2136_secret", "label": "TSIG secret", "secret": True},
                           {"key": "dns_rfc2136_algorithm", "label": "Algorithm", "default": "HMAC-SHA512"}]},
}


def covers(zone, name):
    """A wildcard cert for zone covers the zone itself and exactly one label below it."""
    return name == zone or (name.endswith("." + zone) and "." not in name[:-len(zone) - 1])


def wildcard_for(cfg, d):
    return next((w for w in cfg.get("wildcards", []) if w["enabled"] and all(covers(w["zone"], n) for n in _names(d))), None)


def wc_cert_name(w):
    return "wildcard." + w["zone"]


def domain_cert(cfg, d):
    """(certbot cert name, CERT_JOBS key) used by a domain, or (None, None)."""
    if d["tls"] == "letsencrypt":
        return d["domain"], d["id"]
    if d["tls"] == "wildcard":
        w = wildcard_for(cfg, d)
        if w:
            return wc_cert_name(w), w["id"]
    return None, None


def validate_wildcard(data, others, wid=None):
    if not isinstance(data, dict):
        raise ApiError("wildcard must be an object")
    w = {"id": wid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", w["id"]):
        raise ApiError("invalid id")
    zone = str(data.get("zone", "")).strip().lower().rstrip(".")
    w["zone"] = zone[2:] if zone.startswith("*.") else zone
    if not DOMAIN_RE.match(w["zone"]):
        raise ApiError("invalid zone '%s' (e.g. example.com - the certificate covers it and *.example.com)" % zone)
    w["provider"] = str(data.get("provider", ""))
    if w["provider"] not in DNS_PROVIDERS:
        raise ApiError("unknown DNS provider '%s'" % w["provider"])
    try:
        w["propagation"] = int(data.get("propagation", 0) or 0)
    except (TypeError, ValueError):
        raise ApiError("propagation wait must be a number of seconds")
    if not 0 <= w["propagation"] <= 900:
        raise ApiError("propagation wait: 0-900 seconds (0 = plugin default)")
    w["enabled"] = bool(data.get("enabled", True))
    for o in others:
        if o["zone"] == w["zone"]:
            raise ApiError("a wildcard for %s already exists" % w["zone"])
    return w


def cred_path(w):
    return os.path.join(CONF_DIR, "dns", w["id"] + ".ini")


def read_creds(w):
    vals = {}
    try:
        with open(cred_path(w)) as f:
            for line in f:
                k, sep, v = line.partition("=")
                if sep:
                    vals[k.strip()] = v.strip()
    except OSError:
        pass
    return vals


def build_creds(w, given, old_w=None):
    """Merge submitted credential fields with the stored ones (empty field = keep)."""
    prov = DNS_PROVIDERS[w["provider"]]
    old = read_creds(old_w) if old_w and old_w["provider"] == w["provider"] else {}
    given = given if isinstance(given, dict) else {}
    vals = {}
    for f in prov["fields"]:
        v = str(given.get(f["key"], "") or "").strip() or old.get(f["key"], "") or f.get("default", "")
        if not v:
            raise ApiError("%s: %s is required" % (prov["label"], f["label"]))
        if len(v) > 1000 or any(c in v for c in "\r\n"):
            raise ApiError("%s: invalid value" % f["label"])
        vals[f["key"]] = v
    vals.update(prov.get("extra", {}))
    return vals


def write_creds(w, vals):
    os.makedirs(os.path.dirname(cred_path(w)), mode=0o700, exist_ok=True)
    tmp = cred_path(w) + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("# pve-gateway: certbot %s credentials for %s\n" % (w["provider"], w["zone"]))
        f.writelines("%s = %s\n" % kv for kv in vals.items())
    os.replace(tmp, cred_path(w))


def cert_paths(cfg, name):
    base = os.path.join(cfg.get("letsencrypt_dir", "/etc/letsencrypt/live"), name)
    return os.path.join(base, "fullchain.pem"), os.path.join(base, "privkey.pem")


def cert_info(cfg, name, fresh=False):
    """{"exists": bool, "expires": ts, "days": int, "names": [...]} for a certbot certificate by name (cached 60s)."""
    if not name:
        return {"exists": False}
    hit = CERT_CACHE.get(name)
    if hit and not fresh and time.time() - hit[0] < 60:
        return hit[1]
    rc, out = sh(["openssl", "x509", "-noout", "-enddate", "-ext", "subjectAltName", "-in", cert_paths(cfg, name)[0]])
    if rc != 0 and "-ext" in out:  # OpenSSL older than 1.1.1: no -ext, so no names
        rc, out = sh(["openssl", "x509", "-noout", "-enddate", "-in", cert_paths(cfg, name)[0]])
    info = {"exists": False}
    m = re.search(r"notAfter=(.+)", out or "") if rc == 0 else None
    if m:
        try:
            exp = calendar.timegm(time.strptime(m.group(1).strip().replace("  ", " "), "%b %d %H:%M:%S %Y %Z"))
            info = {"exists": True, "expires": exp, "days": int((exp - time.time()) // 86400)}
        except ValueError:
            info = {"exists": True}
        info["names"] = [n.lower() for n in re.findall(r"DNS:([^,\s]+)", out)]
    CERT_CACHE[name] = (time.time(), info)
    return info


# Cloudflare's proxy ranges (https://www.cloudflare.com/ips/), trusted for CF-Connecting-IP on "behind Cloudflare" domains
CLOUDFLARE_NETS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]
SEC_HEADERS = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "SAMEORIGIN"),
               ("Referrer-Policy", "strict-origin-when-cross-origin")]


def is_cloudflare(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in CLOUDFLARE_NETS)


def client_ip_headers(d):
    """$remote_addr is the visitor (after real_ip, when proxies in front are trusted)."""
    out = ["        proxy_set_header X-Real-IP $remote_addr;"] if d.get("ip_real", True) else \
        ["        proxy_set_header X-Real-IP \"\";"]  # don't pass on a value the client sent
    xff = d.get("ip_xff", "append")
    out.append("        proxy_set_header X-Forwarded-For %s;" % {"append": "$proxy_add_x_forwarded_for",
                                                                 "replace": "$remote_addr", "off": '""'}[xff])
    if d.get("ip_header"):
        out.append("        proxy_set_header %s $remote_addr;" % d["ip_header"])
    return out


def nginx_real_ip(d):
    """real_ip lines for a server block: Cloudflare and / or the domain's trusted proxies."""
    nets = (CLOUDFLARE_NETS if d.get("cloudflare") else []) + d.get("trusted_proxies", [])
    if not nets:
        return []
    header = "CF-Connecting-IP" if d.get("cloudflare") else d.get("trusted_header") or "X-Forwarded-For"
    return ["    set_real_ip_from %s;" % n for n in nets] + ["    real_ip_header %s;" % header] + \
        (["    real_ip_recursive on;"] if d.get("trusted_proxies") else [])


def nginx_proxy_block(d, tls=False):
    up = "%s://%s:%d" % ("https" if d["upstream_https"] else "http", d["ip"], d["port"])
    lines = ["    client_max_body_size %s;" % d["max_body"], "", "    location / {"]
    lines += ["        allow %s;" % c for c in d["source"]] + (["        deny all;"] if d["source"] else [])
    lines += [
        "        proxy_pass %s;" % up,
        "        proxy_http_version 1.1;",
        "        proxy_set_header Host $host;",
    ] + client_ip_headers(d) + [
        "        proxy_set_header X-Forwarded-Proto $scheme;",
        "        proxy_set_header X-Forwarded-Host $host;",
        "        proxy_set_header Upgrade $http_upgrade;",
        "        proxy_set_header Connection $pvegw_connection_upgrade;",
        "        proxy_read_timeout 1h;",
        "        proxy_send_timeout 1h;",
    ]
    if d["upstream_https"]:
        lines += ["        proxy_ssl_server_name on;", "        proxy_ssl_verify off;  # guests usually have self-signed certs"]
    headers = list(SEC_HEADERS) if d.get("headers") else []
    if tls and d.get("hsts"):
        headers.append(("Strict-Transport-Security", "max-age=15552000"))
    for name, value in headers:  # replace the guest's own copy instead of sending the header twice
        lines += ["        proxy_hide_header %s;" % name, '        add_header %s "%s" always;' % (name, value)]
    return lines + ["    }"]


def build_nginx(cfg):
    out = ["# Generated by pve-gateway %s - do not edit, changes are overwritten." % VERSION,
           "# Manage domains in the pve-gateway web UI.", "",
           "map $http_upgrade $pvegw_connection_upgrade {", "    default upgrade;", "    ''      close;", "}"]
    v6 = cfg.get("nginx_ipv6", True)
    h2 = cfg.get("nginx_http2", True)
    new_h2 = nginx_version() >= (1, 25, 1)  # Debian trixie / PVE 9: "listen ... http2" is deprecated
    ssl_listen = "ssl" if new_h2 or not h2 else "ssl http2"
    acme = ["    location ^~ /.well-known/acme-challenge/ {", "        root %s;" % cfg["acme_webroot"],
            "        default_type text/plain;", "    }"]
    extra = explicit_listens(nginx_sites(cfg))  # other sites bound to a specific IP would otherwise win
    NGINX["extra"] = extra
    listen80 = ["    listen 80;"] + (["    listen [::]:80;"] if v6 else []) + \
        ["    listen %s:80;  # another site listens on this address" % a for a, p in extra if p == 80]
    listen443 = ["    listen 443 %s;" % ssl_listen] + (["    listen [::]:443 %s;" % ssl_listen] if v6 else []) + \
        ["    listen %s:443 %s;  # another site listens on this address" % (a, ssl_listen) for a, p in extra if p == 443] + \
        (["    http2 %s;" % ("on" if h2 else "off")] if new_h2 else [])
    if not cfg.get("nginx_server_tokens", False):  # every server block gets it with its listen lines
        listen80, listen443 = listen80 + ["    server_tokens off;"], listen443 + ["    server_tokens off;"]
    for d in cfg["domains"]:
        if not d["enabled"]:
            continue
        cname = domain_cert(cfg, d)[0]
        tls = cert_info(cfg, cname)["exists"]
        crt, key = cert_paths(cfg, cname) if tls else (None, None)
        ssl = ["    ssl_certificate %s;" % crt, "    ssl_certificate_key %s;" % key, "    ssl_protocols TLSv1.2 TLSv1.3;",
               "    ssl_session_cache shared:pvegw_ssl:10m;", "    ssl_session_timeout 1d;"] + \
            ([] if cfg.get("nginx_session_tickets", False) else ["    ssl_session_tickets off;"]) if tls else []
        realip = nginx_real_ip(d)
        redirect_aliases = d.get("alias_redirect") and d["aliases"]
        names = d["domain"] if redirect_aliases else " ".join(_names(d))
        out += ["", "# %s -> %s:%d  (id %s)" % (d["domain"], d["ip"], d["port"], d["id"]),
                "server {"] + listen80 + ["    server_name %s;" % names] + realip + acme
        if tls and d["force_https"]:
            out += ["    location / {", "        return 301 https://$host$request_uri;", "    }"]
        else:
            out += nginx_proxy_block(d)
        out.append("}")
        if tls:
            out += ["server {"] + listen443 + ["    server_name %s;" % names] + ssl + realip + nginx_proxy_block(d, True) + ["}"]
        if redirect_aliases:  # aliases answer with a permanent redirect to the main domain (still in the certificate)
            target = "%s://%s$request_uri" % ("https" if tls else "http", d["domain"])
            names = " ".join(d["aliases"])
            out += ["server {"] + listen80 + ["    server_name %s;" % names] + acme + [
                "    location / {", "        return 301 %s;" % target, "    }", "}"]
            if tls:
                out += ["server {"] + listen443 + ["    server_name %s;" % names] + ssl + [
                    "    return 301 %s;" % target, "}"]
    return "\n".join(out) + "\n"


STREAM_SO = "/usr/lib/nginx/modules/ngx_stream_module.so"
STREAM_MISSING = "nginx stream module is not installed (needed for PROXY protocol) - click Install stream module " \
                 "or run: apt install libnginx-mod-stream"


def stream_module(cfg):
    """How nginx gets its stream module: "static" (built in), "loaded" (another modules-enabled file loads it),
    "available" (the .so is installed but not loaded - our file loads it) or "missing"."""
    rc, out = sh(["nginx", "-V"])
    if rc == 0 and re.search(r"--with-stream(?!=dynamic)(\s|$)", out):
        return "static"
    conf = cfg.get("nginx_stream_conf") or DEFAULTS["nginx_stream_conf"]
    d = os.path.dirname(MOCK.path_for(conf) if MOCK else conf)
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if f != os.path.basename(conf) and "ngx_stream_module" in (_read(os.path.join(d, f)) or ""):
            return "loaded"
    return "available" if os.path.exists(MOCK.path_for(STREAM_SO) if MOCK else STREAM_SO) else "missing"


def stream_install():
    """apt-get install libnginx-mod-stream (Debian ships nginx's stream module as a separate package)."""
    rc, out = run(["apt-get", "install", "-y", "-q", "libnginx-mod-stream"], timeout=600)
    if rc != 0:
        return "apt-get install libnginx-mod-stream failed: %s" % out[-300:]
    log("installed libnginx-mod-stream")
    return None


def build_nginx_stream(cfg, load_module=False):
    """stream {} for PROXY-protocol port rules, or None when there are none (the file is then removed)."""
    rules = proxy_rules(cfg)
    if not rules:
        return None
    out = ["# Generated by pve-gateway %s - do not edit, changes are overwritten." % VERSION,
           "# Port rules with client IP mode \"PROXY protocol\"; manage them in the pve-gateway web UI.", ""]
    if load_module:  # the module is installed, but no modules-enabled file loads it
        out += ["load_module %s;" % STREAM_SO, ""]
    out.append("stream {")
    for r in rules:
        ea, eb = parse_ports(r["ext_port"])
        port = r["int_port"] or ("$server_port" if ea != eb else str(ea))
        out += ["    # %s %s -> %s:%s  (id %s)" % (r["name"] or "-", r["ext_port"], r["ip"], port, r["id"]),
                "    server {", "        listen %s;" % (str(ea) if ea == eb else "%d-%d" % (ea, eb))]
        if r["source"]:
            out += ["        allow %s;" % r["source"], "        deny all;"]
        out += ["        proxy_pass %s:%s;" % (r["ip"], port), "        proxy_protocol on;",
                "        proxy_connect_timeout 10s;", "        proxy_timeout 1h;", "    }"]
    return "\n".join(out + ["}"]) + "\n"


def nginx_stream_path(cfg):
    p = cfg.get("nginx_stream_conf") or DEFAULTS["nginx_stream_conf"]
    return MOCK.path_for(p) if MOCK else p


NGINX_SETTINGS = ("nginx_http2", "nginx_server_tokens", "nginx_session_tickets")

# nginx.org security advisories that hit features pve-gateway's own config uses (others - HTTP/3, mail, mp4, ssi,
# resolver, stream TLS... - aren't enabled by it). (CVE, what, first, last vulnerable, fixed in branches, applies, fix)
NGINX_ADVISORIES = [
    ("CVE-2026-123007", "memory corruption in HTTP/2 flow control (major)", (1, 9, 5), (1, 31, 8), [(1, 31, 9), (1, 30, 7)],
     "http2", "update nginx, or turn HTTP/2 off in Settings > Domains (nginx)"),
    ("CVE-2026-123633", "use-after-free in HTTP/2", (1, 19, 7), (1, 31, 8), [(1, 31, 9), (1, 30, 7)],
     "http2", "update nginx, or turn HTTP/2 off in Settings > Domains (nginx)"),
    ("CVE-2026-118899", "infinite loop reading a request body over TLS 1.3 (major)", (1, 13, 0), (1, 31, 8),
     [(1, 31, 9), (1, 30, 7)], "tls", "update nginx (no configuration workaround)"),
    ("CVE-2026-97629", "session forgery with TLS session tickets", (1, 23, 2), (1, 31, 6), [(1, 31, 7), (1, 30, 6)],
     "tickets", "update nginx, or turn TLS session tickets off in Settings > Domains (nginx)"),
    ("CVE-2026-1642", "SSL upstream injection", (1, 3, 0), (1, 29, 4), [(1, 29, 5), (1, 28, 2)],
     "upstream_tls", "update nginx (affects domains with an HTTPS upstream)"),
]
NGINX_PKG_RE = re.compile(r"^(nginx(?:-[\w]+)?|libnginx-mod-[\w.-]+)/")


def nginx_vulnerable(ver, first, last, fixed):
    """Upstream version check: in the vulnerable range and not on a patched release of a stable branch."""
    return first <= ver <= last and not any(ver[:2] == f[:2] and ver >= f for f in fixed)


def nginx_security_checks(cfg):
    """[(name, status, detail)]: pending nginx package updates and nginx.org advisories for the features in use."""
    res = []
    rc, out = sh(["apt", "list", "--upgradable"], timeout=20)
    if rc == 0:
        pkgs = sorted({m.group(1) for m in (NGINX_PKG_RE.match(l) for l in out.splitlines()) if m})
        res.append(("nginx security updates", "warn" if pkgs else "ok",
                    "updates available for %s - run: apt update && apt install --only-upgrade %s"
                    % (", ".join(pkgs), " ".join(pkgs)) if pkgs else "none pending (as of the last apt update)"))
    ver = nginx_version()
    if ver == (0, 0, 0):
        return res
    rc, pkg = sh(["dpkg-query", "-W", "-f=${Version}", "nginx"])
    pkg = pkg.strip() if rc == 0 else ""
    # nginx.org packages ("1.30.0-1~bookworm") follow the upstream fixes; distro builds ("1.22.1-9+deb12u3")
    # backport them without changing the version, so for those the advisories are only a hint
    upstream = bool(re.match(r"^\d+\.\d+\.\d+-\d+~", pkg))
    tls = [d for d in cfg["domains"] if d["enabled"] and d["tls"] != "none"]
    used = {"http2": bool(tls) and cfg.get("nginx_http2", True), "tls": bool(tls),
            "tickets": bool(tls) and cfg.get("nginx_session_tickets", False),
            "upstream_tls": any(d["enabled"] and d["upstream_https"] for d in cfg["domains"])}
    hits = [a for a in NGINX_ADVISORIES if used[a[5]] and nginx_vulnerable(ver, a[2], a[3], a[4])]
    v = "%d.%d.%d" % ver
    if not hits:
        res.append(("nginx advisories", "ok", "nginx %s: no known nginx.org advisory for the features pve-gateway uses" % v))
    for cve, what, first, last, fixed, _, fix in hits:
        res.append(("nginx %s" % cve, "warn", "%s - nginx %s is in the affected range; %s" % (what, v, fix)) if upstream else
                   ("nginx %s" % cve, "info", "%s - nginx %s is in the affected range; %s (your distribution may have "
                    "backported the fix: package %s - see nginx security updates)" % (what, v, fix, pkg or "unknown")))
    return res


def nginx_installed():
    return sh(["nginx", "-v"])[0] == 0


def nginx_version():
    m = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", sh(["nginx", "-v"])[1])
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def nginx_conf_path(cfg):
    return MOCK.path_for(cfg["nginx_conf"]) if MOCK else cfg["nginx_conf"]


def _write_file(path, text):
    """Atomic write; text None removes the file."""
    if text is None:
        if os.path.exists(path):
            os.remove(path)
        return
    atomic_write(path, text, 0o644)


def apply_nginx(cfg=None):
    """Write the nginx config (domains + PROXY-protocol port rules), validate with `nginx -t` (rolling back on
    failure), reload. Returns error or None."""
    with LOCK:
        cfg = cfg or STATE["cfg"]
        path, spath = nginx_conf_path(cfg), nginx_stream_path(cfg)
        active = [d for d in cfg["domains"] if d["enabled"]]
        streams = proxy_rules(cfg)
        if not active and not streams and not os.path.exists(path) and not os.path.exists(spath):
            return None  # domains / PROXY rules never used: don't require nginx
        if not nginx_installed():
            if not active and not streams:
                return None
            NGINX["last_error"] = "nginx is not installed - run: apt install nginx" + (
                " certbot" if any(d["tls"] != "none" for d in active) else "")
            return NGINX["last_error"]
        module = stream_module(cfg) if streams else None
        if module == "missing":
            NGINX["last_error"] = STREAM_MISSING
            return NGINX["last_error"]
        files = [(path, build_nginx(cfg)), (spath, build_nginx_stream(cfg, module == "available"))]
        if DRY_RUN:
            for p, text in files:
                log("[dry-run] would %s %s%s" % ("remove" if text is None else "write", p,
                                                ":\n" + text.rstrip() if text else ""))
            return None
        old = {}
        for p, _ in files:
            try:
                with open(p) as f:
                    old[p] = f.read()
            except OSError:
                old[p] = None

        def restore():
            for p, _ in files:
                try:
                    _write_file(p, old[p])
                except OSError as e:
                    log("cannot restore %s: %s" % (p, e), "error")
        try:
            os.makedirs(os.path.join(MOCK.path_for(cfg["acme_webroot"]) if MOCK else cfg["acme_webroot"],
                                     ".well-known", "acme-challenge"), exist_ok=True)
            for p, text in files:
                _write_file(p, text)
        except OSError as e:
            restore()
            NGINX["last_error"] = "cannot write %s: %s" % (e.filename or path, e.strerror or e)
            log(NGINX["last_error"], "error")
            return NGINX["last_error"]
        rc, out = run(["nginx", "-t"])
        if rc != 0:
            restore()
            hint = " - " + STREAM_MISSING if 'unknown directive "stream"' in out else ""
            NGINX["last_error"] = "nginx config test failed (previous config restored): " + out + hint
            log(NGINX["last_error"], "error")
            return NGINX["last_error"]
        rc, out = run(["systemctl", "reload-or-restart", "nginx"])
        if rc != 0:
            NGINX["last_error"] = "nginx reload failed: " + out
            log(NGINX["last_error"], "error")
            return NGINX["last_error"]
        NGINX["last_apply"], NGINX["last_error"] = time.time(), None
        log("nginx: applied %d domain(s)%s" % (len(active), ", %d PROXY protocol port rule(s)" % len(streams)
                                                if streams else ""))
        return None


LE_LOG = "/var/log/letsencrypt/letsencrypt.log"
LE_LOG_KEEP = re.compile(r'Domain:|Type:|Detail:|"detail"|"type": "urn:|urn:ietf:params:acme:error|Error|error:|Attempting|'
                         r'Requesting|Performing the following challenges|http-01|dns-01|Waiting \d+ seconds|'
                         r'Cleaning up|Exiting abnormally|AuthorizationError|Some challenges have failed')
LE_LOG_DROP = re.compile(r'mailto:|"payload"|"protected"|"signature"|BEGIN|Bearer|_token|secret', re.I)


def le_log_lines(limit=80):
    """Relevant, privacy-safe lines from the latest certbot run (letsencrypt.log is rotated per run)."""
    text = _read(MOCK.path_for(LE_LOG) if MOCK else LE_LOG) or ""
    lines = [l.rstrip() for l in text.splitlines() if LE_LOG_KEEP.search(l) and not LE_LOG_DROP.search(l)]
    return lines[-limit:]


def le_failure_reason(out):
    """Why certbot failed: its own Domain/Type/Detail lines, else the ACME error details from letsencrypt.log."""
    lines = [l.strip() for l in out.splitlines() if re.match(r"\s*(Domain|Type|Detail):", l)]
    if not lines:
        text = _read(MOCK.path_for(LE_LOG) if MOCK else LE_LOG) or ""
        details = re.findall(r'"detail":\s*"((?:[^"\\]|\\.)*)"', text)
        kinds = re.findall(r'"type":\s*"urn:ietf:params:acme:error:(\w+)"', text)
        lines = ["Detail: " + d.encode().decode("unicode_escape") for d in dict.fromkeys(details)][-3:]
        if kinds:
            lines.insert(0, "Type: " + kinds[-1])
    if not lines:
        lines = [l.strip() for l in out.splitlines() if re.search(r"error|problem|Unable|Invalid|failed", l, re.I)][:4]
    return "\n".join(lines[:6]) or out[-500:]


def run_certbot(key, cert_name, names, auth, plugin=None, package=None, preflight=False):
    """certbot certonly in the background; progress in CERT_JOBS[key]. auth = authenticator arguments."""
    if CERT_JOBS.get(key, {}).get("state") == "pending":
        return
    CERT_JOBS[key] = {"state": "pending", "msg": "requesting certificate for %s ..." % ", ".join(names), "t": time.time()}

    def fail(msg):
        CERT_JOBS[key] = {"state": "error", "msg": msg, "t": time.time()}
        log("certbot failed for %s: %s" % (cert_name, msg), "error")

    def job():
        cfg = STATE["cfg"]
        if sh(["certbot", "--version"])[0] != 0:
            return fail("certbot is not installed - run: apt install certbot")
        if plugin and not re.search(r"\* %s\b" % re.escape(plugin), sh(["certbot", "plugins"], timeout=60)[1]):
            return fail("certbot plugin %s is missing - run: apt install %s" % (plugin, package))
        if preflight:  # don't spend Let's Encrypt's failure limit (5/hour) on a request that can't succeed
            err = apply_nginx()  # picks up other sites installed since the last save
            if err:
                return fail(err)
            if owns_web_ports(cfg):
                apply_rules(cfg)  # make sure 80/443 are kept on this host before Let's Encrypt connects
            # the local fetch can't see rules that only match traffic from outside (e.g. DNAT -i vmbr0)
            problems = [d for n, st, d in port_checks(cfg) if st == "fail" and "forwarded away" in n]
            problems += acme_preflight(cfg, names)
            if problems:
                return fail("not asking Let's Encrypt, its check would fail: " + "; ".join(problems[:3]) +
                            other_sites_hint(cfg, names))
            log("certbot: local challenge check ok for %s via %s:80" % (", ".join(names), check_ips()[0]))
        cmd = ["certbot", "certonly"] + auth + [
            "--non-interactive", "--agree-tos", "--keep-until-expiring", "--expand",
            "--cert-name", cert_name, "--deploy-hook", "systemctl reload nginx"]
        cmd += ["-m", cfg["acme_email"]] if cfg.get("acme_email") else ["--register-unsafely-without-email"]
        for n in names:
            cmd += ["-d", n]
        log("certbot: requesting %s for %s" % (cert_name, ", ".join(names)))
        rc, out = run(cmd, timeout=900)
        if rc != 0:
            reason = le_failure_reason(out)
            if preflight and re.search(r"connection|Timeout|firewall|refused", reason, re.I):
                found = [d for n, st, d in port_checks(cfg) if st in ("fail", "warn")]
                reason += ("\n" + "\n".join(found) if found else
                           "\n(the same check worked from this host, so something between the internet and this host "
                           "blocks Let's Encrypt: your hosting provider's firewall or a router)")
            return fail(reason)
        cert_info(cfg, cert_name, fresh=True)
        err = apply_nginx()
        msg = "certificate is valid, not due for renewal yet" if "no action taken" in out else "certificate installed"
        CERT_JOBS[key] = {"state": "error" if err else "ok", "msg": err or msg, "t": time.time()}
        log("certbot: %s - %s" % (cert_name, CERT_JOBS[key]["msg"]))

    threading.Thread(target=job, daemon=True).start()


def cert_needed(cfg, d, old=None):
    """Should saving domain d (previously old) request a certificate? Only when something the certificate depends
    on changed (new domain, names, HTTPS type, switched on) and the current one doesn't already cover it - so editing
    the upstream port, the group etc. never re-runs certbot, and a failed request isn't retried on every edit
    (that would use up Let's Encrypt's limit of 5 failures per hour; the Cert button retries on purpose)."""
    if not d["enabled"] or d["tls"] == "none":
        return False
    if old and old["enabled"] and old["tls"] == d["tls"] and _names(old) == _names(d):
        return False
    if d["tls"] == "wildcard":
        w = wildcard_for(cfg, d)
        return bool(w) and not cert_info(cfg, wc_cert_name(w))["exists"]
    ci = cert_info(cfg, domain_cert(cfg, d)[0] or d["domain"], fresh=True)
    if not ci["exists"] or ci.get("days", 99) < 30:
        return True
    have = ci.get("names")
    return have is not None and not set(n.lower() for n in _names(d)) <= set(have)


def issue_cert(did, force=False):
    """Get the certificate a domain needs: per-domain HTTP-01, or its wildcard (only if missing unless force)."""
    cfg = STATE["cfg"]
    d = next((x for x in cfg["domains"] if x["id"] == did), None)
    if not d or not d["enabled"]:
        return
    if d["tls"] == "wildcard":
        w = wildcard_for(cfg, d)
        if w and (force or not cert_info(cfg, wc_cert_name(w))["exists"]):
            issue_wildcard(w["id"])
    elif d["tls"] == "letsencrypt":
        run_certbot(did, d["domain"], _names(d), ["--webroot", "-w", cfg["acme_webroot"]], preflight=True)


def issue_wildcard(wid):
    cfg = STATE["cfg"]
    w = next((x for x in cfg["wildcards"] if x["id"] == wid), None)
    if not w or not w["enabled"]:
        return
    prov, p = w["provider"], DNS_PROVIDERS[w["provider"]]
    auth = ["--authenticator", "dns-" + prov, "--dns-%s-credentials" % prov, cred_path(w)]
    if w["propagation"]:
        auth += ["--dns-%s-propagation-seconds" % prov, str(w["propagation"])]
    run_certbot(wid, wc_cert_name(w), [w["zone"], "*." + w["zone"]], auth, plugin="dns-" + prov, package=p["package"])


def wildcard_status(cfg):
    return {w["id"]: {"cert": cert_info(cfg, wc_cert_name(w)), "job": CERT_JOBS.get(w["id"]),
                      "has_credentials": os.path.exists(cred_path(w)),
                      "used_by": [d["domain"] for d in cfg["domains"] if d["tls"] == "wildcard"
                                  and (wildcard_for(cfg, d) or {}).get("id") == w["id"]]}
            for w in cfg.get("wildcards", [])}


def domain_status(cfg):
    res = {}
    for d in cfg["domains"]:
        name, key = domain_cert(cfg, d)
        st = {"job": CERT_JOBS.get(key) if key else None, "cert": cert_info(cfg, name) if name else None}
        if d["tls"] == "wildcard":
            w = wildcard_for(cfg, d)
            st["wildcard"] = "*." + w["zone"] if w else None
        res[d["id"]] = st
    return res


def resolve(name):
    if MOCK:
        return MOCK.resolve(name)
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except socket.gaierror:
        return []


def check_ips():
    """Addresses to test domains through, like visitors do: public IPv4s, else the WAN address, else loopback.
    nginx picks server blocks per address, so 127.0.0.1 can hide another site bound to the public IP."""
    nets = host_networks()
    return [n["ip"] for n in nets if n["public"]] or [n["ip"] for n in nets if n["wan"]] or ["127.0.0.1"]


def http_get(ip, port, host, path="/", tls=False, timeout=8):
    """GET path from ip:port with Host/SNI = host. Returns (status, {header: value}, body bytes)."""
    if MOCK:
        return MOCK.http_get(ip, port, host, path, tls)
    import http.client
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        if tls:
            sock = socket.create_connection((ip, port), timeout)
            conn.sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=host)
        conn.request("GET", path, headers={"Host": host, "User-Agent": "pve-gateway-check"})
        r = conn.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read(4096)
    except (OSError, http.client.HTTPException) as e:
        return 0, {}, str(e).encode()


def describe_response(status, headers, body):
    if not status:
        return body.decode("utf-8", "replace")[:200]
    loc = headers.get("location")
    return "%d%s%s" % (status, " -> " + loc if loc else "", " (%s)" % headers["server"] if headers.get("server") else "")


def http_check(host, tls):
    """Request / for host through nginx the way visitors reach it. Returns (status, text)."""
    ip = check_ips()[0]
    status, headers, body = http_get(ip, 443 if tls else 80, host, "/", tls)
    if not status:
        return 0, describe_response(status, headers, body)
    text = "%d via %s" % (status, ip)
    return status, text + (" -> " + headers["location"] if headers.get("location") else "")


def acme_preflight(cfg, names):
    """Do what Let's Encrypt's HTTP-01 check does, from this host: serve a token from the ACME webroot and fetch it
    for every name through the visitor-facing address. Returns a list of problems (empty = certbot can succeed)."""
    webroot = MOCK.path_for(cfg["acme_webroot"]) if MOCK else cfg["acme_webroot"]
    d = os.path.join(webroot, ".well-known", "acme-challenge")
    token, body = "pvegw-" + secrets.token_urlsafe(18), secrets.token_hex(16)
    try:
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, token), "w") as f:
            f.write(body)
        os.chmod(os.path.join(d, token), 0o644)
    except OSError as e:
        return ["cannot write the challenge file in %s: %s" % (d, e)]
    problems = []
    try:
        for n in names:
            for ip in check_ips():
                st, hdr, got = http_get(ip, 80, n, "/.well-known/acme-challenge/" + token)
                if st != 200 or got.strip() != body.encode():
                    problems.append("%s via %s:80 answered %s instead of the challenge" % (n, ip, describe_response(st, hdr, got)))
    finally:
        try:
            os.remove(os.path.join(d, token))
        except OSError:
            pass
    return problems


def _ports_in(spec):
    """Ports matched by an iptables --dport/--dports value ("80", "80,443", "79:81")."""
    res = set()
    for part in spec.split(","):
        a, _, b = part.partition(":")
        if a.isdigit():
            res.update(range(int(a), int(b or a) + 1) if (b or a).isdigit() else [int(a)])
    return res


def _pvefw_allows(port):
    """Does the Proxmox firewall config (datacenter or this node) accept incoming TCP `port`? None if unreadable."""
    files = ["/etc/pve/firewall/cluster.fw", "/etc/pve/nodes/%s/host.fw" % socket.gethostname().split(".")[0]]
    texts = [_read(MOCK.path_for(f) if MOCK else f) for f in files]
    if not any(texts):
        return None
    macro = {80: "HTTP", 443: "HTTPS"}.get(port)
    if any(re.search(r"^policy_in:\s*ACCEPT", t or "", re.M) for t in texts):
        return True
    groups = False
    for text in texts:
        rules = (text or "").split("[RULES]", 1)[1] if "[RULES]" in (text or "") else ""
        for line in rules.splitlines():
            line = line.strip()
            if line.startswith("[") and line != "[RULES]":
                break
            if line.startswith("GROUP "):
                groups = True
            if not line.startswith("IN "):  # "|IN ..." = disabled rule
                continue
            if macro and re.match(r"^IN %s\(ACCEPT\)" % macro, line):
                return True
            m = re.search(r"-dport (\S+)", line)
            if re.match(r"^IN ACCEPT\b", line) and "-p tcp" in line and m and port in _ports_in(m.group(1)) and "-source" not in line:
                return True
    return None if groups else False  # security groups: can't tell without resolving them


def port_checks(cfg, ports=(80, 443)):
    """What stands between the internet and nginx on 80/443: listener, iptables/fail2ban rejects, Proxmox firewall.
    Returns [(name, status, detail)]."""
    res = []
    tls_needed = any(d["enabled"] and d["tls"] != "none" for d in cfg["domains"])
    rc, out = sh(["ss", "-Hltnp"])
    for port in ports:
        lines = [l for l in out.splitlines() if re.search(r":%d\s" % port, l)] if rc == 0 else []
        procs = sorted({m for l in lines for m in re.findall(r'\(\("([^"]+)"', l)})
        if not lines:
            if port == 80 or tls_needed:
                res.append(("port %d listener" % port, "fail" if port == 80 else "warn",
                            "nothing listens on port %d - is nginx running? (systemctl status nginx)" % port))
            else:
                res.append(("port %d listener" % port, "info", "not used yet - nginx listens on 443 once a domain has a certificate"))
        elif any(p != "nginx" for p in procs):
            res.append(("port %d listener" % port, "fail", "%s listens on port %d, not (only) nginx - stop it or move it" % (", ".join(procs), port)))
        else:
            res.append(("port %d listener" % port, "ok", "nginx"))
    rc, rules = sh(["iptables-save", "-t", "filter"])
    rules = rules.splitlines() if rc == 0 else []
    for port in ports:
        blocking = []
        for l in rules:
            m = re.search(r"--dports? (\S+)", l)
            if not l.startswith("-A ") or not m or port not in _ports_in(m.group(1)) or "-p udp" in l:
                continue
            if re.search(r"-j (DROP|REJECT)\b", l) and " -s " not in l:
                blocking.append(l)
        if blocking:
            res.append(("firewall port %d" % port, "fail", "an iptables rule drops/rejects port %d for everyone: %s" % (port, blocking[0][:160])))
    jails = {}
    for l in rules:
        jm = re.match(r"^-A (INPUT|PVEFW-INPUT) .*--dports? (\S+).* -j (f2b-\S+)", l)
        if jm and set(ports) & _ports_in(jm.group(2)):
            jails[jm.group(3)] = sum(1 for x in rules if x.startswith("-A %s -s " % jm.group(3)) and re.search(r"-j (REJECT|DROP)", x))
    for jail, banned in sorted(jails.items()):
        if banned:
            res.append(("fail2ban %s" % jail[4:], "warn", "%d address(es) banned on ports 80/443 - Let's Encrypt's validation servers "
                        "get 'Connection refused' if they are among them (they are banned after failed challenges = 404s). "
                        "Unban: fail2ban-client unban --all, and exclude /.well-known/acme-challenge/ from that jail" % banned))
    # 80/443 must reach nginx on this host; a DNAT from another tool sends them to a guest instead
    rc, nat = sh(["iptables-save", "-t", "nat"])
    for l in nat.splitlines() if rc == 0 else []:
        m = re.search(r"--dports? (\S+)", l)
        to = re.search(r"--to-destination (\S+)", l)
        if l.startswith("-A ") and "-j DNAT" in l and m and set(ports) & _ports_in(m.group(1)) and "-p udp" not in l \
                and not l.split()[1].startswith("PVEGW_"):
            which = "/".join(str(p) for p in sorted(set(ports) & _ports_in(m.group(1))))
            guarded = owns_web_ports(cfg) and l.split()[1] == "PREROUTING" and \
                hook_position("nat", "PREROUTING", CH_PRE) == 1 and "gw:domains" in nat
            if guarded:
                res.append(("port %s kept on this host" % which, "info", "a rule from another tool would forward it to %s, "
                            "but pve-gateway's rule runs first and keeps it for nginx here; remove the old rule when you "
                            "can: iptables -t nat -D %s" % (to.group(1) if to else "another address", l[3:])))
            else:
                res.append(("port %s forwarded away" % which, "fail",
                            "an iptables rule outside pve-gateway forwards it to %s, so requests never reach nginx on this host "
                            "(%s) - remove it: iptables -t nat -D %s" % (to.group(1) if to else "another address", l[:140], l[3:])))
    rc, nft = sh(["nft", "list", "ruleset"])
    if rc == 0:
        table = ""
        for l in nft.splitlines():
            t = re.match(r"^table (\S+) (\S+)", l)
            if t:
                table = "%s %s" % t.groups()
            m = re.search(r"tcp dport (\{[^}]*\}|\d+).*\bdnat\b.*?to (\S+)", l)
            if m and "pvegw" not in table.lower() and set(ports) & _ports_in(m.group(1).strip("{} ").replace(" ", "")):
                res.append(("port 80/443 forwarded away (nftables)", "fail", "nftables table %s forwards it to %s, so requests "
                            "never reach nginx on this host: %s" % (table, m.group(2), l.strip()[:140])))
    rc, st = sh(["pve-firewall", "status"])
    if rc == 0 and "enabled" in st:
        for port in ports:
            if port == 443 and not tls_needed:
                continue
            allowed = _pvefw_allows(port)
            if allowed is False:
                res.append(("Proxmox firewall port %d" % port, "fail", "the Proxmox firewall is on and has no rule accepting port %d - "
                            "add Datacenter > Firewall > Add: direction in, action ACCEPT, macro %s"
                            % (port, {80: "HTTP", 443: "HTTPS"}[port])))
            elif allowed:
                res.append(("Proxmox firewall port %d" % port, "ok", "accepted"))
            else:
                res.append(("Proxmox firewall port %d" % port, "info", "firewall is on; can't verify port %d (security groups "
                            "or unreadable config) - make sure HTTP/HTTPS are accepted" % port))
    return res


def nginx_sites(cfg):
    """Other nginx server blocks (from `nginx -T`, excluding ours): [{"file", "listen", "names", "default"}] and
    whether nginx loads our file at all. None if nginx -T fails."""
    rc, out = sh(["nginx", "-T"], timeout=20)
    if rc != 0:
        return None
    parts = re.split(r"^# configuration file (.+?):\s*$", out, flags=re.M)
    loaded, stream, sites = False, False, []
    for name, text in zip(parts[1::2], parts[2::2]):
        if name.strip() == cfg["nginx_conf"]:
            loaded = True
            continue
        if name.strip() == cfg.get("nginx_stream_conf"):
            stream = True
            continue
        text = re.sub(r"#[^\n]*", "", text)
        for m in re.finditer(r"(?<![\w-])server\s*\{", text):
            depth, i = 1, m.end()
            while i < len(text) and depth:
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            body = text[m.end():i - 1]
            top = re.sub(r"\{[^{}]*\}", "", body)
            while re.search(r"\{[^{}]*\}", top):
                top = re.sub(r"\{[^{}]*\}", "", top)
            listens = [x.strip() for x in re.findall(r"(?:^|;|\n)\s*listen\s+([^;]+);", top)]
            names = " ".join(re.findall(r"(?:^|;|\n)\s*server_name\s+([^;]+);", top)).split()
            sites.append({"file": name.strip(), "listen": listens, "names": names,
                          "default": any("default_server" in x for x in listens)})
    return {"loaded": loaded, "stream_loaded": stream, "sites": sites}


def explicit_listens(sites):
    """'ip:port' (80/443) that other sites bind to explicitly. nginx only considers servers listening on exactly that
    address for such connections, so our blocks must listen there too or they never see those requests."""
    res = set()
    for site in (sites or {}).get("sites", []):
        for l in site["listen"]:
            addr = l.split()[0]
            m = re.match(r"^(\[[0-9a-fA-F:]+\]|\d+\.\d+\.\d+\.\d+):(80|443)$", addr)
            if m and m.group(1) not in ("0.0.0.0", "[::]"):
                res.add((m.group(1), int(m.group(2))))
    return sorted(res)


def other_sites_hint(cfg, names):
    """Which other nginx sites could be answering instead of ours (for error messages)."""
    sites = nginx_sites(cfg)
    conflicts = name_conflicts(sites, names)
    if conflicts:
        return " - other nginx sites also define %s: %s; remove the name there" % (
            ", ".join(sorted(conflicts)), ", ".join(sorted({f for fs in conflicts.values() for f in fs})))
    on80 = sorted({x["file"] for x in (sites or {}).get("sites", []) if any(re.match(r"^(\S*:)?80\b", l) for l in x["listen"])})
    if on80:
        return " - other nginx sites on port 80: %s (one of them answers instead of pve-gateway)" % ", ".join(on80)
    if sites is not None and not sites["loaded"]:
        return " - nginx does not load %s at all (nginx.conf needs include /etc/nginx/conf.d/*.conf)" % cfg["nginx_conf"]
    return " - check port 80 isn't blocked or forwarded elsewhere"


def name_conflicts(sites, names):
    """{name: [file, ...]} for our names that another server block also claims."""
    res = {}
    for site in (sites or {}).get("sites", []):
        for n in names:
            if any(x == n or (x.startswith("*.") and n.endswith(x[1:])) or (x.startswith(".") and (n == x[1:] or n.endswith(x)))
                   for x in site["names"]):
                res.setdefault(n, []).append(site["file"])
    return res


def name_covered(names, host):
    """Does a certificate with these DNS names cover host? (wildcards: one label)"""
    return any(n == host or (n.startswith("*.") and host.endswith(n[1:]) and "." not in host[:-len(n) + 1])
               for n in names)


def served_cert(host, v6=False):
    """The certificate nginx actually serves for host: {"names", "days", "fingerprint"} or {"error"}."""
    rc, out = run(["openssl", "s_client", "-connect", "[::1]:443" if v6 else "127.0.0.1:443", "-servername", host],
                  data="", check_only=True, timeout=10)
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out or "", re.S)
    if not m:
        lines = [x for x in (out or "").strip().splitlines() if x.strip()]
        return {"error": (lines[-1] if lines else "no certificate served")[:200]}
    rc, info = run(["openssl", "x509", "-noout", "-enddate", "-fingerprint", "-sha256", "-ext", "subjectAltName"],
                   data=m.group(0) + "\n", check_only=True, timeout=10)
    res = {"names": re.findall(r"DNS:([^,\s]+)", info or "")}
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", info or "")
    res["fingerprint"] = fp.group(1) if fp else ""
    end = re.search(r"notAfter=(.+)", info or "")
    if end:
        try:
            exp = calendar.timegm(time.strptime(end.group(1).strip().replace("  ", " "), "%b %d %H:%M:%S %Y %Z"))
            res["days"] = int((exp - time.time()) // 86400)
        except ValueError:
            pass
    return res


def check_served(cfg, d, add):
    """Health of the certificate nginx serves for every name of the domain, on IPv4 and IPv6."""
    v4 = served_cert(d["domain"])
    if v4.get("error"):
        add("served certificate", "fail", "nginx doesn't serve HTTPS for %s: %s" % (d["domain"], v4["error"]))
        return
    missing = [n for n in _names(d) if not name_covered(v4["names"], n)]
    days = v4.get("days")
    if missing:
        add("served certificate", "fail", "the certificate nginx serves (%s) doesn't cover %s - browsers will warn"
            % (", ".join(v4["names"][:4]) or "no names", ", ".join(missing)))
    else:
        add("served certificate", _st(days is None or days >= 14, warn=True), "covers %s%s" % (
            ", ".join(_names(d)), "" if days is None else ", expires in %d days" % days))
    if cfg.get("nginx_ipv6", True):
        v6 = served_cert(d["domain"], v6=True)
        if v6.get("error"):
            add("served certificate (IPv6)", "warn", "IPv6 listener: %s" % v6["error"])
        elif v6.get("fingerprint") != v4.get("fingerprint"):
            add("served certificate (IPv6)", "warn", "IPv4 and IPv6 serve different certificates - check other nginx "
                "sites listening on [::]:443 for the same name")
        else:
            add("served certificate (IPv6)", "ok", "same certificate as IPv4")


def check_dns(d, n, add):
    public4 = [x["ip"] for x in host_networks() if x["public"]]
    public6 = host_ipv6()
    ips = resolve(n)
    v4 = [i for i in ips if ":" not in i]
    v6 = [i for i in ips if ":" in i]
    cf = [i for i in ips if is_cloudflare(i)]
    if not ips:
        return add("DNS %s" % n, "fail", "does not resolve - create an A record pointing to %s"
                   % (" / ".join(public4) if public4 else "your public IP"))
    if cf:
        if d.get("cloudflare"):
            return add("DNS %s" % n, "ok", "proxied by Cloudflare (%s) - Cloudflare's origin record must point to %s"
                       % (", ".join(cf[:2]), " / ".join(public4) or "this host"))
        return add("DNS %s" % n, "warn", "resolves to Cloudflare (%s, orange cloud): enable 'Behind Cloudflare' for "
                   "real visitor IPs, or set the record to DNS only" % ", ".join(cf[:2]))
    if not v4:
        add("DNS %s" % n, "warn", "only AAAA records (%s) - add an A record for IPv4 visitors" % ", ".join(v6))
    elif not public4:
        add("DNS %s" % n, "ok", "resolves to %s - this host has no public IPv4, so that must be your router "
            "forwarding ports 80/443 here" % ", ".join(v4))
    elif set(v4) & set(public4):
        add("DNS %s" % n, "ok", "resolves to %s (this host)" % ", ".join(v4))
    else:
        add("DNS %s" % n, "warn", "resolves to %s, but this host's public IP is %s - fix the A record, unless "
            "a router or proxy in front forwards 80/443 here" % (", ".join(v4), ", ".join(public4)))
    if v6 and not set(v6) & set(public6):
        add("AAAA %s" % n, "warn", "AAAA record %s %s - IPv6 visitors will fail: fix or delete the AAAA record" % (
            ", ".join(v6), "but this host's IPv6 is " + ", ".join(public6) if public6 else "but this host has no public IPv6"))
    elif v6:
        add("AAAA %s" % n, "ok", "resolves to %s (this host)" % ", ".join(v6))


def test_domain(d):
    cfg = STATE["cfg"]
    steps = []

    def add(name, status, detail=""):
        steps.append({"name": name, "status": status, "detail": detail})

    add("domain enabled", _st(d["enabled"]))
    for n in _names(d):
        check_dns(d, n, add)
    rc, out = sh(["systemctl", "is-active", "nginx"])
    add("nginx running", _st(out.strip() == "active"), out.strip() if out else "")
    for name, status, detail in port_checks(cfg):
        if status != "ok" or name.startswith("port 80"):
            add(name, status, detail)
    sites = nginx_sites(cfg)
    if sites is not None and not sites["loaded"]:
        add("nginx loads pve-gateway", "fail", "%s is not included by nginx.conf - nginx ignores all domains; make sure "
            "nginx.conf has: include /etc/nginx/conf.d/*.conf;" % cfg["nginx_conf"])
    for n, files in sorted(name_conflicts(sites, _names(d)).items()):
        add("other site claims %s" % n, "warn", "also defined in %s - nginx uses whichever it loads first; remove the "
            "name there" % ", ".join(sorted(set(files))))
    try:
        with open(nginx_conf_path(cfg)) as f:
            main = d["domain"] if d.get("alias_redirect") and d["aliases"] else " ".join(_names(d))
            present = ("server_name %s;" % main) in f.read()
    except OSError:
        present = False
    add("in nginx config", _st(present or not d["enabled"]), cfg["nginx_conf"])
    sent = [h for h, on in (("X-Real-IP", d.get("ip_real", True)), ("X-Forwarded-For", d.get("ip_xff", "append") != "off"),
                            (d.get("ip_header"), bool(d.get("ip_header")))) if on]
    detail = ("sent to the guest as %s" % ", ".join(sent)) if sent else "not sent to the guest"
    if d.get("ip_xff") == "replace":
        detail += " (X-Forwarded-For holds only the client IP)"
    if d.get("trusted_proxies"):
        detail += "; taken from %s when the request comes from %s" % (d["trusted_header"], ", ".join(d["trusted_proxies"]))
    add("client IP", "info", detail)
    if d["enabled"] and out.strip() == "active":
        problems = acme_preflight(cfg, _names(d))
        add("reachable like Let's Encrypt", _st(not problems), "; ".join(problems) + other_sites_hint(cfg, _names(d)) if problems else
            "challenge file served for %s via %s:80" % (", ".join(_names(d)), check_ips()[0]))
    res, ms = tcp_probe(d["ip"], d["port"])
    add("upstream %s:%d" % (d["ip"], d["port"]), _st(res == "ok"),
        "connected in %dms" % ms if res == "ok" else res + (" - nothing listens on that port" if res == "refused" else ""))
    cname, key = domain_cert(cfg, d)
    tls = cert_info(cfg, cname)["exists"]
    if d["tls"] == "wildcard" and not cname:
        add("certificate", "fail", "no enabled wildcard certificate covers " + ", ".join(_names(d)))
    elif cname:
        ci, job = cert_info(cfg, cname, fresh=True), CERT_JOBS.get(key)
        what = "wildcard *.%s" % cname[len("wildcard."):] if d["tls"] == "wildcard" else "certificate"
        if ci["exists"]:
            days = ci.get("days", 0)
            add("certificate", "ok" if days >= 14 else "warn", "%s expires in %d days (certbot renews automatically)" % (what, days))
        else:
            add("certificate", "warn" if job and job["state"] == "pending" else "fail",
                job["msg"] if job else "not issued yet - click Cert")
    if tls:
        check_served(cfg, d, add)
    for proto_tls in ([False, True] if tls else [False]):
        status, text = http_check(d["domain"], proto_tls)
        name = "request via nginx (%s)" % ("https" if proto_tls else "http")
        if status in (502, 504):
            add(name, "fail", text + " - nginx can't reach the upstream")
        elif status == 0:
            add(name, "fail", text)
        else:
            add(name, "ok" if status < 500 else "warn", text)
    if d.get("alias_redirect"):
        for a in d["aliases"]:
            status, text = http_check(a, tls)
            add("alias %s" % a, _st(status in (301, 308)), text + ("" if status in (301, 308) else " - expected a 301 to " + d["domain"]))
    if d["tls"] == "none":
        add("TLS", "info", "HTTP only - pick Let's Encrypt to get HTTPS")
    return steps


# --------------------------------------------------------------------------- diagnostics

def _st(ok, warn=False):
    return "ok" if ok else ("warn" if warn else "fail")


def nginx_listens(port):
    """Who listens on TCP <port> on the host: "nginx", another program's name, or None."""
    rc, out = sh(["ss", "-Hlntp"])
    who = None
    for line in out.splitlines() if rc == 0 else []:
        if re.search(r":%d\s" % port, line + " "):
            if "nginx" in line:
                return "nginx"
            m = re.search(r'\(\("([^"]+)"', line)
            who = m.group(1) if m else "another program"
    return who


def stream_checks(cfg, rules=None):
    """[(name, status, detail)] for PROXY-protocol port rules: nginx, its stream module and the listening ports."""
    rules = proxy_rules(cfg) if rules is None else rules
    if not rules:
        return []
    res = []
    rc, out = sh(["nginx", "-v"])
    res.append(("nginx installed", _st(rc == 0), out if rc == 0 else "apt install nginx libnginx-mod-stream"))
    if rc != 0:
        return res
    module = stream_module(cfg)
    res.append(("nginx stream module", "fail" if module == "missing" else "ok", STREAM_MISSING if module == "missing" else
                {"static": "built into nginx", "loaded": "loaded from modules-enabled",
                 "available": "loaded by %s" % cfg["nginx_stream_conf"]}[module]))
    sites = nginx_sites(cfg)
    if sites is not None:
        res.append(("nginx loads the stream config", _st(sites["stream_loaded"]),
                    cfg["nginx_stream_conf"] if sites["stream_loaded"] else
                    "no - nginx.conf must include /etc/nginx/modules-enabled/*.conf in the main context"))
    for r in rules:
        ea, eb = parse_ports(r["ext_port"])
        who = nginx_listens(ea)
        res.append(("nginx listens on %d" % ea, "ok" if who == "nginx" else "fail",
                    "PROXY protocol to %s" % r["ip"] if who == "nginx" else
                    "port %d is used by %s - free it or pick another port" % (ea, who) if who else
                    "nothing listens - check Debug > nginx last apply and: journalctl -u nginx"))
    return res


def host_listeners():
    """{(proto, port)} of sockets the host itself listens on."""
    rc, out = sh(["ss", "-Hlntu"])
    res = set()
    if rc == 0:
        for f in (line.split() for line in out.splitlines()):
            m = re.search(r":(\d+)$", f[4]) if len(f) > 4 else None
            if m:
                res.add((f[0], int(m.group(1))))
    return res


def hook_position(table, chain, target):
    """1-based position of our jump rule in a built-in chain, or None if missing."""
    rc, out = sh(["iptables", "-t", table, "-S", chain])
    if rc != 0:
        return None
    rules = [line for line in out.splitlines() if line.startswith("-A ")]
    want = "-A %s -j %s" % (chain, target)
    return rules.index(want) + 1 if want in rules else None


def loaded_rule_ids():
    """{rule id: number of DNAT entries currently in the kernel}"""
    rc, out = sh(["iptables-save", "-t", "nat"])
    ids = {}
    if rc == 0:
        for m in re.finditer(r"^-A %s .*gw:([0-9a-f]+)(?![0-9a-z])" % CH_PRE, out, re.M):
            ids[m.group(1)] = ids.get(m.group(1), 0) + 1
    return ids


# services that should not be reachable from the internet (port -> what)
RISKY_PORTS = {111: "rpcbind", 2049: "NFS", 139: "SMB", 445: "SMB", 3306: "MySQL/MariaDB", 5432: "PostgreSQL",
               6379: "Redis", 11211: "memcached", 27017: "MongoDB", 9200: "Elasticsearch", 2375: "Docker API",
               8086: "InfluxDB", 9090: "Prometheus", 9100: "node_exporter", 10250: "kubelet", 5000: "Docker registry"}


def exposed_services():
    """[(proto, port, bind, process)] listening on all interfaces or a public address (not loopback / LAN)."""
    rc, out = sh(["ss", "-Hlntup"])
    res = []
    for f in (line.split() for line in out.splitlines()) if rc == 0 else []:
        if len(f) < 5:
            continue
        addr, _, port = f[4].rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if not port.isdigit():
            continue
        if addr in ("0.0.0.0", "*", "::"):
            scope = "all interfaces"
        else:
            try:
                a = ipaddress.ip_address(addr)
            except ValueError:
                continue
            if not a.is_global:
                continue
            scope = addr
        proc = re.search(r'\(\("([^"]+)"', " ".join(f))
        res.append((f[0], int(port), scope, proc.group(1) if proc else "?"))
    return res


def apt_dirs():
    base = "/etc/apt"
    return MOCK.path_for(base) if MOCK else base


def enterprise_repos():
    """apt source files with an enabled enterprise.proxmox.com entry."""
    found = []
    d = os.path.join(apt_dirs(), "sources.list.d")
    for name in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        text = _read(os.path.join(d, name)) or ""
        if name.endswith(".sources"):
            for stanza in re.split(r"\n\s*\n", text):
                if "enterprise.proxmox.com" in stanza and not re.search(r"^Enabled:\s*(no|false)", stanza, re.M | re.I):
                    found.append(name)
                    break
        elif name.endswith(".list") and re.search(r"^[^#\n]*enterprise\.proxmox\.com", text, re.M):
            found.append(name)
    return found


def sdn_checks(add):
    """Only on hosts that use SDN zones: dnsmasq, pending changes, VNet bridges up, DHCP servers running."""
    try:
        sdn = sdn_state()
    except ApiError as e:
        return add("Proxmox SDN", "warn", str(e))
    if not sdn["available"] or not sdn["zones"]:
        return
    dhcp = [z["zone"] for z in sdn["zones"] if z["dhcp"] and z["state"] != "deleted"]
    if dhcp and sh(["dnsmasq", "--version"])[0] != 0:
        add("SDN DHCP: dnsmasq", "fail", "zone(s) %s hand out DHCP but dnsmasq is missing - Network tab > Install dnsmasq "
            "(or: apt install dnsmasq && systemctl disable --now dnsmasq)" % ", ".join(dhcp))
    if not interfaces_sourced():
        add("SDN: /etc/network/interfaces", "fail", "add 'source /etc/network/interfaces.d/*' at the end, then Apply on the Network tab")
    add("SDN changes applied", _st(not sdn["pending"], warn=True),
        "all applied" if not sdn["pending"] else "pending changes - Network tab > Apply SDN changes")
    up = {n["iface"] for n in host_networks()}
    for v in sdn["vnets"]:
        if v["state"] in ("new", "deleted") or not v["subnets"]:
            continue
        add("SDN VNet %s" % v["vnet"], _st(v["vnet"] in up),
            "bridge up, gateway %s" % ", ".join(x["gateway"] for x in v["subnets"]) if v["vnet"] in up else
            "bridge has no address - Apply on the Network tab, or run: ifreload -a")
    for z in dhcp:
        if next(x for x in sdn["zones"] if x["zone"] == z)["state"] == "new":
            continue
        rc, out = sh(["systemctl", "is-active", "dnsmasq@%s" % z])
        add("SDN DHCP server (zone %s)" % z, _st(rc == 0), "dnsmasq@%s %s" % (z, "running" if rc == 0 else
            "not running - journalctl -u dnsmasq@%s" % z))


def checks():
    cfg = STATE["cfg"]
    res = []

    def add(name, status, detail=""):
        res.append({"name": name, "status": status, "detail": detail})

    if MOCK:
        add("mock mode", "warn", "simulated host - nothing real is touched (state: %s)" % MOCK.path)
    if DRY_RUN:
        add("dry-run mode", "warn", "iptables changes are only logged, nothing is changed")
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    add("running as root", _st(MOCK or DRY_RUN or uid == 0), "mock" if MOCK else "uid %d" % uid)
    rc, out = sh(["iptables", "--version"])
    add("iptables available", "info" if rc is None else _st(rc == 0), out)
    add("net.ipv4.ip_forward", _st(ip_forward_on()), "routing between interfaces")
    for t, c, tg in JUMPS:
        name = "hook %s/%s -> %s" % (t, c, tg)
        pos = hook_position(t, c, tg)
        add(name, "fail" if pos is None else _st(pos == 1, warn=True),
            "missing - click Re-apply" if pos is None else
            "rule #1" if pos == 1 else "rule #%d: the %d rule(s) above it are evaluated first" % (pos, pos - 1))
    expected = {r["id"]: len(protos(r["proto"])) for r in cfg["rules"] if r["enabled"]}
    loaded = loaded_rule_ids()
    missing = [r["name"] or r["id"] for r in cfg["rules"] if r["enabled"] and loaded.get(r["id"]) != expected[r["id"]]]
    stale = [i for i in loaded if i not in expected]
    add("kernel rules match config", _st(not missing and not stale),
        "%d expected, %d loaded" % (sum(expected.values()), sum(loaded.values()))
        + ("; missing/incomplete: " + ", ".join(missing) if missing else "")
        + ("; stale ids: " + ", ".join(stale) if stale else ""))
    rc, out = sh(["iptables", "-S", "FORWARD"])
    if rc == 0:
        policy = out.splitlines()[0] if out else "?"
        drop = "DROP" in policy
        add("FORWARD policy", "fail" if drop and not cfg.get("forward_accept", True) else "info",
            policy + (" - forward_accept must stay enabled" if drop else ""))
    rc, out = sh(["pve-firewall", "status"])
    add("pve-firewall", "info", out)
    if rc == 0 and "enabled" in out and cfg.get("forward_accept", True) and any(r["enabled"] for r in cfg["rules"]):
        add("forwarded ports vs pve-firewall", "info", "forwarded traffic is accepted before pve-firewall, so guest "
            "firewall rules don't filter it - limit access with each rule's Allowed source")
    for proto, port, scope, proc in exposed_services():
        what = RISKY_PORTS.get(port) or ("VNC" if 5900 <= port <= 5999 else None)
        if what:
            add("exposed %s/%d" % (proto, port), "warn", "%s (%s) listens on %s - reachable from the internet unless the "
                "Proxmox firewall blocks it; bind it to localhost or block the port" % (what, proc, scope))
    repos = enterprise_repos()
    if repos:
        rc, sub = sh(["pvesubscription", "get"])
        if rc == 0 and not re.search(r"status:\s*active", sub, re.I):
            add("apt repositories", "warn", "Proxmox enterprise repos are enabled (%s) but there is no subscription, so "
                "apt update fails with 401 - switch to no-subscription: curl -fsSL %s/master/install.sh | sh -s -- fix-repos"
                % (", ".join(repos), REPO_RAW))
    for t in cfg["wireguard"]["tunnels"]:
        if t["enabled"] or t["name"] in WG_STATE:
            for h in wg_health(t):
                add("WireGuard %s: %s" % (t["name"], h["name"]), h["status"], h["detail"])
    if cfg["wireguard"]["tunnels"] or os.path.isdir(host_path("/etc/wireguard")):
        for o in wg_orphans(cfg) if wg_installed() else []:
            if o["adoptable"]:
                add("WireGuard %s" % o["name"], "warn", "created by pve-gateway and %s, but missing from its list (version 1.15 "
                    "or older dropped running tunnels on a restart) - VPN tab > Adopt" % ("running" if o["up"] else "stopped"))
            else:
                add("WireGuard %s" % o["name"], "info", "not created by pve-gateway - left alone")
    nat_checks(add, cfg)
    bridge_ips_checks(add, cfg)
    dhcp_checks(add, cfg)
    dns_checks(add, cfg)
    sdn_checks(add)
    bks = list_backups()
    if bks:
        age = (time.time() - bks[0]["created"]) / 86400
        add("backups", "warn" if age > 2 and cfg.get("backup_daily", True) else "ok" if age <= 2 else "info",
            "%d local backup(s), newest %s ago (%s)" % (len(bks), "%.0f h" % (age * 24) if age < 2 else "%d days" % age, bks[0]["name"])
            + ("" if cfg.get("backup_daily", True) else " - daily backups are off (Settings > Backups)"))
    else:
        add("backups", "info", "no backup yet - Settings > Backups > Create backup (daily backups start within a few minutes)")
    fw = cfg["firewall"]
    if fw["enabled"]:
        add("firewall", "ok", "%s backend, policy %s, %d rule(s)%s" % (
            "pve-gateway" if fw["backend"] == "custom" else "Proxmox", fw["policy"], len(fw["rules"]),
            " - waiting for confirmation" if "firewall" in PENDING else ""))
        if fw["backend"] == "custom" and sh(["pve-firewall", "status"])[1].find("enabled") >= 0:
            add("two firewalls", "info", "the Proxmox firewall is also enabled; pve-gateway's rules run first (INPUT #1)")
    if f2b_installed():
        rc, out = sh(["fail2ban-client", "status"])
        add("fail2ban", _st(rc == 0, warn=True), (re.search(r"Jail list:\s*(.*)", out).group(1) or "no jails")
            if rc == 0 and "Jail list" in out else "installed but not running - systemctl start fail2ban")
    down = [m["name"] or m["target"] for m in cfg.get("monitors", []) if MON.get(m["id"], {}).get("status") == "down"]
    if cfg.get("monitors"):
        add("health checks", "fail" if down else "ok", ("down: " + ", ".join(down)) if down else
            "%d checks, all up or pending" % len(cfg["monitors"]))
    info = update_info()
    if info["available"]:
        add("pve-gateway version", "warn", "%s installed, %s available - update in Settings or run: pve-gateway update"
            % (VERSION, info["latest"]))
    else:
        add("pve-gateway version", "info" if info["error"] or not info["latest"] else "ok",
            VERSION + (" (latest)" if info["latest"] else "") + (" - " + info["error"] if info["error"] else ""))
    if cfg.get("ui_allow"):
        add("web UI access", "ok", "only from " + ", ".join(cfg["ui_allow"]) + " (and localhost)")
    else:
        add("web UI access", "warn", "port %s is open to every IP - restrict it in Settings or run: pve-gateway ui-allow <your-ip>"
            % cfg.get("port", 8099))
    listeners = host_listeners()
    for r in cfg["rules"]:
        if not r["enabled"] or rule_client_ip(r) == "proxy":  # nginx listens there on purpose
            continue
        ea, eb = parse_ports(r["ext_port"])
        for p, port in sorted(listeners):
            if p in protos(r["proto"]) and ea <= port <= eb:
                add("host port %s/%d" % (p, port), "warn",
                    "a host service listens here, but incoming traffic now goes to %s (rule '%s')" % (r["ip"], r["name"] or r["id"]))
    add("last apply", _st(not STATE["last_error"]), STATE["last_error"] or (
        time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(STATE["last_apply"])) if STATE["last_apply"] else "never"))

    if cfg["domains"] or os.path.exists(nginx_conf_path(cfg)):
        rc, out = sh(["nginx", "-v"])
        add("nginx installed", _st(rc == 0), out if rc == 0 else "apt install nginx")
        rc, out = sh(["systemctl", "is-active", "nginx"])
        add("nginx running", _st(out.strip() == "active"), out.strip())
        for name, status, detail in port_checks(cfg):
            add(name, status, detail)
        sites = nginx_sites(cfg)
        if sites is not None:
            add("nginx loads pve-gateway.conf", _st(sites["loaded"] or not cfg["domains"]),
                "yes" if sites["loaded"] else "no - nginx.conf must include /etc/nginx/conf.d/*.conf")
            for a, p in explicit_listens(sites):
                add("other site on %s:%d" % (a, p), "info", "another nginx site binds this address explicitly - pve-gateway's "
                    "domains listen there too, so nginx still picks them by name")
            for n, files in sorted(name_conflicts(sites, [x for dm in cfg["domains"] if dm["enabled"] for x in _names(dm)]).items()):
                add("name conflict %s" % n, "warn", "also defined in %s" % ", ".join(sorted(set(files))))
        add("nginx HTTP/2", "info", "on for the domains (port 443)" if cfg.get("nginx_http2", True) else
            "off - browsers use HTTP/1.1 (Settings > Domains)")
        if sh(["nginx", "-v"])[0] == 0:
            for name, status, detail in nginx_security_checks(cfg):
                add(name, status, detail)
        add("nginx last apply", _st(not NGINX["last_error"]), NGINX["last_error"] or (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(NGINX["last_apply"])) if NGINX["last_apply"] else "never"))
        rc, out = sh(["ss", "-Hlntp"])
        for line in out.splitlines() if rc == 0 else []:
            m = re.search(r":(80|443)\s", line)
            if m and "nginx" not in line:
                add("port %s" % m.group(1), "warn", "used by another program, not nginx: " + line.split()[-1])
    for name, status, detail in stream_checks(cfg):
        add(name, status, detail)
    if cfg["domains"] or os.path.exists(nginx_conf_path(cfg)):
        le = [d for d in cfg["domains"] if d["tls"] == "letsencrypt" and d["enabled"]]
        wcs = [w for w in cfg.get("wildcards", []) if w["enabled"]]
        if le or wcs:
            rc, out = sh(["certbot", "--version"])
            add("certbot installed", _st(rc == 0), out if rc == 0 else "apt install certbot")
        plugins = sh(["certbot", "plugins"], timeout=60)[1] if wcs else ""
        for w in wcs:
            p = DNS_PROVIDERS[w["provider"]]
            ok = bool(re.search(r"\* dns-%s\b" % w["provider"], plugins))
            add("plugin dns-%s" % w["provider"], _st(ok), "installed" if ok else "apt install " + p["package"])
            add("credentials *.%s" % w["zone"], _st(os.path.exists(cred_path(w))), cred_path(w))
            ci, job = cert_info(cfg, wc_cert_name(w)), CERT_JOBS.get(w["id"])
            if ci["exists"]:
                add("wildcard *.%s" % w["zone"], _st(ci.get("days", 0) >= 14, warn=True), "expires in %s days" % ci.get("days", "?"))
            else:
                add("wildcard *.%s" % w["zone"], "warn" if job and job["state"] == "pending" else "fail",
                    job["msg"] if job else "not issued")
        for d in cfg["domains"]:
            if d["enabled"] and d["tls"] == "wildcard" and not wildcard_for(cfg, d):
                add("domain %s" % d["domain"], "fail", "set to wildcard TLS, but no enabled wildcard covers it")
        for d in le:
            ci, job = cert_info(cfg, d["domain"]), CERT_JOBS.get(d["id"])
            if ci["exists"]:
                add("certificate %s" % d["domain"], _st(ci.get("days", 0) >= 14, warn=True), "expires in %s days" % ci.get("days", "?"))
            else:
                add("certificate %s" % d["domain"], "warn" if job and job["state"] == "pending" else "fail",
                    job["msg"] if job else "not issued")
    return res


def conntrack_lines(ips):
    if not ips:
        return "(no enabled rules)"
    if not MOCK and os.path.exists("/proc/net/nf_conntrack"):
        try:
            with open("/proc/net/nf_conntrack") as f:
                lines = f.read().splitlines()
        except OSError as e:
            return str(e)
    else:
        rc, out = sh(["conntrack", "-L"])
        if rc == 127:
            return "(conntrack table not readable: apt install conntrack)"
        lines = out.splitlines()
    pats = ["src=%s " % ip for ip in ips] + ["dst=%s " % ip for ip in ips]
    hits = [line for line in lines if any(p in line + " " for p in pats)]
    return "\n".join(hits[-200:]) or "(no tracked connections to forwarded guests)"


def sections():
    cfg = STATE["cfg"]

    def ours(table):
        rc, out = sh(["iptables-save", "-c", "-t", table])
        return "\n".join(line for line in out.splitlines() if "PVEGW" in line) or "(none loaded)" if rc == 0 else out

    safe_cfg = dict(cfg, pass_hash="***" if cfg.get("pass_hash") else "", alerts=masked_alerts(cfg.get("alerts", {})))
    return [
        {"title": "Service log", "text": "\n".join(LOGS) or "(empty)", "open": True},
        {"title": "Generated ruleset (iptables-restore input)", "text": build_ruleset(cfg)},
        {"title": "Loaded rules: nat [packets:bytes]", "text": ours("nat")},
        {"title": "Loaded rules: filter [packets:bytes]", "text": ours("filter")},
        {"title": "iptables -t nat PREROUTING", "text": sh(["iptables", "-t", "nat", "-L", "PREROUTING", "-n", "-v", "--line-numbers"])[1]},
        {"title": "iptables -t nat POSTROUTING", "text": sh(["iptables", "-t", "nat", "-L", "POSTROUTING", "-n", "-v", "--line-numbers"])[1]},
        {"title": "iptables FORWARD", "text": sh(["iptables", "-L", "FORWARD", "-n", "-v", "--line-numbers"])[1]},
        {"title": "Tracked connections to forwarded guests", "text": conntrack_lines(sorted({r["ip"] for r in cfg["rules"] if r["enabled"]}))},
    ] + ([{"title": "nginx stream config " + cfg["nginx_stream_conf"],
           "text": _read(nginx_stream_path(cfg)) or "(not written yet)"}] if proxy_rules(cfg) else []) + [
        {"title": "Interfaces", "text": sh(["ip", "-4", "-br", "addr"])[1]},
        {"title": "Routes", "text": sh(["ip", "-4", "route"])[1]},
        {"title": "Listening sockets on host", "text": sh(["ss", "-Hlntup"])[1]},
        {"title": "Config " + conf_file(), "text": json.dumps(safe_cfg, indent=2)},
        {"title": "wg show (keys hidden)", "text": re.sub(r"(private key|preshared key): \S+", r"\1: (hidden)",
                                                           sh(["wg", "show"])[1]) if cfg["wireguard"]["tunnels"] else "(no tunnels)"},
    ] + ([{"title": "DNS server: %s" % dns_conf_path(), "text": _read(host_path(dns_conf_path())) or "(not written)"},
          {"title": "DNS server: names (%s)" % dns_hosts_path(), "text": _read(host_path(dns_hosts_path())) or "(none)"},
          {"title": "DNS server: journalctl -u %s" % DNS_UNIT, "text": dns_journal(40) or "(empty)"},
          {"title": "Port 53 (DNS servers on this host)", "text": sh(["ss", "-Hlntup", "sport", "=", ":53"])[1]}]
         if cfg["dns"]["enabled"] else []) + ([{"title": "Bridge addresses: %s" % BRIDGE_IPS_FILE, "text": _read(host_path(BRIDGE_IPS_FILE)) or "(not written)"}]
         + [{"title": "ifquery %s" % br, "text": sh(["ifquery", br])[1]} for br in sorted({b["bridge"] for b in cfg["bridge_ips"]})]
         if cfg["bridge_ips"] else []) + [x for n in cfg["dhcp"]["networks"] for x in (
        {"title": "DHCP %s: %s" % (n["bridge"], dhcp_conf_path(n["bridge"])), "text": _read(host_path(dhcp_conf_path(n["bridge"]))) or "(not written)"},
        {"title": "DHCP %s: reservations and leases" % n["bridge"], "text": "# %s\n%s\n# %s\n%s" % (
            dhcp_hosts_path(n["bridge"]), _read(host_path(dhcp_hosts_path(n["bridge"]))) or "(none)", dhcp_lease_path(n["bridge"]),
            _read(host_path(dhcp_lease_path(n["bridge"]))) or "(none)")},
        {"title": "DHCP %s: journalctl -u %s" % (n["bridge"], dhcp_unit(n["bridge"])), "text": dhcp_journal(n["bridge"], 40) or "(empty)"},
    )] + ([{"title": "dnsmasq files (as user %s)" % dnsmasq_user(), "text": dnsmasq_perm_report()}]
          if cfg["dhcp"]["networks"] or cfg["dns"]["enabled"] else []) + ([{"title": "UDP port 67 (DHCP servers on this host)", "text": sh(["ss", "-Hlunp", "sport", "=", ":67"])[1]}]
          if cfg["dhcp"]["networks"] else []) + [
        {"title": "Proxmox SDN (zones, VNets, subnets, IPAM, DNS plugins without keys)",
         "text": json.dumps(sdn_state(fresh=True), indent=1)},
        {"title": "/etc/network/interfaces.d/sdn", "text": _read(MOCK.path_for("/etc/network/interfaces.d/sdn") if MOCK else
                                                                 "/etc/network/interfaces.d/sdn") or "(not written - no SDN applied)"},
    ] + ([
        {"title": "nginx config " + cfg["nginx_conf"], "text": _read(nginx_conf_path(cfg)) or "(not written yet)"},
        {"title": "nginx -t", "text": sh(["nginx", "-t"])[1]},
        {"title": "certbot certificates", "text": sh(["certbot", "certificates"], timeout=30)[1]},
        {"title": "Let's Encrypt log (latest run, %s)" % LE_LOG, "text": "\n".join(le_log_lines()) or "(empty - no certbot run yet)"},
    ] if cfg["domains"] or os.path.exists(nginx_conf_path(cfg)) else [])


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def diagnostics():
    return {"version": VERSION, "host": socket.gethostname(), "verbose": VERBOSE, "dry_run": DRY_RUN,
            "mock": MOCK.scenarios() if MOCK else None,
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"), "checks": checks(), "sections": sections()}


def fmt_steps(steps):
    return "\n".join("[%-4s] %s%s" % (s["status"].upper(), s["name"],
                                      (" - " + s["detail"].replace("\n", "\n         ")) if s["detail"] else "")
                     for s in steps)


def report_text(d):
    out = ["pve-gateway %s debug report | host %s | %s%s" % (
        d["version"], d["host"], d["generated"], " | DRY RUN" if d["dry_run"] else " | MOCK" if d["mock"] else ""),
        "", fmt_steps(d["checks"])]
    for s in d["sections"][1:] + d["sections"][:1]:  # log last
        out += ["", "===== %s =====" % s["title"], s["text"]]
    return "\n".join(out) + "\n"


def tcp_probe(ip, port, timeout=3):
    """('ok'|'refused'|'timeout'|error text, ms)"""
    if MOCK:
        return MOCK.tcp_probe(ip, port)
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
    s.settimeout(timeout)
    t = time.time()
    try:
        s.connect((ip, port))
        return "ok", (time.time() - t) * 1000
    except ConnectionRefusedError:
        return "refused", 0
    except socket.timeout:
        return "timeout", 0
    except OSError as e:
        return str(e), 0
    finally:
        s.close()


def test_rule(r):
    """Step-by-step reachability check for one rule, run from the host."""
    steps = []

    def add(name, status, detail=""):
        steps.append({"name": name, "status": status, "detail": detail})

    ip = r["ip"]
    ea, _ = parse_ports(r["ext_port"])
    port = int(r["int_port"] or ea)
    mode = rule_client_ip(r)
    add("rule enabled", _st(r["enabled"]), "" if r["enabled"] else "rule is disabled - nothing is forwarded")
    n = loaded_rule_ids().get(r["id"], 0)
    add("loaded in iptables", _st(n == len(protos(r["proto"])) or not r["enabled"]),
        "%s entries in %s: %d" % ("ACCEPT" if mode == "proxy" else "DNAT", CH_PRE, n))
    if mode == "proxy":
        for name, status, detail in stream_checks(STATE["cfg"], [r] if r["enabled"] else []):
            add(name, status, detail)
    else:
        add("ip_forward", _st(ip_forward_on()))

    rc, out = sh(["ip", "route", "get", ip])
    src = re.search(r"\bsrc (\S+)", out or "")
    if rc != 0:
        add("route to guest", "fail", out)
    else:
        via = " via " in out
        add("route to guest", "warn" if via and mode in ("keep", "private") else "ok", out.splitlines()[0].strip() + (
            "" if not via else "\nguest is behind a gateway - nginx connects from this host, so replies come back here"
            if mode == "proxy" else "\nguest is behind a gateway - Masquerade is on, so replies come back through this host"
            if mode == "all" else "\nguest is behind a gateway, not on a local bridge - replies to internet clients may "
            "bypass this host; set Client IP to Masquerade all or PROXY protocol"))

    rc, out = sh(["ping", "-c", "1", "-W", "1", ip], timeout=5)
    add("ping guest", _st(rc == 0, warn=True),
        "reply received" if rc == 0 else "no reply (guest down, wrong IP, or ICMP blocked)")

    if "tcp" in protos(r["proto"]):
        name = "TCP connect %s:%d from host" % (ip, port)
        res, ms = tcp_probe(ip, port)
        if res == "ok":
            add(name, "ok", "connected in %dms - service is listening" % ms)
        elif res == "refused":
            add(name, "fail", "connection refused - guest is up but nothing listens on port %d (or its firewall rejects)" % port)
        elif res == "timeout":
            add(name, "fail", "timeout - guest down, wrong IP, or the guest's firewall drops port %d" % port)
        else:
            add(name, "fail", res)
    if "udp" in protos(r["proto"]):
        add("UDP", "info", "UDP can't be verified with a connect test - check the service on the guest")

    c = counters().get(r["id"])
    add("traffic counter", "info", "%d connection(s), %d bytes matched since rules were loaded" % tuple(c) if c and c[0] else
        "no traffic has hit this rule yet - if tests from outside fail, check that your router / ISP / "
        "cloud firewall sends port %s to this host" % r["ext_port"])
    gw = " (%s)" % src.group(1) if src else ""
    add("client IP", "info", {
        "keep": "the guest sees the client's real IP; its default gateway must be this host%s" % gw,
        "private": "internet clients keep their real IP (the guest's default gateway must be this host%s); private "
                   "sources (other guests, LAN, VPN) are masqueraded, so they can use the public IP too" % gw,
        "all": "Masquerade is on: the guest sees this host's IP%s, not the client's - use PROXY protocol "
               "(TCP) or Masquerade private sources only to keep it" % gw,
        "proxy": "the guest sees this host's IP%s as the source; the client IP comes in a PROXY protocol v1 header, "
                 "so the service must expect it (nginx: listen ... proxy_protocol; HAProxy: accept-proxy; "
                 "Traefik: proxyProtocol.trustedIPs); connections straight to the guest, without the header, then fail" % gw,
    }[mode])
    return steps


# --------------------------------------------------------------------------- monitoring

MON_TYPES = ("http", "tcp", "ping")
MON = {}            # monitor id -> live state
MON_LOCK = threading.Lock()
SCANS = {}          # scan id -> {"target", "total", "done", "open", "state", "started"}
COMMON_PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 514, 587, 631, 636, 853, 873,
                993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 3000, 3128, 3306,
                3389, 3478, 4443, 5000, 5060, 5222, 5432, 5601, 5672, 5900, 5901, 5984, 6379, 6443, 7001, 8000, 8006,
                8007, 8008, 8080, 8081, 8086, 8088, 8099, 8123, 8200, 8443, 8888, 9000, 9042, 9090, 9092, 9100, 9200,
                9300, 9418, 9443, 10000, 10050, 10051, 10250, 10443, 11211, 15672, 25565, 27017, 51820]
SERVICE_NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 111: "rpcbind",
                 139: "SMB", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP submission",
                 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "MS SQL", 1521: "Oracle", 1883: "MQTT", 2049: "NFS",
                 2375: "Docker API", 2376: "Docker API (TLS)", 3000: "web app", 3128: "Proxmox spice / proxy",
                 3306: "MySQL/MariaDB", 3389: "RDP", 3478: "STUN/TURN", 5060: "SIP", 5432: "PostgreSQL",
                 5672: "AMQP", 5900: "VNC", 6379: "Redis", 6443: "Kubernetes API", 8006: "Proxmox VE", 8007: "Proxmox Backup",
                 8080: "HTTP alt", 8086: "InfluxDB", 8099: "pve-gateway", 8443: "HTTPS alt", 9000: "web app",
                 9090: "Prometheus", 9100: "node_exporter", 9200: "Elasticsearch", 10050: "Zabbix agent",
                 10250: "kubelet", 11211: "memcached", 15672: "RabbitMQ", 25565: "Minecraft", 27017: "MongoDB",
                 51820: "WireGuard"}


def port_risk(port):
    if port in RISKY_PORTS or 5900 <= port <= 5999 or port in (23, 21, 1433, 1521, 3389):
        return "high"
    if port in (22, 8006, 8007, 8099, 3128, 10000, 6443, 2379):
        return "admin"
    return "low"


def parse_port_list(spec, limit=5000):
    """"common" | "22,80,8000-8100" -> sorted ports."""
    spec = str(spec or "common").strip().lower()
    if spec == "common":
        return list(COMMON_PORTS)
    ports = set()
    for part in re.split(r"[\s,]+", spec):
        if part:
            a, b = parse_ports(part)
            ports.update(range(a, b + 1))
            if len(ports) > limit:
                raise ApiError("at most %d ports per scan" % limit)
    if not ports:
        raise ApiError("no ports given")
    return sorted(ports)


def validate_monitor(data, others, mid=None):
    if not isinstance(data, dict):
        raise ApiError("check must be an object")
    m = {"id": mid or uuid.uuid4().hex[:8]}
    m["name"] = str(data.get("name", "")).strip()
    if not NAME_RE.match(m["name"]):
        raise ApiError("name: max 40 chars, letters/digits/space/_.:/@+- only")
    m["type"] = str(data.get("type", "http"))
    if m["type"] not in MON_TYPES:
        raise ApiError("type must be http, tcp or ping")
    t = str(data.get("target", "")).strip()
    if m["type"] == "http":
        u = urllib.parse.urlsplit(t)
        if u.scheme not in ("http", "https") or not u.hostname or len(t) > 300 or any(c in t for c in " \r\n"):
            raise ApiError("target must be a URL like https://cloud.example.com/health")
    elif m["type"] == "tcp":
        host, _, port = t.rpartition(":")
        if not host or not port.isdigit() or not 1 <= int(port) <= 65535 or not HOSTNAME_RE.match(host.lower().strip("[]")) \
                and not _is_ip(host.strip("[]")):
            raise ApiError("target must be host:port, e.g. 10.10.10.11:5432")
    elif not (HOSTNAME_RE.match(t.lower()) or _is_ip(t)):
        raise ApiError("target must be an IP address or hostname")
    m["target"] = t
    try:
        m["interval"] = int(data.get("interval", 60))
        m["timeout"] = int(data.get("timeout", 5))
    except (TypeError, ValueError):
        raise ApiError("interval and timeout must be numbers (seconds)")
    if not 30 <= m["interval"] <= 86400 or not 1 <= m["timeout"] <= 30:
        raise ApiError("interval: 30-86400 s, timeout: 1-30 s")
    m["expect"] = str(data.get("expect", "200-399") or "200-399").strip()
    if not re.match(r"^\d{3}(-\d{3})?$", m["expect"]):
        raise ApiError("expected status: e.g. 200 or 200-399")
    m["verify_tls"] = bool(data.get("verify_tls", True))
    m["alert"] = bool(data.get("alert", True))
    m["enabled"] = bool(data.get("enabled", True))
    if len(others) >= 200:
        raise ApiError("at most 200 checks")
    return m


def _is_ip(x):
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


def validate_alerts(data, old):
    a = dict(old or {})
    for k in ("email", "webhook", "telegram_token", "telegram_chat"):
        if k in data:
            v = str(data[k] or "").strip()
            if v == "saved":  # masked value sent back unchanged
                continue
            if len(v) > 500 or any(c in v for c in "\r\n"):
                raise ApiError("invalid %s" % k)
            a[k] = v
    if a.get("email") and not all(EMAIL_RE.match(e.strip()) for e in a["email"].split(",")):
        raise ApiError("invalid alert e-mail address")
    if a.get("webhook") and not re.match(r"^https?://[^\s]+$", a["webhook"]):
        raise ApiError("webhook must be an http(s) URL")
    if a.get("telegram_token") and not re.match(r"^\d+:[\w-]{20,}$", a["telegram_token"]):
        raise ApiError("Telegram bot token looks wrong (format 123456:ABC...)")
    for k, lo, hi in (("fail_after", 1, 20), ("cert_days", 1, 60)):
        if k in data:
            try:
                a[k] = int(data[k])
            except (TypeError, ValueError):
                raise ApiError("%s must be a number" % k)
            if not lo <= a[k] <= hi:
                raise ApiError("%s: %d-%d" % (k, lo, hi))
    return a


def masked_alerts(a):
    return dict(a, telegram_token="saved" if a.get("telegram_token") else "", webhook="saved" if a.get("webhook") else "")


def send_alert(subject, text):
    """Send to every configured channel, in the background. Failures are logged, never raised."""
    a = STATE["cfg"].get("alerts", {})
    host = socket.gethostname()
    msg = "[pve-gateway %s] %s\n%s" % (host, subject, text)

    def job():
        sent = []
        if MOCK:
            log("[mock] alert (not sent): %s - %s" % (subject, text), "warn")
            return
        if a.get("email"):
            mail = "To: %s\nSubject: [pve-gateway %s] %s\nContent-Type: text/plain; charset=utf-8\n\n%s\n" % (
                a["email"], host, subject, text)
            rc, out = run(["sendmail", "-t"], data=mail, timeout=30)
            sent.append("e-mail" if rc == 0 else "e-mail failed (%s)" % out[:80])
        for name, url, body in (
                ("webhook", a.get("webhook"), {"text": msg, "content": msg}),
                ("telegram", "https://api.telegram.org/bot%s/sendMessage" % a["telegram_token"]
                 if a.get("telegram_token") and a.get("telegram_chat") else None, {"chat_id": a.get("telegram_chat"), "text": msg})):
            if not url:
                continue
            try:
                req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json",
                                                                                "User-Agent": "pve-gateway/" + VERSION})
                urllib.request.urlopen(req, timeout=15).read()
                sent.append(name)
            except Exception as e:
                sent.append("%s failed (%s)" % (name, str(e)[:80]))
        log("alert '%s': %s" % (subject, ", ".join(sent) or "no channel configured"), "info" if sent else "warn")

    threading.Thread(target=job, daemon=True).start()


def tls_cert_days(host, port, timeout):
    """Days until the (verified) certificate of host:port expires, or None."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                end = tls.getpeercert().get("notAfter")
        return int((ssl.cert_time_to_seconds(end) - time.time()) // 86400) if end else None
    except (OSError, ssl.SSLError, ValueError):
        return None


def run_monitor(m):
    """One check: (ok, ms, detail, cert_days)."""
    t, start = m["target"], time.time()
    if m["type"] == "ping":
        host = t
        rc, out = sh(["ping", "-c", "1", "-W", str(m["timeout"]), host], timeout=m["timeout"] + 3)
        ms = re.search(r"time=([\d.]+) ms", out or "")
        return rc == 0, float(ms.group(1)) if ms else (time.time() - start) * 1000, "reply" if rc == 0 else "no reply", None
    if m["type"] == "tcp":
        host, _, port = t.rpartition(":")
        res, ms = tcp_probe(host.strip("[]"), int(port), timeout=m["timeout"])
        return res == "ok", ms, "connected" if res == "ok" else res, None
    if MOCK:
        return MOCK.monitor_http(m)
    u = urllib.parse.urlsplit(t)
    lo, _, hi = m["expect"].partition("-")
    ctx = ssl.create_default_context() if m["verify_tls"] else ssl._create_unverified_context()
    try:
        req = urllib.request.Request(t, headers={"User-Agent": "pve-gateway-monitor/" + VERSION})
        try:
            r = urllib.request.urlopen(req, timeout=m["timeout"], context=ctx)
            status = r.status
            r.read(65536)
        except urllib.error.HTTPError as e:
            status = e.code
        ms = (time.time() - start) * 1000
        ok = int(lo) <= status <= int(hi or lo)
        days = tls_cert_days(u.hostname, u.port or 443, m["timeout"]) if u.scheme == "https" and m["verify_tls"] else None
        return ok, ms, "HTTP %d" % status + ("" if ok else " (expected %s)" % m["expect"]), days
    except Exception as e:
        reason = getattr(e, "reason", e)
        return False, (time.time() - start) * 1000, str(reason)[:200], None


def record_result(m, ok, ms, detail, days):
    a = STATE["cfg"].get("alerts", {})
    now = time.time()
    with MON_LOCK:
        st = MON.setdefault(m["id"], {"status": "unknown", "since": now, "fails": 0, "history": deque(maxlen=288),
                                      "cert_alerted": 0})
        st.update(checked=now, ms=round(ms, 1), detail=detail, cert_days=days, running=False)
        st["history"].append((int(now), bool(ok), round(ms, 1)))
        prev = st["status"]
        if ok:
            st["fails"] = 0
            if prev != "up":
                st.update(status="up", since=now)
                if prev == "down" and m["alert"]:
                    send_alert("UP: %s" % (m["name"] or m["target"]), "%s is reachable again (%s, %.0f ms)" % (m["target"], detail, ms))
        else:
            st["fails"] += 1
            if st["fails"] >= a.get("fail_after", 2) and prev != "down":
                st.update(status="down", since=now)
                if m["alert"]:
                    send_alert("DOWN: %s" % (m["name"] or m["target"]), "%s failed %d times in a row: %s"
                               % (m["target"], st["fails"], detail))
        if days is not None and days < a.get("cert_days", 14) and m["alert"] and now - st["cert_alerted"] > 86400:
            st["cert_alerted"] = now
            send_alert("CERTIFICATE: %s" % (m["name"] or m["target"]), "the certificate of %s expires in %d days" % (m["target"], days))


def check_now(m):
    with MON_LOCK:
        MON.setdefault(m["id"], {"status": "unknown", "since": time.time(), "fails": 0, "history": deque(maxlen=288),
                                 "cert_alerted": 0})["running"] = True
    try:
        record_result(m, *run_monitor(m))
    except Exception as e:
        record_result(m, False, 0, "check crashed: %s" % e, None)


def monitor_loop():
    """Run due checks, at most 8 at a time."""
    pool = ThreadPoolExecutor(8)
    time.sleep(3)
    while True:
        now = time.time()
        for m in list(STATE["cfg"].get("monitors", [])):
            st = MON.get(m["id"], {})
            if m["enabled"] and not st.get("running") and now - st.get("checked", 0) >= m["interval"]:
                with MON_LOCK:
                    MON.setdefault(m["id"], {"status": "unknown", "since": now, "fails": 0,
                                             "history": deque(maxlen=288), "cert_alerted": 0})["running"] = True
                pool.submit(check_now, m)
        time.sleep(5)


def monitor_status():
    out = {}
    with MON_LOCK:
        for mid, st in MON.items():
            h = list(st["history"])
            out[mid] = {k: st.get(k) for k in ("status", "since", "checked", "ms", "detail", "cert_days", "running", "fails")}
            out[mid]["uptime"] = round(100.0 * sum(1 for x in h if x[1]) / len(h), 1) if h else None
            out[mid]["history"] = [[x[0], 1 if x[1] else 0, x[2]] for x in h[-60:]]
    return out


def suggest_monitors(cfg):
    """Checks for every domain and enabled port rule that isn't monitored yet."""
    have = {m["target"] for m in cfg.get("monitors", [])}
    new = []
    for d in cfg["domains"]:
        if d["enabled"]:
            url = "%s://%s/" % ("https" if d["tls"] != "none" else "http", d["domain"])
            if url not in have:
                new.append({"name": d["domain"][:40], "type": "http", "target": url, "expect": "200-499"})
    for r in cfg["rules"]:
        if r["enabled"] and "tcp" in protos(r["proto"]):
            port = r["int_port"] or r["ext_port"].split("-")[0]
            t = "%s:%s" % (r["ip"], port)
            if t not in have and not any(x["target"] == t for x in new):
                new.append({"name": (r["name"] or t)[:40], "type": "tcp", "target": t})
    return new


def scan_allowed(ip):
    """Only this host, private/local ranges and known guests - never arbitrary internet hosts."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    own = {n["ip"] for n in host_networks()}
    guests = {i for g in GUEST_CACHE.get("data") or [] for i in g.get("ips", [])}
    return a.is_private or a.is_loopback or ip in own or ip in guests


def start_scan(target, ports):
    if not scan_allowed(target):
        raise ApiError("only this host's addresses, private networks and known guests can be scanned")
    if sum(1 for x in SCANS.values() if x["state"] == "running") >= 2:
        raise ApiError("two scans are already running - wait for them to finish", 429)
    sid = uuid.uuid4().hex[:8]
    SCANS[sid] = {"id": sid, "target": target, "total": len(ports), "done": 0, "open": [], "state": "running",
                  "started": time.time()}
    for k in sorted(SCANS, key=lambda k: SCANS[k]["started"])[:-6]:
        SCANS.pop(k, None)

    def probe(port):
        if MOCK:
            ok = MOCK.port_open(target, port)
        else:
            try:
                with socket.create_connection((target, port), 0.8):
                    ok = True
            except OSError:
                ok = False
        SCANS[sid]["done"] += 1
        if ok:
            try:
                name = SERVICE_NAMES.get(port) or socket.getservbyport(port, "tcp")
            except OSError:
                name = ""
            SCANS[sid]["open"].append({"port": port, "service": name, "risk": port_risk(port)})

    def job():
        with ThreadPoolExecutor(64) as ex:
            list(ex.map(probe, ports))
        SCANS[sid]["open"].sort(key=lambda x: x["port"])
        SCANS[sid]["state"] = "done"
        log("port scan of %s: %d open of %d" % (target, len(SCANS[sid]["open"]), len(ports)))

    threading.Thread(target=job, daemon=True).start()
    return SCANS[sid]


# --------------------------------------------------------------------------- fail2ban

F2B_JAILS = {  # jail -> (description, extra settings); filters prefixed pvegw- are written by pve-gateway
    "sshd": ("SSH logins", ["backend = systemd"]),
    "proxmox": ("Proxmox web UI logins (port 8006)", ["port = https,http,8006", "filter = pvegw-proxmox", "backend = systemd",
                                                      "journalmatch = _SYSTEMD_UNIT=pvedaemon.service"]),
    "pve-gateway": ("pve-gateway logins", ["filter = pvegw-login", "backend = systemd",
                                           "journalmatch = _SYSTEMD_UNIT=pve-gateway.service"]),
    "nginx-botsearch": ("bots probing nginx for missing pages (Let's Encrypt challenges are never counted)",
                        ["port = http,https", "logpath = /var/log/nginx/error.log",
                         "ignoreregex = .*/\\.well-known/acme-challenge/.*"]),
    "recidive": ("repeat offenders: banned again within a day -> banned for a week",
                 ["logpath = /var/log/fail2ban.log", "bantime = 1w", "findtime = 1d", "maxretry = 3"]),
}
F2B_FILTERS = {
    "pvegw-proxmox": ("[Definition]\nfailregex = authentication failure; rhost=(?:::ffff:)?<HOST> user=\\S+ msg=.*\n"
                      "ignoreregex =\njournalmatch = _SYSTEMD_UNIT=pvedaemon.service\n"),
    "pvegw-login": "[Definition]\nfailregex = login failed from (?:::ffff:)?<HOST>\\b\nignoreregex =\n",
}
F2B_JAIL_FILE = "/etc/fail2ban/jail.d/pve-gateway.local"
F2B_JOB = {"state": None, "msg": ""}
TIME_RE = re.compile(r"^(-1|\d{1,6}[smhdw]?)$")


def f2b_path(p):
    return MOCK.path_for(p) if MOCK else p


def validate_f2b(data, old):
    f = json.loads(json.dumps(old))
    for k in ("bantime", "findtime"):
        if k in data:
            v = str(data[k]).strip().lower()
            if not TIME_RE.match(v):
                raise ApiError("%s: a duration like 10m, 1h, 1d (or -1 = forever for the ban time)" % k)
            if k == "findtime" and v == "-1":
                raise ApiError("findtime can't be -1")
            f[k] = v
    if "maxretry" in data:
        try:
            f["maxretry"] = int(data["maxretry"])
        except (TypeError, ValueError):
            raise ApiError("maxretry must be a number")
        if not 1 <= f["maxretry"] <= 100:
            raise ApiError("maxretry: 1-100")
    if "ignoreip" in data:
        f["ignoreip"] = parse_networks(data["ignoreip"])
    if "jails" in data:
        jails = data["jails"] if isinstance(data["jails"], dict) else {}
        f["jails"] = {j: bool(jails.get(j, f["jails"].get(j, False))) for j in F2B_JAILS}
    if "managed" in data:
        f["managed"] = bool(data["managed"])
    return f


def build_f2b(cfg):
    f = cfg["fail2ban"]
    ignore = ["127.0.0.1/8", "::1"] + f["ignoreip"]
    out = ["# Generated by pve-gateway %s - managed in the web UI (Security tab); changes here are overwritten." % VERSION,
           "# jail.d/*.local is read last, so these settings win over jail.local.", "",
           "[DEFAULT]", "bantime = %s" % f["bantime"], "findtime = %s" % f["findtime"], "maxretry = %d" % f["maxretry"],
           "ignoreip = %s" % " ".join(ignore)]
    for jail, (desc, extra) in F2B_JAILS.items():
        out += ["", "# %s" % desc, "[%s]" % jail, "enabled = %s" % ("true" if f["jails"].get(jail) else "false")]
        if jail == "pve-gateway":
            extra = ["port = %d" % int(cfg.get("port", 8099))] + extra
        out += extra
    return "\n".join(out) + "\n"


def f2b_installed():
    return sh(["fail2ban-client", "--version"])[0] == 0


def apply_f2b(cfg):
    """Write jail.d/pve-gateway.local + filters, test the config (restore on failure), reload. Returns error or None."""
    if not cfg["fail2ban"]["managed"]:
        path = f2b_path(F2B_JAIL_FILE)
        if os.path.exists(path):  # handing control back: remove our file
            os.remove(path)
            run(["fail2ban-client", "reload"])
        return None
    if not f2b_installed():
        return "fail2ban is not installed - click Install or run: apt install fail2ban"
    files = {F2B_JAIL_FILE: build_f2b(cfg)}
    files.update({"/etc/fail2ban/filter.d/%s.conf" % n: t for n, t in F2B_FILTERS.items()})
    if DRY_RUN:
        log("[dry-run] would write %s" % ", ".join(files))
        return None
    old = {p: _read(f2b_path(p)) for p in files}
    for p, text in files.items():
        os.makedirs(os.path.dirname(f2b_path(p)), exist_ok=True)
        with open(f2b_path(p), "w") as fh:
            fh.write(text)
    rc, out = run(["fail2ban-client", "-t"])
    if rc != 0:
        for p, text in old.items():
            if text is None:
                os.remove(f2b_path(p))
            else:
                with open(f2b_path(p), "w") as fh:
                    fh.write(text)
        return "fail2ban rejected the configuration (previous files restored): %s" % out[-400:]
    if sh(["fail2ban-client", "ping"])[0] != 0:
        rc, out = run(["systemctl", "enable", "--now", "fail2ban"])
    else:
        rc, out = run(["fail2ban-client", "reload"])
    if rc != 0:
        return "fail2ban reload failed: %s" % out[-300:]
    log("fail2ban: applied (%s)" % ", ".join(j for j, on in cfg["fail2ban"]["jails"].items() if on))
    return None


def f2b_status():
    res = {"installed": f2b_installed(), "running": False, "version": "", "jails": [], "job": F2B_JOB}
    if not res["installed"]:
        return res
    res["version"] = sh(["fail2ban-client", "--version"])[1].splitlines()[0]
    rc, out = sh(["fail2ban-client", "status"])
    if rc != 0:
        return res
    res["running"] = True
    m = re.search(r"Jail list:\s*(.*)", out)
    for jail in [j.strip() for j in (m.group(1) if m else "").split(",") if j.strip()]:
        rc, js = sh(["fail2ban-client", "status", jail])
        num = lambda k: int((re.search(r"%s:\s*(\d+)" % k, js) or [0, 0])[1])
        banned = re.search(r"Banned IP list:\s*(.*)", js)
        res["jails"].append({"name": jail, "failed": num("Currently failed"), "failed_total": num("Total failed"),
                             "banned": num("Currently banned"), "banned_total": num("Total banned"),
                             "ips": (banned.group(1).split() if banned else [])[:200]})
    return res


def f2b_install():
    if F2B_JOB.get("state") == "pending":
        return
    F2B_JOB.update(state="pending", msg="installing fail2ban ...")

    def job():
        rc, out = run(["apt-get", "install", "-y", "-q", "fail2ban"], timeout=600)
        if rc != 0:
            F2B_JOB.update(state="error", msg="apt-get install failed: %s - if apt reports 401 from enterprise.proxmox.com, "
                           "run: curl -fsSL %s/master/install.sh | sh -s -- fix-repos" % (out[-300:], REPO_RAW))
            return
        err = apply_f2b(STATE["cfg"])
        F2B_JOB.update(state="error" if err else "ok", msg=err or "fail2ban installed")

    threading.Thread(target=job, daemon=True).start()


# --------------------------------------------------------------------------- firewall

CH_IN = "PVEGW_IN"
FW_ACTIONS = ("ACCEPT", "DROP", "REJECT")
FW_PROTOS = ("tcp", "udp", "icmp", "any")
FW_TEMPLATES = {
    "web": ("Web server (HTTP/HTTPS)", [("ACCEPT", "tcp", "80,443", "")]),
    "mail": ("Mail server", [("ACCEPT", "tcp", "25,465,587,110,995,143,993", "")]),
    "dns": ("DNS server", [("ACCEPT", "tcp", "53", ""), ("ACCEPT", "udp", "53", "")]),
    "wireguard": ("WireGuard VPN", [("ACCEPT", "udp", "51820", "")]),
    "ssh": ("SSH", [("ACCEPT", "tcp", "22", "")]),
    "proxmox": ("Proxmox web UI + console (8006, 3128, 5900-5999)", [("ACCEPT", "tcp", "8006,3128,5900-5999", "")]),
    "database-lan": ("Databases from private networks only", [("ACCEPT", "tcp", "3306,5432,6379,27017", n) for n in
                                                            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")] +
                     [("DROP", "tcp", "3306,5432,6379,27017", "")]),
}
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def fw_ports(spec):
    """'22,80,8000-8100' -> normalised list of 'a' / 'a-b' (max 15 entries, iptables multiport)."""
    out = []
    if isinstance(spec, (list, tuple)):
        spec = ",".join(str(x) for x in spec)
    for part in re.split(r"[\s,]+", str(spec or "").strip()):
        if part:
            a, b = parse_ports(part)
            out.append(str(a) if a == b else "%d-%d" % (a, b))
    if len(out) > 15:
        raise ApiError("at most 15 ports/ranges per rule")
    return out


def validate_fw_rule(data, cfg, rid=None):
    if not isinstance(data, dict):
        raise ApiError("rule must be an object")
    r = {"id": rid or uuid.uuid4().hex[:8], "enabled": bool(data.get("enabled", True))}
    r["action"] = str(data.get("action", "ACCEPT")).upper()
    if r["action"] not in FW_ACTIONS:
        raise ApiError("action must be ACCEPT, DROP or REJECT")
    r["proto"] = str(data.get("proto", "tcp")).lower()
    if r["proto"] not in FW_PROTOS:
        raise ApiError("protocol must be tcp, udp, icmp or any")
    r["ports"] = fw_ports(data.get("ports")) if r["proto"] in ("tcp", "udp") else []
    if r["proto"] in ("tcp", "udp") and not r["ports"]:
        raise ApiError("give the port(s) for a %s rule, e.g. 80,443 or 8000-8100" % r["proto"])
    src = str(data.get("source", "") or "").strip()
    if src:
        try:
            src = str(ipaddress.ip_network(src, strict=False))
        except ValueError:
            raise ApiError("source must be an IP address or network")
        if src in ("0.0.0.0/0", "::/0"):  # = everyone
            src = ""
    r["source"] = src
    r["comment"] = str(data.get("comment", "") or "").strip()
    if not re.match(r"^[A-Za-z0-9 _.:/@+(),-]{0,50}$", r["comment"]):  # no quotes: it ends up in an iptables comment
        raise ApiError("comment: max 50 chars, letters/digits/space and _.:/@+(),- only")
    if r["action"] != "ACCEPT" and not r["source"] and r["enabled"]:  # never lock the admin out
        vital = {22, 8006, int(cfg.get("port", 8099))}
        covered = set()
        for p in r["ports"] or (["1-65535"] if r["proto"] == "any" else []):
            a, b = parse_ports(p)
            covered |= {x for x in vital if a <= x <= b}
        if covered:
            raise ApiError("a %s rule for everyone on port %s would lock you out - give a source network"
                           % (r["action"], ", ".join(map(str, sorted(covered)))))
    return r


def validate_fw(data, old, cfg):
    f = json.loads(json.dumps(old))
    if "backend" in data:
        if data["backend"] not in ("custom", "pve"):
            raise ApiError("backend must be custom or pve")
        f["backend"] = data["backend"]
    if "policy" in data:
        if data["policy"] not in ("accept", "drop"):
            raise ApiError("policy must be accept or drop")
        f["policy"] = data["policy"]
    for k in ("enabled", "allow_ping"):
        if k in data:
            f[k] = bool(data[k])
    if "rules" in data:
        if not isinstance(data["rules"], list) or len(data["rules"]) > 200:
            raise ApiError("rules must be a list (max 200)")
        f["rules"] = [validate_fw_rule(r, cfg, r.get("id") if isinstance(r, dict) else None) for r in data["rules"]]
    return f


def fw_safety(cfg):
    """Rules the firewall always keeps open (before the user's rules) so the host stays manageable.
    (action, proto, ports, source, why, in-interface)"""
    f = cfg["firewall"]
    ui_src = cfg.get("ui_allow") or [""]
    rules = [("ACCEPT", "tcp", ["22"], "", "safety: SSH"), ("ACCEPT", "tcp", ["8006"], "", "safety: Proxmox UI")]
    rules += [("ACCEPT", "tcp", [str(cfg.get("port", 8099))], s, "safety: pve-gateway UI") for s in ui_src]
    if owns_web_ports(cfg):
        rules.append(("ACCEPT", "tcp", ["80", "443"], "", "safety: domains (nginx)"))
    for r in proxy_rules(cfg):  # nginx on this host takes these connections, so they pass INPUT, not FORWARD
        rules.append(("ACCEPT", "tcp", [r["ext_port"]], r["source"], "safety: PROXY protocol port %s" % r["ext_port"]))
    if os.path.exists("/etc/pve/corosync.conf") and not MOCK:
        rules.append(("ACCEPT", "udp", ["5405-5412"], "", "safety: cluster (corosync)"))
    for t in cfg.get("wireguard", {}).get("tunnels", []):
        if t["enabled"]:
            rules.append(("ACCEPT", "udp", [str(t["port"])], "", "safety: WireGuard %s" % t["name"]))
    if f.get("allow_ping"):
        rules.append(("ACCEPT", "icmp", [], "", "ping"))
    rules = [r + ("",) for r in rules]
    if f.get("enabled"):  # guests on SDN VNets / native DHCP bridges ask the host's dnsmasq for an address
        rules += [("ACCEPT", "udp", ["67"], "", "safety: DHCP on %s" % v, v) for v in sdn_dhcp_vnets()]
        rules += [("ACCEPT", "udp", ["67"], "", "safety: DHCP on %s" % n["bridge"], n["bridge"])
                  for n in cfg.get("dhcp", {}).get("networks", []) if n["enabled"]]
        if cfg.get("dns", {}).get("enabled"):  # the guests' DNS server on this host
            rules += [("ACCEPT", p, ["53"], "", "safety: DNS on %s" % b, b) for b in cfg["dns"]["bridges"] for p in ("udp", "tcp")]
    return rules


def fw_iptables(cfg, v6):
    """iptables-restore payload for the PVEGW_IN chain (one address family)."""
    f = cfg["firewall"]
    out = ["*filter", ":%s - [0:0]" % CH_IN]
    if not f["enabled"]:
        return "\n".join(out + ["COMMIT"]) + "\n"
    out += ["-A %s -i lo -j ACCEPT" % CH_IN, "-A %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT" % CH_IN,
            "-A %s -m conntrack --ctstate INVALID -j DROP" % CH_IN]
    if v6:  # neighbour discovery etc. - IPv6 breaks without it
        out += ["-A %s -p ipv6-icmp -m icmp6 --icmpv6-type %s -j ACCEPT" % (CH_IN, t)
                for t in ("neighbour-solicitation", "neighbour-advertisement", "router-advertisement", "packet-too-big")]

    def emit(action, proto, ports, src, tag, iface=""):
        if src and (":" in src) != v6:
            return
        base = "-A %s" % CH_IN + (" -i %s" % iface if iface else "") + (" -s %s" % src if src else "")
        target = "-j %s" % action + (" --reject-with %s" % ("icmp6-port-unreachable" if v6 else "icmp-port-unreachable")
                                     if action == "REJECT" else "")
        cm = '-m comment --comment "gw:fw:%s"' % tag
        if proto == "icmp":
            out.append("%s -p %s %s %s" % (base, "ipv6-icmp -m icmp6 --icmpv6-type echo-request" if v6 else
                                           "icmp -m icmp --icmp-type echo-request", cm, target))
        elif proto == "any":
            out.append("%s %s %s" % (base, cm, target))
        else:
            out.append("%s -p %s -m multiport --dports %s %s %s" % (base, proto, ",".join(p.replace("-", ":") for p in ports),
                                                                     cm, target))
    for action, proto, ports, src, why, iface in fw_safety(cfg):
        emit(action, proto, ports, src, "safety", iface)
    for r in f["rules"]:
        if r["enabled"]:
            emit(r["action"], r["proto"], r["ports"], r["source"], r["id"])
    if f["policy"] == "drop":
        out.append('-A %s -m comment --comment "gw:fw:policy" -j DROP' % CH_IN)
    return "\n".join(out + ["COMMIT"]) + "\n"


def apply_fw_custom(cfg):
    for v6, restore, ipt in ((False, "iptables-restore", "iptables"), (True, "ip6tables-restore", "ip6tables")):
        rc, out = run([restore, "--noflush"], fw_iptables(cfg, v6))
        if rc != 0:
            return "%s failed: %s" % (restore, out)
        hooked = run([ipt, "-C", "INPUT", "-j", CH_IN], check_only=True)[0] == 0
        if cfg["firewall"]["enabled"] and not hooked:
            rc, out = run([ipt, "-I", "INPUT", "1", "-j", CH_IN])
            if rc != 0:
                return "cannot hook INPUT: %s" % out
        elif not cfg["firewall"]["enabled"] and hooked:
            run([ipt, "-D", "INPUT", "-j", CH_IN])
    return None


def node_name():
    return socket.gethostname().split(".")[0]


def pve_fw_rules():
    """All rules of this node's Proxmox firewall (ordered)."""
    rc, out = sh(["pvesh", "get", "/nodes/%s/firewall/rules" % node_name(), "--output-format", "json"])
    if rc != 0:
        raise ApiError("cannot read the Proxmox firewall rules: %s" % out[-200:], 500)
    try:
        return sorted(json.loads(out), key=lambda r: r.get("pos", 0))
    except ValueError:
        raise ApiError("unexpected answer from pvesh", 500)


def apply_fw_pve(cfg):
    """Replace pve-gateway's rules (comment pvegw:...) at the top of the node firewall, set options."""
    f, node = cfg["firewall"], node_name()
    try:
        ours = [r for r in pve_fw_rules() if str(r.get("comment", "")).startswith("pvegw:")]
    except ApiError as e:
        return str(e)
    for r in sorted(ours, key=lambda r: -r["pos"]):
        rc, out = run(["pvesh", "delete", "/nodes/%s/firewall/rules/%d" % (node, r["pos"])])
        if rc != 0:
            return "cannot delete Proxmox firewall rule %d: %s" % (r["pos"], out)
    wanted = []
    if f["enabled"]:
        wanted = [(a, p, ports, src, "safety: " + why.split(": ", 1)[-1], i) for a, p, ports, src, why, i in fw_safety(cfg)]
        wanted += [(r["action"], r["proto"], r["ports"], r["source"], r["comment"] or r["id"], "") for r in f["rules"] if r["enabled"]]
    for pos, (action, proto, ports, src, why, iface) in enumerate(wanted):
        cmd = ["pvesh", "create", "/nodes/%s/firewall/rules" % node, "--type", "in", "--action", action, "--enable", "1",
               "--pos", str(pos), "--comment", ("pvegw: " + why)[:60]]
        if proto == "icmp":
            cmd += ["--macro", "Ping"]
        elif proto != "any":
            cmd += ["--proto", proto, "--dport", ",".join(p.replace("-", ":") for p in ports)]
        if src:
            cmd += ["--source", src]
        if iface:
            cmd += ["--iface", iface]
        rc, out = run(cmd)
        if rc != 0:
            return "cannot create Proxmox firewall rule (%s): %s" % (why, out[-200:])
    if f["enabled"]:
        for path, opts in (("/nodes/%s/firewall/options" % node, ["--enable", "1"]),
                           ("/cluster/firewall/options", ["--enable", "1", "--policy_in", f["policy"].upper()])):
            rc, out = run(["pvesh", "set", path] + opts)
            if rc != 0:
                return "cannot set Proxmox firewall options: %s" % out[-200:]
    return None


def apply_fw(cfg, old=None):
    """Apply the firewall with the selected backend; when the backend changed, clear the previous one first."""
    if old and old.get("backend") != cfg["firewall"]["backend"]:
        prev = dict(cfg, firewall=dict(old, enabled=False))
        (apply_fw_pve if old["backend"] == "pve" else apply_fw_custom)(prev)
    with LOCK:
        err = (apply_fw_pve if cfg["firewall"]["backend"] == "pve" else apply_fw_custom)(cfg)
    if not err:
        f = cfg["firewall"]
        log("firewall (%s): %s, policy %s, %d rule(s)" % (f["backend"], "on" if f["enabled"] else "off", f["policy"], len(f["rules"])))
    return err


def fw_change(new_cfg, user, dry_run=False):
    """Apply now; an enabled firewall is kept only if confirmed within 60 s (otherwise the previous one comes back)."""
    return txn(new_cfg, user, "firewall change", confirm=("firewall",) if new_cfg["firewall"]["enabled"] else (),
               safety="pre-change", dry_run=dry_run)


def fw_state(cfg):
    f = cfg["firewall"]
    res = {"settings": f, "safety": [{"action": a, "proto": p, "ports": po, "source": s, "why": w, "iface": i}
                                        for a, p, po, s, w, i in fw_safety(cfg)],
           "pending": max(0, int(PENDING["firewall"]["deadline"] - time.time())) if "firewall" in PENDING else 0,
           "templates": {k: v[0] for k, v in FW_TEMPLATES.items()}, "other_rules": [], "pve_enabled": None}
    rc, st = sh(["pve-firewall", "status"])
    res["pve_enabled"] = rc == 0 and "enabled" in st
    if f["backend"] == "pve":
        try:
            res["other_rules"] = [r for r in pve_fw_rules() if not str(r.get("comment", "")).startswith("pvegw:")]
        except ApiError as e:
            res["error"] = str(e)
    return res


def fw_template_rules(name):
    if name == "risky-lan":
        ports = sorted({port for proto, port, scope, proc in exposed_services()
                        if RISKY_PORTS.get(port) or 5900 <= port <= 5999})
        if not ports:
            raise ApiError("no risky services listen on all interfaces right now")
        spec = ",".join(map(str, ports[:15]))
        return [{"action": "ACCEPT", "proto": "tcp", "ports": spec, "source": n, "comment": "risky ports: LAN"} for n in PRIVATE_NETS] + \
               [{"action": "DROP", "proto": "tcp", "ports": spec, "source": "", "comment": "risky ports: not from internet"}]
    if name not in FW_TEMPLATES:
        raise ApiError("unknown template")
    label, rules = FW_TEMPLATES[name]
    return [{"action": a, "proto": p, "ports": ports, "source": src, "comment": label[:40]} for a, p, ports, src in rules]


# --------------------------------------------------------------------------- wireguard

WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")  # base64 of 32 bytes
WG_NAME_RE = re.compile(r"^[a-z][a-z0-9]{0,14}$")
WG_JOB = {"state": None, "msg": ""}


def wg_secret(name, value=None):
    """Read or write <config dir>/wireguard/<name> (0600)."""
    d = os.path.join(CONF_DIR, "wireguard")
    p = os.path.join(d, name)
    if value is None:
        return (_read(p) or "").strip()
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(value.strip() + "\n")
    os.replace(p + ".tmp", p)


def wg_forget(name):
    try:
        os.remove(os.path.join(CONF_DIR, "wireguard", name))
    except OSError:
        pass


def wg_installed():
    return sh(["wg", "--version"])[0] == 0


def wg_genkey():
    rc, priv = run(["wg", "genkey"], check_only=True)
    if rc != 0 or not WG_KEY_RE.match(priv.strip()):
        raise ApiError("cannot generate a WireGuard key (is wireguard-tools installed?)", 500)
    return priv.strip(), wg_pubkey(priv.strip())


def wg_pubkey(priv):
    rc, pub = run(["wg", "pubkey"], data=priv + "\n", check_only=True, secret=True)  # stdin is the private key
    if rc != 0 or not WG_KEY_RE.match(pub.strip()):
        raise ApiError("cannot derive the WireGuard public key", 500)
    return pub.strip()


WG_LOCK = threading.RLock()  # one WireGuard operation at a time (API, restore, startup, auto-recovery)
WG_STATE = {}    # tunnel name -> last apply {"t", "ok", "action", "error", "rollback", "by", "reason"}
WG_RECOVER = {}  # tunnel name -> {"tries": [timestamps], "next": time, "gave_up": bool}
WG_RECOVER_DELAYS = (60, 300, 900, 3600)
WG_RECOVER_MAX = 6  # attempts per 24 h, then it stops and alerts
WG_MARK = "# pve-gateway managed tunnel "


def wg_conf_path(t):
    p = "/etc/wireguard/%s.conf" % (t if isinstance(t, str) else t["name"])
    return MOCK.path_for(p) if MOCK else p


def wg_conf_owner(name):
    """Who owns /etc/wireguard/<name>.conf: a tunnel id (our marker), "legacy" (written by an older pve-gateway),
    "foreign" (hand-made or another tool) or None (no file)."""
    text = _read(wg_conf_path(name))
    if text is None:
        return None
    m = re.search(r"^%s([0-9a-f]+)" % re.escape(WG_MARK), text, re.M)
    if m:
        return m.group(1)
    return "legacy" if "# Generated by pve-gateway" in text else "foreign"


def wg_owned_by(name, tid):
    return wg_conf_owner(name) in (None, "legacy", tid)


def wg_link_exists(name):
    return sh(["ip", "-o", "link", "show", "dev", name])[0] == 0


def wg_listen_port(name):
    rc, out = sh(["wg", "show", name, "listen-port"])
    return int(out.strip()) if rc == 0 and out.strip().isdigit() else None


def wg_udp_port_user(port, name):
    """Who else listens on UDP <port>: a program name, "another socket", or None (free, or this tunnel itself)."""
    rc, out = sh(["ss", "-Hlunp"])
    for line in out.splitlines() if rc == 0 else []:
        if re.search(r":%d\s" % port, line + " "):
            if wg_listen_port(name) == port:
                return None
            m = re.search(r'\(\("([^"]+)"', line)
            return m.group(1) if m else "another socket (a WireGuard interface or a kernel service)"
    return None


def wg_free_name(cfg):
    taken = {t["name"] for t in cfg["wireguard"]["tunnels"]}
    return next(n for n in ("wg%d" % i for i in range(100))
                if n not in taken and wg_conf_owner(n) in (None, "legacy") and not wg_link_exists(n))


def ipv6_disabled():
    return (_read("/proc/sys/net/ipv6/conf/all/disable_ipv6") or "0").strip() == "1"


def wg_module_ok():
    if not MOCK and os.path.isdir("/sys/module/wireguard"):
        return True
    return sh(["modprobe", "-n", "-q", "wireguard"])[0] == 0


def fmt_age(sec):
    """Short duration for status texts: 45 s, 12 min, 3 h, 2 d."""
    sec = int(sec)
    return "%d s" % sec if sec < 90 else "%d min" % (sec // 60) if sec < 5400 else "%d h" % (sec // 3600) if sec < 172800 \
        else "%d d" % (sec // 86400)


def wg_managed_names(cfg, extra=()):
    return {t["name"] for t in cfg["wireguard"]["tunnels"]} | set(extra)


def wg_defaults(cfg):
    """Suggestions for a new tunnel: a free 10.99.x.0/24, port 51820, the public endpoint, guest networks."""
    used = [ipaddress.ip_network(n["network"]) for n in host_networks()]
    used += [ipaddress.ip_interface(t["address"]).network for t in cfg["wireguard"]["tunnels"]]
    sub = next(n for n in ipaddress.ip_network("10.99.0.0/16").subnets(new_prefix=24) if not any(n.overlaps(u) for u in used))
    ports = {t["port"] for t in cfg["wireguard"]["tunnels"]}
    nets = host_networks()
    pub = [n["ip"] for n in nets if n["public"]] or [n["ip"] for n in nets if n["wan"]]
    managed = wg_managed_names(cfg)
    return {"name": wg_free_name(cfg), "address": "%s/24" % next(sub.hosts()),
            "port": next(p for p in range(51820, 52000) if p not in ports and not wg_udp_port_user(p, "")),
            "endpoint": pub[0] if pub else "",
            "client_routes": [n["network"] for n in nets if not n["public"] and not n["wan"] and n["iface"] not in managed]}


def validate_wg_tunnel(data, others, cfg, tid=None, checks=True):
    """checks=False (loading the saved config) only normalises: a running tunnel must never be dropped because its
    own interface or port now shows up on the host."""
    t = {"id": tid or uuid.uuid4().hex[:8], "enabled": bool(data.get("enabled", True)), "nat": bool(data.get("nat", True))}
    t["name"] = str(data.get("name", "")).strip()
    if not WG_NAME_RE.match(t["name"]):
        raise ApiError("interface name: lowercase letters/digits, e.g. wg0")
    try:
        itf = ipaddress.IPv4Interface(str(data.get("address", "")).strip())
    except ValueError:
        raise ApiError("tunnel address must be like 10.99.0.1/24")
    if itf.network.prefixlen > 30 or itf.ip in (itf.network.network_address, itf.network.broadcast_address):
        raise ApiError("tunnel address: a host address in a /30 or bigger network, e.g. 10.99.0.1/24")
    t["address"] = str(itf)
    try:
        t["port"] = int(data.get("port", 51820))
    except (TypeError, ValueError):
        raise ApiError("port must be a number")
    if not 1 <= t["port"] <= 65535:
        raise ApiError("port out of range")
    t["endpoint"] = str(data.get("endpoint", "") or "").strip().lower()
    if t["endpoint"] and not (HOSTNAME_RE.match(t["endpoint"]) or _is_ip(t["endpoint"])):
        raise ApiError("endpoint: this host's public hostname or IP that clients connect to")
    t["client_routes"] = parse_networks(data.get("client_routes", []))
    t["dns"] = [x for x in _as_list(data.get("dns", [])) if x.strip()]
    if any(not _is_ip(x) for x in t["dns"]):
        raise ApiError("DNS servers must be IP addresses")
    t["peers"] = []
    if not checks:
        return t
    for o in others:
        if o["name"] == t["name"]:
            raise ApiError("a tunnel named %s already exists" % t["name"])
        if o["port"] == t["port"]:
            raise ApiError("port %d is used by tunnel %s" % (t["port"], o["name"]))
        if ipaddress.ip_interface(o["address"]).network.overlaps(itf.network):
            raise ApiError("%s overlaps tunnel %s" % (itf.network, o["name"]))
    known = next((x for x in cfg["wireguard"]["tunnels"] if x["id"] == t["id"]), None)
    if not known or known["name"] != t["name"]:  # a name new to pve-gateway: never take over someone else's interface
        if not wg_owned_by(t["name"], t["id"]):
            raise ApiError("/etc/wireguard/%s.conf exists and isn't managed by pve-gateway - pick another name" % t["name"])
        if wg_conf_owner(t["name"]) is None and wg_link_exists(t["name"]):
            raise ApiError("interface %s already exists on this host and isn't managed by pve-gateway - pick another name"
                           % t["name"])
    managed = wg_managed_names(cfg, [t["name"]] + [o["name"] for o in others])
    for n in host_networks():
        if n["iface"] not in managed and ipaddress.ip_network(n["network"]).overlaps(itf.network):
            raise ApiError("%s overlaps the host network on %s - pick another subnet" % (itf.network, n["iface"]))
    who = wg_udp_port_user(t["port"], known["name"] if known else t["name"])
    if who:
        raise ApiError("UDP port %d is already in use on this host (%s) - pick another port" % (t["port"], who))
    return t


def validate_wg_peer(data, tunnel, pid=None, others=(), checks=True):
    """others: the other tunnels (their networks and routes must not overlap this peer's).
    checks=False when loading the saved config (see validate_wg_tunnel)."""
    p = {"id": pid or uuid.uuid4().hex[:8], "enabled": bool(data.get("enabled", True)), "psk": bool(data.get("psk", True))}
    p["name"] = str(data.get("name", "")).strip()
    if not p["name"] or not NAME_RE.match(p["name"]):
        raise ApiError("name: 1-40 chars, letters/digits/space/_.:/@+- only")
    p["kind"] = "site" if data.get("kind") == "site" else "device"
    net = ipaddress.ip_interface(tunnel["address"]).network
    taken = {ipaddress.ip_interface(tunnel["address"]).ip} | {ipaddress.ip_interface(x["address"]).ip
                                                             for x in tunnel["peers"] if x["id"] != p["id"]}
    addr = str(data.get("address", "") or "").strip()
    if not addr:  # next free address in the tunnel
        ip = next((h for h in net.hosts() if h not in taken), None)
        if ip is None:
            raise ApiError("the tunnel subnet is full")
    else:
        try:
            ip = ipaddress.IPv4Interface(addr if "/" in addr else addr + "/32").ip
        except ValueError:
            raise ApiError("address must be an IP in %s" % net)
        # loading the saved config (checks=False) keeps a peer even if its address no longer fits the tunnel
        if checks and (ip not in net or ip in taken or ip in (net.network_address, net.broadcast_address)):
            raise ApiError("%s is not a free address in %s" % (ip, net))
    p["address"] = "%s/32" % ip
    p["allowed_ips"] = parse_networks(data.get("allowed_ips", [])) if p["kind"] == "site" else []
    p["public_key"] = str(data.get("public_key", "") or "").strip()
    if p["kind"] == "site" and not WG_KEY_RE.match(p["public_key"]):
        raise ApiError("paste the site's WireGuard public key (44 characters ending in =)")
    p["endpoint"] = str(data.get("endpoint", "") or "").strip()
    if p["endpoint"]:
        host, _, port = p["endpoint"].rpartition(":")
        if not port.isdigit() or not 1 <= int(port) <= 65535 or not (HOSTNAME_RE.match(host.lower()) or _is_ip(host.strip("[]"))):
            raise ApiError("endpoint must be host:port, e.g. office.example.com:51820")
    try:
        p["keepalive"] = int(data.get("keepalive", 25 if p["kind"] == "device" else 0) or 0)
    except (TypeError, ValueError):
        raise ApiError("keepalive must be seconds")
    if not 0 <= p["keepalive"] <= 3600:
        raise ApiError("keepalive: 0-3600 seconds")
    for o in tunnel["peers"]:
        if o["id"] != p["id"] and p["public_key"] and o["public_key"] == p["public_key"]:
            raise ApiError("this public key is already used by peer %s" % o["name"])
    if checks:
        wg_check_allowed_ips(p, tunnel, others)
    return p


def wg_check_allowed_ips(p, tunnel, others):
    """A site's networks become routes into the tunnel (wg-quick: ip route add <net> dev <tunnel>). Overlaps make that
    fail (RTNETLINK answers: File exists -> wg-quick exits 2 and removes the interface) or take a network away from
    the host, so they are refused here instead."""
    tnet = ipaddress.ip_interface(tunnel["address"]).network
    managed = {tunnel["name"]} | {o["name"] for o in others}
    routes = None
    for s in p["allowed_ips"]:
        n = ipaddress.ip_network(s)
        if n.version == 6:
            if ipv6_disabled():
                raise ApiError("%s is IPv6, but IPv6 is turned off on this host" % n)
            continue
        if n.prefixlen == 0:
            raise ApiError("a site's networks can't include the default route (0.0.0.0/0) - list its LAN subnets")
        if n.overlaps(tnet):
            raise ApiError("%s overlaps the tunnel network %s" % (n, tnet))
        for o in tunnel["peers"]:
            if o["id"] != p["id"]:
                for x in [o["address"]] + o["allowed_ips"]:
                    if ipaddress.ip_network(x).version == 4 and n.overlaps(ipaddress.ip_network(x)):
                        raise ApiError("%s overlaps %s of peer %s" % (n, x, o["name"]))
        for ot in others:
            if n.overlaps(ipaddress.ip_interface(ot["address"]).network):
                raise ApiError("%s overlaps tunnel %s" % (n, ot["name"]))
            for o in ot["peers"]:
                for x in o["allowed_ips"]:
                    if ipaddress.ip_network(x).version == 4 and n.overlaps(ipaddress.ip_network(x)):
                        raise ApiError("%s overlaps %s of peer %s on tunnel %s" % (n, x, o["name"], ot["name"]))
        for h in host_networks():
            if h["iface"] not in managed and n.overlaps(ipaddress.ip_network(h["network"])):
                raise ApiError("%s overlaps the host network %s on %s - routing it into the tunnel would cut it off"
                               % (n, h["network"], h["iface"]))
        if routes is None:
            rc, out = sh(["ip", "-4", "route"])
            routes = out.splitlines() if rc == 0 else []
        for line in routes:
            f = line.split()
            dev = f[f.index("dev") + 1] if "dev" in f else ""
            dst = f[0] if f and f[0] != "default" else ""
            if dst and dev not in managed and ipaddress.ip_network(dst if "/" in dst else dst + "/32") == n:
                raise ApiError("a route to %s already exists (dev %s) - wg-quick would fail with "
                               "'RTNETLINK answers: File exists'" % (n, dev))


def wg_server_conf(t):
    out = [WG_MARK + t["id"], "# Generated by pve-gateway %s - managed in the web UI (VPN tab); changes here are overwritten."
           % VERSION, "[Interface]", "Address = %s" % t["address"], "ListenPort = %d" % t["port"],
           "PrivateKey = %s" % wg_secret(t["id"] + ".key")]
    for p in t["peers"]:
        if not p["enabled"] or not p["public_key"]:
            continue
        out += ["", "# %s (%s)" % (p["name"], p["kind"]), "[Peer]", "PublicKey = %s" % p["public_key"]]
        psk = wg_secret(p["id"] + ".psk") if p["psk"] else ""
        if psk:
            out.append("PresharedKey = %s" % psk)
        out.append("AllowedIPs = %s" % ", ".join([p["address"]] + p["allowed_ips"]))
        if p["endpoint"]:
            out.append("Endpoint = %s" % p["endpoint"])
        if p["keepalive"] and p["kind"] == "site":
            out.append("PersistentKeepalive = %d" % p["keepalive"])
    return "\n".join(out) + "\n"


def wg_client_conf(t, p):
    priv = wg_secret(p["id"] + ".key")
    if not priv:
        raise ApiError("this device's private key isn't stored (it was created elsewhere) - nothing to download", 404)
    net = str(ipaddress.ip_interface(t["address"]).network)
    endpoint = t["endpoint"] or wg_defaults(STATE["cfg"])["endpoint"]
    out = ["# %s - WireGuard config from pve-gateway (tunnel %s)" % (p["name"], t["name"]), "[Interface]",
           "PrivateKey = %s" % priv, "Address = %s" % p["address"]]
    if t["dns"]:
        out.append("DNS = %s" % ", ".join(t["dns"]))
    out += ["", "[Peer]", "PublicKey = %s" % t["public_key"]]
    psk = wg_secret(p["id"] + ".psk") if p["psk"] else ""
    if psk:
        out.append("PresharedKey = %s" % psk)
    out += ["Endpoint = %s:%d" % (("[%s]" % endpoint) if ":" in endpoint else endpoint, t["port"]),
            "AllowedIPs = %s" % ", ".join([net] + t["client_routes"]),
            "PersistentKeepalive = %d" % (p["keepalive"] or 25)]
    return "\n".join(out) + "\n"


def wg_is_up(name):
    return sh(["wg", "show", name])[0] == 0


def wg_unit(name):
    return "wg-quick@%s" % name


def wg_unit_state(name):
    rc, out = sh(["systemctl", "is-active", wg_unit(name)])
    lines = out.strip().splitlines()
    return lines[-1].strip() if lines and not lines[-1].startswith("(") else ("active" if rc == 0 else "inactive")


def wg_unit_settled(name):
    """At boot systemd may be starting wg-quick@<name> right now: wait for it instead of starting it a second time
    (that fails with "wg0 already exists")."""
    st = wg_unit_state(name)
    for _ in range(20):
        if st not in ("activating", "deactivating", "reloading"):
            break
        time.sleep(0.5)
        st = wg_unit_state(name)
    return st


def wg_journal(name):
    rc, out = sh(["journalctl", "-u", wg_unit(name), "-n", "12", "--no-pager", "-o", "cat"])
    return scrub(out).strip() if rc == 0 else ""


def wg_write_conf(path, text):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def wg_record(name, ok, action, user, reason, error="", rollback=""):
    WG_STATE[name] = {"t": time.time(), "ok": ok, "action": action, "error": scrub(error)[-500:], "rollback": rollback,
                      "by": user, "reason": reason}
    if ok:
        WG_RECOVER.pop(name, None)
    log("wireguard %s: %s %s (by %s, %s)%s%s" % (name, action, "done" if ok else "FAILED", user, reason,
                                                ": " + scrub(error)[-300:] if error else "",
                                                "; rollback: " + rollback if rollback else ""), "info" if ok else "error")


def wg_diff(old, t):
    """What changed in a tunnel, without keys (for the log)."""
    if old is None:
        return ["new tunnel %s %s UDP %d" % (t["name"], t["address"], t["port"])]
    out = ["%s %s -> %s" % (k, old[k], t[k]) for k in ("name", "address", "port", "enabled", "nat", "endpoint", "dns",
                                                         "client_routes") if old.get(k) != t.get(k)]
    op, np_ = {p["id"]: p for p in old["peers"]}, {p["id"]: p for p in t["peers"]}
    out += ["+peer %s" % np_[i]["name"] for i in np_ if i not in op]
    out += ["-peer %s" % op[i]["name"] for i in op if i not in np_]
    for i in set(op) & set(np_):
        ch = [k for k in ("name", "address", "allowed_ips", "endpoint", "keepalive", "enabled") if op[i].get(k) != np_[i].get(k)]
        if op[i].get("public_key") != np_[i].get("public_key"):
            ch.append("public key")
        if ch:
            out.append("~peer %s (%s)" % (np_[i]["name"], ", ".join(ch)))
    return out


def wg_needs_restart(old, t):
    """wg syncconf changes keys, port and peers; the address is wg-quick's part and needs a restart.
    (The tunnel's DNS only goes into client configs.)"""
    return old is None or old["address"] != t["address"]


def wg_stop(name):
    """Stop through systemd; an interface started outside it (older pve-gateway versions ran wg-quick up directly)
    is taken down with wg-quick. Returns an error or None."""
    if wg_unit_settled(name) in ("active", "failed"):
        rc, out = run(["systemctl", "stop", wg_unit(name)], timeout=60)
        if rc != 0:
            return "systemctl stop %s failed: %s" % (wg_unit(name), scrub(out))
    if wg_is_up(name):
        rc, out = run(["wg-quick", "down", name], timeout=60)
        if rc != 0:
            return "wg-quick down %s failed: %s" % (name, scrub(out))
    return None


def wg_start(name, restart=False):
    """Start (or restart) one tunnel through systemd, the single owner of the interface. Returns an error or None."""
    st = wg_unit_settled(name)
    if wg_is_up(name) and st != "active":  # running outside systemd: hand it over instead of failing on "already exists"
        rc, out = run(["wg-quick", "down", name], timeout=60)
        if rc != 0:
            return "wg-quick down %s failed: %s" % (name, scrub(out))
        st = "inactive"
    if st == "failed":
        run(["systemctl", "reset-failed", wg_unit(name)], check_only=True)
    if st == "active" and not restart and wg_is_up(name):
        return None  # already running: never start it twice
    rc, out = run(["systemctl", "restart" if st == "active" else "start", wg_unit(name)], timeout=60)
    if rc != 0 or not wg_is_up(name):
        detail = wg_journal(name) or scrub(out)
        return (detail or "the interface did not come up")[-600:]
    return None


def wg_sync(name):
    """Apply peers / keys / port to a running interface without dropping sessions. Returns an error or None."""
    rc, stripped = run(["wg-quick", "strip", name], check_only=True, secret=True)
    if rc != 0 or "[Interface]" not in stripped:
        return "wg-quick strip failed (exit %d): %s" % (rc, scrub(stripped)[-300:])
    tmp = os.path.join(os.path.dirname(wg_conf_path(name)), ".%s.strip" % name)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(stripped + "\n")
        rc, out = run(["wg", "syncconf", name, tmp], secret=True)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
    return None if rc == 0 else "wg syncconf failed (exit %d): %s" % (rc, scrub(out)[-300:])


def wg_wanted_routes(t):
    return {str(ipaddress.ip_network(x)) for p in t["peers"] if p["enabled"] and p["public_key"]
            for x in [p["address"]] + p["allowed_ips"] if ipaddress.ip_network(x).version == 4}


def wg_routes(name):
    """IPv4 routes through the interface, without its own connected network."""
    rc, out = sh(["ip", "-4", "route", "show", "dev", name])
    res = set()
    for line in out.splitlines() if rc == 0 else []:
        f = line.split()
        if f and "proto kernel" not in line and f[0] != "default":
            res.add(str(ipaddress.ip_network(f[0] if "/" in f[0] else f[0] + "/32", strict=False)))
    return res


def wg_reconcile_routes(t):
    """wg syncconf doesn't touch routes: add the AllowedIPs routes that are missing and drop the ones no peer has any
    more - only on this tunnel's own interface. Returns an error or None."""
    want, have = wg_wanted_routes(t), wg_routes(t["name"])
    errs = []
    for n in sorted(want - have):
        rc, out = run(["ip", "-4", "route", "replace", n, "dev", t["name"]])
        if rc != 0:
            errs.append("route %s: %s" % (n, out))
    for n in sorted(have - want):
        rc, out = run(["ip", "-4", "route", "del", n, "dev", t["name"]])
        if rc != 0:
            errs.append("route %s: %s" % (n, out))
    return "; ".join(errs) or None


def wg_rollback(name, previous, was_up):
    """Put back the config that was there before and bring the tunnel back to its previous state. Returns a status."""
    path = wg_conf_path(name)
    if previous is None:
        err = wg_stop(name) if wg_is_up(name) else None
        return "new tunnel, nothing to restore; its config stays in /etc/wireguard/%s.conf for inspection%s" % (
            name, " (stop failed: %s)" % err if err else "")
    wg_write_conf(path, previous)
    if not was_up:
        err = wg_stop(name) if wg_is_up(name) else None
        return "previous config restored, the tunnel stays down as before" + (" (stop failed: %s)" % err if err else "")
    err = wg_sync(name) if wg_is_up(name) else wg_start(name)
    if err:
        return "previous config restored, but the tunnel did not come back: %s" % err[-300:]
    return "previous config restored and the tunnel is up again"


def wg_apply_one(t, old, user, reason):
    """Bring one tunnel to the wanted state, touching it only if something changed. Returns an error or None."""
    name, path = t["name"], wg_conf_path(t)
    if not wg_owned_by(name, t["id"]):
        err = "/etc/wireguard/%s.conf isn't managed by pve-gateway - not touching it (rename the tunnel)" % name
        wg_record(name, False, "apply", user, reason, err)
        return "WireGuard %s: %s" % (name, err)
    text, current = wg_server_conf(t), _read(path)
    up = wg_is_up(name)
    if DRY_RUN:
        log("[dry-run] wireguard %s: would %s (%s)" % (name, "update" if current != text else "keep", ", ".join(wg_diff(old, t))))
        return None
    if not t["enabled"]:
        if current != text:
            wg_write_conf(path, text)
        if up or wg_unit_state(name) == "active":
            err = wg_stop(name)
            wg_record(name, not err, "stop", user, reason, err or "")
            if err:
                return "WireGuard %s: %s" % (name, err)
        run(["systemctl", "disable", wg_unit(name)], check_only=True)
        return None
    if current == text and up:  # unchanged and running: never restart it
        err = wg_reconcile_routes(t)
        if err:
            log("wireguard %s: %s" % (name, err), "warn")
        return None
    if not wg_module_ok():
        err = "the wireguard kernel module is not available - run: modprobe wireguard (and check the running kernel)"
        wg_record(name, False, "start", user, reason, err)
        return "WireGuard %s: %s" % (name, err)
    if current is not None and current != text:
        wg_write_conf(path + ".prev", current)  # kept for a manual look as well as for the rollback below
    wg_write_conf(path, text)
    prev = old
    if prev is None and up and current:  # e.g. an adopted tunnel: already running with this address -> sync, no restart
        if next((a.strip() for a in wg_parse_conf(current)[0].get("address", "").split(",") if "." in a), "") == t["address"]:
            prev = t
    action = "restart" if up and wg_needs_restart(prev, t) else "sync" if up else "start"
    if action == "sync":
        err = wg_sync(name)
        untouched = bool(err) and err.startswith("wg-quick strip")  # syncconf never ran: the tunnel kept running as it was
        err = err or wg_reconcile_routes(t)
    else:
        err, untouched = wg_start(name, restart=up), False
    diff = ", ".join(wg_diff(old, t))
    if err and untouched:
        wg_write_conf(path, current)
        rb = "previous config restored; the running tunnel was not changed"
        wg_record(name, False, action + (" (%s)" % diff if diff else ""), user, reason, err, rb)
        return "WireGuard %s: %s - %s" % (name, err[-300:], rb)
    if err:
        rb = wg_rollback(name, current, up)
        wg_record(name, False, action + (" (%s)" % diff if diff else ""), user, reason, err, rb)
        return "WireGuard %s: %s - %s" % (name, err[-300:], rb)
    rc, out = run(["systemctl", "enable", wg_unit(name)], check_only=True)  # comes back after a reboot
    if rc != 0:
        log("wireguard %s: systemctl enable failed: %s" % (name, out), "warn")
    wg_record(name, True, action + (" (%s)" % diff if diff else ""), user, reason)
    return None


def wg_remove(t, user, why):
    """Stop a tunnel pve-gateway no longer has and set its config aside. Unmanaged ones are never touched."""
    name = t["name"]
    if not wg_owned_by(name, t["id"]):
        log("wireguard %s: not removing it - /etc/wireguard/%s.conf isn't managed by pve-gateway" % (name, name), "warn")
        return None
    err = wg_stop(name)
    if err:
        wg_record(name, False, "remove", user, why, err, "its config is kept")
        return "WireGuard %s: could not stop it: %s" % (name, err)
    run(["systemctl", "disable", wg_unit(name)], check_only=True)
    path = wg_conf_path(name)
    if os.path.exists(path):
        os.replace(path, path + ".removed")  # 0600, out of wg-quick's way, recoverable by hand
    if os.path.exists(path + ".prev"):
        os.remove(path + ".prev")
    wg_record(name, True, "remove (interface deleted: %s)" % why, user, why)
    return None


def apply_wg(cfg, old=None, user="system", reason="config change", only=None):
    """Write /etc/wireguard/<name>.conf (0600) and bring each tunnel to its wanted state through systemd.
    Tunnels are independent: one that fails is rolled back and reported, the others are still applied.
    Peer changes are synced in place (sessions stay up). With old given, tunnels that are the same in both are not
    touched at all; without it (startup) every tunnel is checked, and running unchanged ones are left alone.
    only: apply just these tunnel ids, changed or not (auto-recovery). Returns an error string or None."""
    new_ts = cfg["wireguard"]["tunnels"]
    old_ts = (old or {}).get("wireguard", {}).get("tunnels", [])
    if not new_ts and not old_ts:
        return None
    if not wg_installed():
        return "wireguard-tools is not installed - click Install or run: apt install wireguard-tools"
    with WG_LOCK:
        errors, old_by, new_by = [], {t["id"]: t for t in old_ts}, {t["id"]: t for t in new_ts}
        if only is None:
            for ot in old_ts:
                nt = new_by.get(ot["id"])
                if not nt or nt["name"] != ot["name"]:
                    err = wg_remove(ot, user, "tunnel deleted" if not nt else "renamed to %s" % nt["name"])
                    if err:
                        errors.append(err)
        for t in new_ts:
            if only is not None and t["id"] not in only:
                continue
            if only is None and old is not None and old_by.get(t["id"]) == t:
                continue  # unchanged: a change to another tunnel (or to DHCP / NAT / nginx / firewall) never touches it
            try:
                err = wg_apply_one(t, old_by.get(t["id"]), user, reason)
            except OSError as e:
                err = "WireGuard %s: %s" % (t["name"], e)
                wg_record(t["name"], False, "apply", user, reason, str(e))
            if err:
                errors.append(err)
        return "; ".join(errors) or None


def wg_status(t):
    """{"up", "peers": {public_key: {"endpoint", "handshake", "rx", "tx", "online"}}}"""
    rc, out = sh(["wg", "show", t["name"], "dump"])
    res = {"up": rc == 0, "peers": {}}
    for line in out.splitlines()[1:] if rc == 0 else []:
        f = line.split("\t")
        if len(f) >= 8:
            hs = int(f[4]) if f[4].isdigit() else 0
            res["peers"][f[0]] = {"endpoint": "" if f[2] == "(none)" else f[2], "handshake": hs,
                                  "rx": int(f[5]) if f[5].isdigit() else 0, "tx": int(f[6]) if f[6].isdigit() else 0,
                                  "online": bool(hs) and time.time() - hs < 180}
    return res


def wg_health(t):
    """[{"name", "status", "detail"}] for one tunnel. A missing handshake is only information: peers that are offline
    are normal, and never a reason to restart a working tunnel."""
    name, res = t["name"], []

    def add(item, status, detail=""):
        res.append({"name": item, "status": status, "detail": detail})
    owner = wg_conf_owner(name)
    add("config file", "ok" if owner in (t["id"], "legacy") else "fail",
        "/etc/wireguard/%s.conf" % name if owner in (t["id"], "legacy") else
        "missing - save the tunnel again to rewrite it" if owner is None else "not managed by pve-gateway")
    if t["enabled"]:
        rc, link = sh(["ip", "-o", "link", "show", "dev", name])
        if rc != 0:
            add("interface", "fail", "missing - check the last apply below and: journalctl -u wg-quick@%s" % name)
        else:
            flags = re.search(r"<([^>]*)>", link)
            admin = flags and "UP" in flags.group(1).split(",")
            add("interface", "ok" if admin else "fail", "up" if admin else "administratively down - run: ip link set %s up" % name)
            port = wg_listen_port(name)
            add("listen port", "ok" if port == t["port"] else "fail", "UDP %d" % t["port"] if port == t["port"] else
                "listening on %s, expected %d - save the tunnel again" % (port, t["port"]))
            missing = wg_wanted_routes(t) - wg_routes(name)
            add("routes", "fail" if missing else "ok", "missing: %s - save the tunnel again" % ", ".join(sorted(missing))
                if missing else "%d route(s) into the tunnel" % len(wg_wanted_routes(t)))
            stt = wg_status(t)
            online = sum(1 for x in stt["peers"].values() if x["online"])
            add("handshakes", "info", "%d/%d peers with a handshake in the last 3 minutes" % (online, len(t["peers"])))
        unit = wg_unit_state(name)
        add("systemd unit", "ok" if unit == "active" else "warn", "wg-quick@%s %s" % (name, unit))
    else:
        add("state", "info", "disabled")
    last = WG_STATE.get(name)
    if last:
        add("last apply", "ok" if last["ok"] else "fail", "%s %s ago by %s (%s)%s%s" % (
            last["action"], fmt_age(time.time() - last["t"]), last["by"], last["reason"],
            " - " + last["error"] if last["error"] else "", " - rollback: " + last["rollback"] if last["rollback"] else ""))
    r = WG_RECOVER.get(name)
    if r and r["tries"]:
        add("auto-recovery", "fail" if r["gave_up"] else "warn", "gave up after %d attempts in 24 h - fix the cause, then "
            "save the tunnel" % len(r["tries"]) if r["gave_up"] else "%d attempt(s) in 24 h, next in %s"
            % (len(r["tries"]), fmt_age(max(0, r["next"] - time.time()))))
    return res


def wg_recover_tick():
    """Watchdog: bring back an enabled tunnel whose interface vanished, with a growing pause between tries and a daily
    limit - never a restart loop, and never because of missing handshakes."""
    cfg = STATE["cfg"]
    if not cfg["wireguard"].get("auto_recover") or DRY_RUN:
        return
    now = time.time()
    for t in cfg["wireguard"]["tunnels"]:
        if not t["enabled"]:
            continue
        name = t["name"]
        r = WG_RECOVER.setdefault(name, {"tries": [], "next": 0, "gave_up": False})
        if wg_is_up(name) or wg_unit_state(name) in ("activating", "deactivating", "reloading"):
            continue
        r["tries"] = [x for x in r["tries"] if now - x < 86400]
        if r["gave_up"] or now < r["next"]:
            continue
        if len(r["tries"]) >= WG_RECOVER_MAX:
            r["gave_up"] = True
            log("wireguard %s: auto-recovery gave up after %d attempts in 24 h" % (name, len(r["tries"])), "error")
            send_alert("WireGuard %s is down" % name, "Auto-recovery gave up after %d attempts in 24 hours. "
                       "Check: journalctl -u wg-quick@%s" % (len(r["tries"]), name))
            continue
        if not WG_LOCK.acquire(blocking=False):  # someone is changing WireGuard right now
            continue
        try:
            r["tries"].append(now)
            r["next"] = now + WG_RECOVER_DELAYS[min(len(r["tries"]) - 1, len(WG_RECOVER_DELAYS) - 1)]
            apply_wg(cfg, cfg, "watchdog", "auto-recovery: interface %s is down" % name, only={t["id"]})
            if name in WG_RECOVER:  # still failing (a success clears it)
                WG_RECOVER[name] = r
        finally:
            WG_LOCK.release()


def wg_install():
    if WG_JOB.get("state") == "pending":
        return
    WG_JOB.update(state="pending", msg="installing wireguard-tools ...")

    def job():
        rc, out = run(["apt-get", "install", "-y", "-q", "wireguard-tools"], timeout=600)
        WG_JOB.update(state="ok" if rc == 0 else "error",
                      msg="wireguard-tools installed" if rc == 0 else "apt-get install failed: %s" % out[-300:])

    threading.Thread(target=job, daemon=True).start()


def wg_parse_conf(text):
    """A wg-quick config -> ({interface key: value}, [peer dicts]); keys lowercased. A "# name (device|site)" comment
    right before [Peer] (as pve-gateway writes it) is kept as "_comment"."""
    iface, peers, cur, comment = {}, [], None, None
    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("#"):
            m = re.match(r"^#\s*(.+?)\s*\((device|site)\)\s*$", s)
            comment = m.groups() if m else comment
            continue
        if s.lower() == "[interface]":
            cur = iface
        elif s.lower() == "[peer]":
            cur = {"_comment": comment}
            peers.append(cur)
            comment = None
        elif cur is not None and "=" in s:
            k, _, v = s.partition("=")
            cur[k.strip().lower()] = v.strip()
    return iface, peers


def wg_host_names():
    """WireGuard interfaces that exist on this host: running ones and /etc/wireguard/*.conf."""
    names = set()
    d = host_path("/etc/wireguard")
    for f in os.listdir(d) if os.path.isdir(d) else []:
        if f.endswith(".conf") and WG_NAME_RE.match(f[:-5]):
            names.add(f[:-5])
    rc, out = sh(["wg", "show", "interfaces"])
    if rc == 0:
        names |= {n for n in out.split() if WG_NAME_RE.match(n)}
    return names


def wg_orphans(cfg):
    """Tunnels on the host that are not in pve-gateway's config. Version 1.15 and older dropped a running tunnel from
    the config when the service restarted (its own interface looked like a conflicting network) - the interface kept
    running, the VPN tab no longer showed it. Those carry pve-gateway's header and can be adopted back."""
    known = {t["name"] for t in cfg["wireguard"]["tunnels"]}
    out = []
    for n in sorted(wg_host_names() - known):
        owner = wg_conf_owner(n)
        iface, peers = wg_parse_conf(_read(wg_conf_path(n)))
        origin = "no-config" if owner is None else owner if owner in ("legacy", "foreign") else "pve-gateway"
        out.append({"name": n, "up": wg_is_up(n), "origin": origin, "peers": len(peers),
                    "address": iface.get("address", "").split(",")[0].strip(), "port": iface.get("listenport", ""),
                    "adoptable": origin in ("pve-gateway", "legacy") and bool(WG_KEY_RE.match(iface.get("privatekey", "")))})
    return out


def wg_adopt(cfg, name):
    """Rebuild a tunnel entry from its running config (written by pve-gateway). Peer private keys still stored in
    <config dir>/wireguard are matched by public key, so device configs can be downloaded again.
    -> (tunnel, {secret file: previous content or None}) - the caller restores the files if saving fails."""
    o = next((x for x in wg_orphans(cfg) if x["name"] == name), None)
    if not o:
        raise ApiError("no WireGuard interface %s outside pve-gateway's list" % name, 404)
    if not o["adoptable"]:
        raise ApiError("%s was not created by pve-gateway (or has no private key in its config) - it is left alone" % name)
    iface, peers = wg_parse_conf(_read(wg_conf_path(name)))
    tunnels = cfg["wireguard"]["tunnels"]
    owner = wg_conf_owner(name)
    used = {t["id"] for t in tunnels} | {p["id"] for t in tunnels for p in t["peers"]}
    tid = owner if owner not in ("legacy", "foreign", None) and owner not in used else None
    addr = next((a.strip() for a in iface.get("address", "").split(",") if "." in a), "")
    t = validate_wg_tunnel({"name": name, "address": addr, "port": iface.get("listenport") or 51820, "nat": True},
                           tunnels, cfg, tid, checks=False)
    net = ipaddress.ip_interface(t["address"]).network
    for x in tunnels:
        if x["port"] == t["port"]:
            raise ApiError("port %d is used by tunnel %s" % (t["port"], x["name"]))
        if ipaddress.ip_interface(x["address"]).network.overlaps(net):
            raise ApiError("%s overlaps tunnel %s" % (net, x["name"]))
    before = {}

    def put(fname, value):
        p = os.path.join(CONF_DIR, "wireguard", fname)
        if p not in before:
            before[p] = _read(p)
        if (before[p] or "").strip() != value.strip():
            wg_secret(fname, value)
    put(t["id"] + ".key", iface["privatekey"])
    t["public_key"] = wg_pubkey(iface["privatekey"])
    stored = {}  # public key -> id of peer keys left over from the lost tunnel
    d = os.path.join(CONF_DIR, "wireguard")
    for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
        if f.endswith(".key") and f[:-4] not in used and f[:-4] != t["id"]:
            k = wg_secret(f)
            if WG_KEY_RE.match(k):
                stored[wg_pubkey(k)] = f[:-4]
    for i, pe in enumerate(peers):
        pub = pe.get("publickey", "")
        if not WG_KEY_RE.match(pub):
            continue
        allowed = [a.strip() for a in pe.get("allowedips", "").split(",") if a.strip()]
        own = next((a for a in allowed if "/" in a and a.endswith("/32") and ipaddress.ip_interface(a).ip in net), None)
        name_kind = pe.get("_comment") or ("peer %d" % (i + 1), None)
        kind = name_kind[1] or ("site" if len([a for a in allowed if a != own]) else "device")
        pid = stored.get(pub)
        if pid in [p["id"] for p in t["peers"]]:
            pid = None
        psk = pe.get("presharedkey", "")
        data = {"name": re.sub(r"[^A-Za-z0-9 _.:/@+-]", "", name_kind[0])[:40] or "peer %d" % (i + 1), "kind": kind,
                "address": own or "", "allowed_ips": [a for a in allowed if a != own], "public_key": pub,
                "endpoint": pe.get("endpoint", ""), "keepalive": pe.get("persistentkeepalive", 0) or 0, "psk": bool(psk)}
        p = validate_wg_peer(data, t, pid, checks=False)
        p["public_key"] = pub
        if psk:
            put(p["id"] + ".psk", psk)
        t["peers"].append(p)
    return t, before


def wg_save(new, old, user, what, forget=(), dry_run=False):
    """Apply WireGuard + the iptables side (NAT / forwarding / firewall port) as one transaction, then save. Keys of
    removed tunnels / peers (forget) are deleted only after everything worked, so a rollback still has them."""
    with LOCK:
        txn(new, user, what, old=old, safety="pre-change", dry_run=dry_run)
        for name in forget:
            wg_forget(name)


# --------------------------------------------------------------------------- sdn (DHCP / IPAM / DNS)
# Everything lives in Proxmox SDN (/etc/pve/sdn, cluster-wide), driven through pvesh - pve-gateway keeps no copy.
# Edits are "pending" in Proxmox until applied (Apply = `pvesh set /cluster/sdn`, reloads the node networks).

SDN_ID_RE = re.compile(r"^[a-z][a-z0-9]{1,7}$")  # Proxmox: zone / vnet ids, 2-8 chars
SDN_SUBNET_RE = re.compile(r"^[a-z][a-z0-9]{1,7}-[0-9.]+-\d{1,2}$")  # <zone>-<network>-<prefix>
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
SDN_JOB = {"state": None, "msg": ""}
SDN_CACHE = {"t": 0, "data": None}
NIC_CACHE = {"t": 0, "data": []}


def sdn_error(out):
    out = (out or "").strip()
    if re.search(r"No '\w+' handler defined|Method '[^']+' not implemented|command not found", out):
        return "Proxmox SDN isn't available here - it needs Proxmox VE 8.1 or newer (apt install libpve-network-perl on 8.0)"
    return out.splitlines()[-1][:300] if out else "pvesh failed"


def pvesh_get(path, *args):
    rc, out = sh(["pvesh", "get", path, "--output-format", "json"] + list(args), timeout=20)
    if rc != 0:
        raise ApiError(sdn_error(out), 502)
    try:
        return json.loads(out or "null")
    except ValueError:
        raise ApiError("unexpected answer from pvesh get %s" % path, 502)


def pvesh_do(verb, path, opts=None, delete=()):
    """pvesh create|set|delete <path> --key value ... (list values repeat the option); --delete clears options."""
    cmd = ["pvesh", verb, path]
    for k, v in (opts or {}).items():
        for x in v if isinstance(v, list) else [v]:
            cmd += ["--" + k, str(x)]
    if delete:
        cmd += ["--delete", ",".join(delete)]
    rc, out = run(cmd, timeout=60)
    SDN_CACHE["t"] = 0
    if rc != 0:
        raise ApiError(sdn_error(out), 400)
    return out


def _dhcp_ranges(v):
    """Proxmox returns dhcp-range as property strings or objects: -> [[start, end], ...]."""
    res = []
    for x in v if isinstance(v, list) else ([v] if v else []):
        if isinstance(x, str):
            x = dict(kv.split("=", 1) for kv in x.split(",") if "=" in kv)
        if isinstance(x, dict) and x.get("start-address") and x.get("end-address"):
            res.append([x["start-address"], x["end-address"]])
    return res


def pve_version():
    try:
        v = pvesh_get("/version").get("version", "")
    except (ApiError, AttributeError):
        return "", False
    m = re.match(r"^(\d+)\.(\d+)", v)
    return v, bool(m) and (int(m.group(1)), int(m.group(2))) >= (8, 1)


def interfaces_sourced():
    """SDN writes /etc/network/interfaces.d/sdn - the main file has to include that directory."""
    p = MOCK.path_for("/etc/network/interfaces") if MOCK else "/etc/network/interfaces"
    return bool(re.search(r"^\s*(source\s+/etc/network/interfaces\.d/\*|source-directory\s+/etc/network/interfaces\.d)",
                          _read(p) or "", re.M))


def guest_nics():
    """[{vmid, name, nic, mac, bridge}] for every guest NIC - shows which guests sit on which VNet."""
    if time.time() - NIC_CACHE["t"] < 30:
        return NIC_CACHE["data"]
    res = []
    for g in list_guests():
        rc, conf = run(["qm" if g["type"] == "qemu" else "pct", "config", str(g["vmid"])], check_only=True)
        for nic, opts in re.findall(r"^(net\d+):\s*(\S+)", conf if rc == 0 else "", re.M):
            mac = re.search(r"(?:^|,)(?:\w+|hwaddr)=([0-9A-Fa-f:]{17})", opts)
            br = re.search(r"(?:^|,)bridge=([^,]+)", opts)
            if mac and br:
                res.append({"vmid": g["vmid"], "name": g["name"], "nic": nic, "mac": mac.group(1).lower(), "bridge": br.group(1)})
    NIC_CACHE.update(t=time.time(), data=res)
    return res


def sdn_ipam():
    """IPAM entries of the built-in Proxmox IPAM (gateways, DHCP leases, reservations)."""
    try:
        items = pvesh_get("/cluster/sdn/ipams/pve/status") or []
    except ApiError:
        return []
    return [{"zone": x.get("zone", ""), "vnet": x.get("vnet", ""), "subnet": x.get("subnet", ""), "ip": x.get("ip", ""),
             "mac": str(x.get("mac", "")).lower(), "hostname": x.get("hostname", ""), "vmid": x.get("vmid"),
             "gateway": bool(x.get("gateway"))} for x in items if isinstance(x, dict) and x.get("ip")]


def sdn_state(fresh=False):
    """Zones, VNets (with subnets), IPAM and DNS plugins as the UI shows them; 10 s cache."""
    if not fresh and SDN_CACHE["data"] and time.time() - SDN_CACHE["t"] < 10:
        return SDN_CACHE["data"]
    res = {"available": False, "error": "", "zones": [], "vnets": [], "ipam": [], "dns": [], "pending": False}
    try:
        zones = pvesh_get("/cluster/sdn/zones") or []
    except ApiError as e:
        res["error"] = str(e)
        SDN_CACHE.update(t=time.time(), data=res)
        return res
    res["available"] = True

    def states(path, key):  # {id: "new"|"changed"|"deleted"} for objects not applied yet
        try:
            return {x[key]: x["state"] for x in pvesh_get(path, "--pending", "1") or [] if x.get(key) and x.get("state")}
        except ApiError:
            return {}
    zst, vst = states("/cluster/sdn/zones", "zone"), states("/cluster/sdn/vnets", "vnet")
    for z in zones:
        res["zones"].append({"zone": z.get("zone"), "type": z.get("type", ""), "dhcp": z.get("dhcp", ""), "ipam": z.get("ipam", ""),
                             "dns": z.get("dns", ""), "reversedns": z.get("reversedns", ""), "dnszone": z.get("dnszone", ""),
                             "state": zst.get(z.get("zone"), "")})
    res["zones"] += [{"zone": k, "type": "", "dhcp": "", "ipam": "", "dns": "", "reversedns": "", "dnszone": "", "state": v}
                     for k, v in zst.items() if v == "deleted"]
    try:
        vnets = pvesh_get("/cluster/sdn/vnets") or []
    except ApiError as e:
        vnets, res["error"] = [], str(e)
    for v in vnets + [{"vnet": k, "zone": "", "deleted": True} for k, s in vst.items() if s == "deleted"]:
        name = v.get("vnet")
        subs, sst = [], {}
        if not v.get("deleted"):
            try:
                subs = pvesh_get("/cluster/sdn/vnets/%s/subnets" % name) or []
            except ApiError as e:
                res["error"] = str(e)
            sst = states("/cluster/sdn/vnets/%s/subnets" % name, "subnet")
        res["vnets"].append({
            "vnet": name, "zone": v.get("zone", ""), "alias": v.get("alias", ""), "tag": v.get("tag"),
            "state": vst.get(name, ""),
            "subnets": [{"id": s.get("subnet"), "cidr": s.get("cidr") or s.get("subnet", "").split("-", 1)[-1].replace("-", "/"),
                         "gateway": s.get("gateway", ""), "snat": bool(s.get("snat")),
                         "dhcp_range": _dhcp_ranges(s.get("dhcp-range")), "dns_server": s.get("dhcp-dns-server", ""),
                         "state": sst.get(s.get("subnet"), "")} for s in subs]
                       + [{"id": k, "cidr": k.split("-", 1)[-1].replace("-", "/"), "gateway": "", "snat": False, "dhcp_range": [],
                           "dns_server": "", "state": "deleted"} for k, s in sst.items() if s == "deleted"]})
    res["ipam"] = sdn_ipam()
    try:  # never pass the plugin's API key on
        res["dns"] = [{"dns": d.get("dns"), "type": d.get("type", ""), "url": d.get("url", "")} for d in pvesh_get("/cluster/sdn/dns") or []]
    except ApiError:
        pass
    res["pending"] = any(x["state"] for x in res["zones"] + res["vnets"]) or \
        any(s["state"] for v in res["vnets"] for s in v["subnets"])
    SDN_CACHE.update(t=time.time(), data=res)
    return res


def sdn_dhcp_vnets():
    """Applied VNets whose zone hands out DHCP - the host firewall must let DHCP requests in on them."""
    try:
        s = sdn_state()
    except ApiError:
        return []
    dhcp = {z["zone"] for z in s["zones"] if z["dhcp"] and z["state"] != "new"}
    return sorted(v["vnet"] for v in s["vnets"] if v["zone"] in dhcp and v["state"] != "new")


def validate_sdn_zone(data, sdn, zid=None):
    """-> (opts for pvesh, options to delete). New zones are always 'simple' (one host, no VLAN setup needed)."""
    opts, delete = {}, []
    if not zid:
        zid = str(data.get("zone", "")).strip()
        if not SDN_ID_RE.match(zid):
            raise ApiError("zone id: 2-8 lowercase letters/digits, starting with a letter (e.g. lab)")
        if any(z["zone"] == zid for z in sdn["zones"]):
            raise ApiError("zone %s already exists" % zid)
        opts.update(zone=zid, type="simple", ipam="pve")
    if data.get("dhcp"):
        opts["dhcp"] = "dnsmasq"
    elif zid:
        delete.append("dhcp")
    plugins = {d["dns"] for d in sdn["dns"]}
    for k in ("dns", "reversedns"):
        v = str(data.get(k, "") or "").strip()
        if v and v not in plugins:
            raise ApiError("unknown DNS plugin %s - add it in Proxmox: Datacenter > SDN > Options > DNS" % v)
        if v:
            opts[k] = v
        else:
            delete.append(k)
    dz = str(data.get("dnszone", "") or "").strip().lower().rstrip(".")
    if dz and not HOSTNAME_RE.match(dz):
        raise ApiError("DNS zone must be a domain, e.g. lab.example.com")
    if (opts.get("dns") or opts.get("reversedns")) and not dz:
        raise ApiError("set the DNS zone (domain) the guests' names are registered in")
    if dz:
        opts["dnszone"] = dz
    else:
        delete.append("dnszone")
    return opts, [] if "type" in opts else delete


def validate_sdn_vnet(data, sdn):
    vid = str(data.get("vnet", "")).strip()
    if not SDN_ID_RE.match(vid):
        raise ApiError("VNet name: 2-8 lowercase letters/digits, starting with a letter (it becomes the bridge name)")
    if any(v["vnet"] == vid for v in sdn["vnets"]):
        raise ApiError("VNet %s already exists" % vid)
    if vid in list_ifaces() or any(n["iface"] == vid for n in host_networks()):
        raise ApiError("%s is already an interface on this host - pick another name" % vid)
    zone = next((z for z in sdn["zones"] if z["zone"] == data.get("zone")), None)
    if not zone or zone["state"] == "deleted":
        raise ApiError("pick the zone this VNet belongs to")
    if zone["type"] != "simple":
        raise ApiError("zone %s is a %s zone - create its VNets in the Proxmox UI (they need a VLAN tag etc.)" % (zone["zone"], zone["type"]))
    alias = str(data.get("alias", "") or "").strip()
    if not NAME_RE.match(alias):
        raise ApiError("description: up to 40 chars, letters/digits/space/_.:/@+- only")
    return {"vnet": vid, "zone": zone["zone"]}, alias


def _sdn_ip(v, net, what):
    try:
        ip = ipaddress.IPv4Address(str(v).strip())
    except ValueError:
        raise ApiError("%s must be an IPv4 address in %s" % (what, net))
    if ip not in net or ip in (net.network_address, net.broadcast_address):
        raise ApiError("%s %s is not a usable address in %s" % (what, ip, net))
    return ip


def validate_sdn_subnet(data, vnet, sdn, cfg, sid=None):
    """-> pvesh opts. IPv4; must not clash with host networks, other subnets or WireGuard tunnels."""
    if sid:
        cur = next((s for s in vnet["subnets"] if s["id"] == sid), None)
        net = ipaddress.IPv4Network(cur["cidr"])
    else:
        try:
            net = ipaddress.IPv4Network(str(data.get("cidr", "")).strip(), strict=False)
        except ValueError:
            raise ApiError("subnet must be like 10.20.30.0/24")
        if not 8 <= net.prefixlen <= 29:
            raise ApiError("subnet size: /8 to /29")
        if not net.is_private:
            raise ApiError("use a private range (10.x, 172.16-31.x, 192.168.x) - guests get it via DHCP/NAT")
        for v in sdn["vnets"]:
            for s in v["subnets"]:
                if s["state"] != "deleted" and ipaddress.ip_network(s["cidr"]).overlaps(net):
                    raise ApiError("%s overlaps subnet %s on VNet %s" % (net, s["cidr"], v["vnet"]))
        for n in host_networks():
            if n["iface"] != vnet["vnet"] and ipaddress.ip_network(n["network"]).overlaps(net):
                raise ApiError("%s overlaps the host network %s on %s" % (net, n["network"], n["iface"]))
        for t in cfg["wireguard"]["tunnels"]:
            if ipaddress.ip_interface(t["address"]).network.overlaps(net):
                raise ApiError("%s overlaps WireGuard tunnel %s" % (net, t["name"]))
    gw = _sdn_ip(data.get("gateway") or next(net.hosts()), net, "gateway")
    opts = {"gateway": str(gw), "snat": 1 if data.get("snat", True) else 0}
    ranges = []
    for r in _as_list(data.get("dhcp_range", [])):
        r = r.strip() if isinstance(r, str) else "-".join(r)
        if not r:
            continue
        a, _, b = r.replace(" ", "").partition("-")
        start, end = _sdn_ip(a, net, "DHCP range start"), _sdn_ip(b or a, net, "DHCP range end")
        if start > end:
            raise ApiError("DHCP range %s: the start must come before the end" % r)
        if start <= gw <= end:
            raise ApiError("DHCP range %s contains the gateway %s" % (r, gw))
        ranges.append("start-address=%s,end-address=%s" % (start, end))
    zone = next((z for z in sdn["zones"] if z["zone"] == vnet["zone"]), {})
    if ranges and not zone.get("dhcp"):
        raise ApiError("zone %s has DHCP off - turn it on in the zone first" % vnet["zone"])
    dns = str(data.get("dns_server", "") or "").strip()
    if dns and not _is_ip(dns):
        raise ApiError("DNS server for DHCP clients must be an IP address")
    if not sid:
        opts.update(subnet=str(net), type="subnet")
    delete = []
    for k, v in (("dhcp-range", ranges), ("dhcp-dns-server", dns)):
        if v:
            opts[k] = v
        elif sid:
            delete.append(k)
    return opts, delete


def validate_sdn_ip(data, vnet, sdn):
    """A fixed IP for a MAC address (DHCP reservation) in the Proxmox IPAM."""
    try:
        ip = ipaddress.IPv4Address(str(data.get("ip", "")).strip())
    except ValueError:
        raise ApiError("IP must be an IPv4 address")
    sub = next((s for s in vnet["subnets"] if s["state"] != "deleted" and ip in ipaddress.ip_network(s["cidr"])), None)
    if not sub:
        raise ApiError("%s is not in a subnet of %s (%s)" % (ip, vnet["vnet"], ", ".join(s["cidr"] for s in vnet["subnets"]) or "none yet"))
    _sdn_ip(ip, ipaddress.ip_network(sub["cidr"]), "IP")
    if str(ip) == sub["gateway"]:
        raise ApiError("%s is the gateway" % ip)
    mac = str(data.get("mac", "")).strip().lower().replace("-", ":")
    if not MAC_RE.match(mac):
        raise ApiError("MAC must look like bc:24:11:12:34:56 (Proxmox shows it on the guest's network device)")
    for e in sdn["ipam"]:
        if e["ip"] == str(ip):
            raise ApiError("%s is already used by %s" % (ip, e["hostname"] or e["mac"] or "the gateway"))
        if e["mac"] == mac and e["vnet"] == vnet["vnet"]:
            raise ApiError("%s already has %s - delete that entry first" % (mac, e["ip"]))
    opts = {"zone": vnet["zone"], "ip": str(ip), "mac": mac}
    if str(data.get("vmid", "") or "").strip():
        try:
            opts["vmid"] = int(data["vmid"])
        except (TypeError, ValueError):
            raise ApiError("VM ID must be a number")
    return opts


def sdn_apply():
    """`pvesh set /cluster/sdn` starts a task that rewrites the SDN network config on every node; wait for it."""
    if SDN_JOB.get("state") == "pending":
        return
    SDN_JOB.update(state="pending", msg="applying SDN configuration ...", t=time.time())

    def job():
        rc, out = run(["pvesh", "set", "/cluster/sdn"], timeout=120)
        err = None if rc == 0 else sdn_error(out)
        upid = re.search(r"UPID:\S+", out or "")
        for _ in range(120) if upid and not err else []:
            try:
                st = pvesh_get("/nodes/%s/tasks/%s/status" % (node_name(), upid.group(0)))
            except ApiError as e:
                err = str(e)
                break
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    err = "Proxmox reported: %s (see Datacenter > SDN in the Proxmox UI or the task log)" % st.get("exitstatus")
                break
            time.sleep(1)
        NET_CACHE["data"], SDN_CACHE["t"], GUEST_CACHE["t"], NIC_CACHE["t"] = None, 0, 0, 0
        SDN_JOB.update(state="error" if err else "ok", msg=err or "SDN configuration applied", t=time.time())
        log("SDN apply: %s" % (err or "ok"), "error" if err else "info")
        if not err and STATE["cfg"]["firewall"]["enabled"]:  # DHCP on new VNets
            e2 = apply_fw(STATE["cfg"])
            if e2:
                log("firewall after SDN apply: %s" % e2, "warn")

    threading.Thread(target=job, daemon=True).start()


def dnsmasq_install():
    """Proxmox runs one dnsmasq per zone (dnsmasq@<zone>); the default instance must stay off."""
    if SDN_JOB.get("state") == "pending":
        return
    SDN_JOB.update(state="pending", msg="installing dnsmasq ...", t=time.time())

    def job():
        rc, out = run(["apt-get", "install", "-y", "-q", "dnsmasq"], timeout=600)
        if rc == 0:
            run(["systemctl", "disable", "--now", "dnsmasq"])
        SDN_JOB.update(state="ok" if rc == 0 else "error", t=time.time(),
                       msg="dnsmasq installed" if rc == 0 else "apt-get install failed: %s" % out[-300:])

    threading.Thread(target=job, daemon=True).start()


def sdn_info():
    """GET /api/sdn: SDN state + host requirements + which guest NICs are on which VNet."""
    s = dict(sdn_state())
    ver, dhcp_ok = pve_version()
    s.update(version=ver, dhcp_ok=dhcp_ok, dnsmasq=sh(["dnsmasq", "--version"])[0] == 0, sourced=interfaces_sourced(), job=SDN_JOB)
    vnets = {v["vnet"] for v in s["vnets"]}
    s["nics"] = [n for n in guest_nics() if n["bridge"] in vnets] if s["available"] else []
    return s


# --------------------------------------------------------------------------- dhcp (native, per bridge)
# DHCP for guests on an ordinary Linux bridge, without SDN: one dnsmasq per bridge (systemd pvegw-dhcp@<bridge>),
# DHCP only (port=0: no DNS), bound to that bridge. Its config and reservations live in DNSMASQ_DIR/dhcp/, its
# leases in /var/lib/pve-gateway/dhcp/. The names never clash with Proxmox SDN's dnsmasq@<zone> or dnsmasq.service.
# Changing only reservations rewrites the hosts file and reloads the instance (SIGHUP) - no restart.

DHCP_UNIT_PATH = "/etc/systemd/system/pvegw-dhcp@.service"
DHCP_LEASE_DIR = "/var/lib/pve-gateway/dhcp"
DHCP_MARK = "# pve-gateway managed DHCP "
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
DHCP_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
LEASE_RE = re.compile(r"^(?:infinite|\d{1,6}[mhd])$")
DHCP_SEEN_DAYS = 30
# dnsmasq drops root (user=) before it reads its hosts files - at start and on every reload (SIGHUP) - so it can't
# reach <config dir> (0700: keys, password hash, backups). Both instances (DHCP, DNS) keep their files here instead:
# root-owned 0755 directories and 0644 files with nothing secret (MACs, IPs and names the guests see anyway).
DNSMASQ_DIR = "/etc/pvegw-dnsmasq"


def host_path(p):
    return MOCK.path_for(p) if MOCK else p


def dnsmasq_user():
    """The user our dnsmasq instances run as (set with user=, so checks test the same uid). Debian's dnsmasq-base
    creates 'dnsmasq'; dnsmasq's own default is 'nobody'."""
    if MOCK:
        return "dnsmasq"
    try:
        pwd.getpwnam("dnsmasq")
        return "dnsmasq"
    except KeyError:
        return "nobody"


def dnsmasq_dir(sub):
    """Create DNSMASQ_DIR/<sub> and (re)set 0755 on both levels on every apply - whatever the umask, an admin or a
    restore did - so the service user can always traverse them."""
    for p in (DNSMASQ_DIR, os.path.join(DNSMASQ_DIR, sub)):
        hp = host_path(p)
        os.makedirs(hp, mode=0o755, exist_ok=True)
        if os.stat(hp).st_mode & 0o7777 != 0o755:
            os.chmod(hp, 0o755)


def dnsmasq_read_error(path):
    """None if dnsmasq's service user can read <path>, else why not. Runs as that uid (runuser), so every parent
    directory, ACLs and mount options count - not a guess from mode bits."""
    rc, out = sh(["runuser", "-u", dnsmasq_user(), "--", "head", "-c", "0", path])
    return None if rc == 0 else (out.strip().splitlines() or ["exit %d" % rc])[-1]


def dnsmasq_load_state(unit, path, since=None):
    """What dnsmasq last logged about loading <path>: ("ok"|"fail", line), or (None, "") if nothing (yet). An
    active unit or a passing dnsmasq --test proves nothing: dnsmasq keeps serving without a file it can't read."""
    cmd = ["journalctl", "-u", unit, "--no-pager", "-o", "cat"] + (["--since", "@%d" % since] if since else [])
    rc, out = sh(cmd + ["--grep", re.escape(path), "-n", "50"])  # a busy DHCP server logs far more than this
    if rc != 0 and "pattern" in out.lower():  # journalctl built without PCRE2
        rc, out = sh(cmd + ["-n", "3000"])
    for line in reversed(out.splitlines()):
        if path not in line:
            continue
        if re.search(r"cannot read|failed to load|Permission denied|No such file", line):
            return "fail", line.strip()
        if re.search(r"\bread %s\b" % re.escape(path), line):
            return "ok", line.strip()
    return None, ""


def dnsmasq_wait_load(unit, path, since, timeout=4.0):
    """After a start / reload: wait for dnsmasq to report loading <path>."""
    end = time.time() + timeout
    while True:
        st, line = dnsmasq_load_state(unit, path, since)
        if st or time.time() > end:
            return st, line
        time.sleep(0.3)


def dnsmasq_file_check(add, name, unit, path):
    """Health check: can the service user read <path>, and did dnsmasq say it loaded it?"""
    user, err = dnsmasq_user(), dnsmasq_read_error(path)
    ls, line = dnsmasq_load_state(unit, path)
    if err:
        add(name, "fail", "dnsmasq (user %s) can't read %s: %s - restart pve-gateway to repair the permissions" % (user, path, err))
    elif ls == "fail":
        add(name, "fail", "dnsmasq did not load %s: %s - restart pve-gateway to re-apply it" % (path, line))
    elif ls is None:
        add(name, "warn", "dnsmasq has not logged loading %s - restart pve-gateway to be sure it is in use" % path)
    else:
        add(name, "ok", "dnsmasq (user %s) loaded %s" % (user, path))


def dnsmasq_guard():
    """Watchdog: an instance that failed to load its hosts file (permissions changed, a reload went wrong) is
    re-applied; DHCP that still can't load its reservations is stopped rather than serving without them."""
    cfg = STATE["cfg"]
    bad = [n["bridge"] for n in cfg["dhcp"]["networks"] if n["enabled"] and dhcp_unit_state(n["bridge"]) == "active"
           and dnsmasq_load_state(dhcp_unit(n["bridge"]), dhcp_hosts_path(n["bridge"]))[0] == "fail"]
    dns_bad = cfg["dns"]["enabled"] and dns_unit_state() == "active" and \
        dnsmasq_load_state(DNS_UNIT, dns_hosts_path())[0] == "fail"
    with LOCK:
        if bad:
            log("DHCP on %s: dnsmasq did not load its reservations - re-applying" % ", ".join(bad), "warn")
            err = apply_dhcp(STATE["cfg"], STATE["cfg"], "system", "watchdog")
            if err:
                log(err, "error")
        if dns_bad:
            log("DNS server: dnsmasq did not load its local names - re-applying", "warn")
            err = apply_dns(STATE["cfg"], STATE["cfg"], "system", "watchdog")
            if err:
                log(err, "error")


def dnsmasq_perm_report():
    """Debug: mode, owner and 'readable by the service user' of everything in DNSMASQ_DIR."""
    out = []
    for root, dirs, files in os.walk(host_path(DNSMASQ_DIR)):
        dirs.sort()
        real = DNSMASQ_DIR + root[len(host_path(DNSMASQ_DIR)):]
        for name, isdir in [("", True)] + [(f, False) for f in sorted(files)]:
            st = os.stat(os.path.join(root, name) if name else root)
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                owner = str(st.st_uid)
            p = os.path.join(real, name) if name else real
            out.append("%s %04o %-8s %s%s" % ("d" if isdir else "-", st.st_mode & 0o7777, owner, p,
                                             "" if isdir else "  " + (dnsmasq_read_error(p) or "readable")))
    return "\n".join(out) or "(%s does not exist yet)" % DNSMASQ_DIR


def dnsmasq_legacy_cleanup(*names):
    """Remove files 1.22.1 and older kept in <config dir> (unreadable for dnsmasq) once the new ones work."""
    for n in names:
        p = os.path.join(CONF_DIR, n)
        if os.path.exists(p):
            os.remove(p)
            log("removed the old %s (moved to %s)" % (p, DNSMASQ_DIR))
            try:
                os.rmdir(os.path.dirname(p))  # only if empty (dhcp/ keeps the seen-leases history)
            except OSError:
                pass


def dhcp_unit(bridge):
    return "pvegw-dhcp@%s" % bridge


def dhcp_conf_path(bridge):
    return os.path.join(DNSMASQ_DIR, "dhcp", bridge + ".conf")


def dhcp_hosts_path(bridge):
    return os.path.join(DNSMASQ_DIR, "dhcp", bridge + ".hosts")


def dhcp_lease_path(bridge):
    return os.path.join(DHCP_LEASE_DIR, bridge + ".leases")


def dhcp_unit_text():
    return """# Generated by pve-gateway - native DHCP, one instance per bridge (pvegw-dhcp@<bridge>)
[Unit]
Description=pve-gateway DHCP on %%i
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/dnsmasq --test -C %s/dhcp/%%i.conf
# dnsmasq reads the reservations after dropping root: don't start (and hand out wrong addresses) if it can't
ExecStartPre=/sbin/runuser -u %s -- /usr/bin/head -c 0 %s/dhcp/%%i.hosts
ExecStart=/usr/sbin/dnsmasq -k -C %s/dhcp/%%i.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
""" % (DNSMASQ_DIR, dnsmasq_user(), DNSMASQ_DIR, DNSMASQ_DIR)


def _ip(v, what):
    try:
        return ipaddress.IPv4Address(str(v).strip())
    except ValueError:
        raise ApiError("%s must be an IPv4 address" % what)


def host_resolvers():
    """The host's own DNS servers (resolv.conf, loopback skipped): the default DNS for DHCP clients."""
    res = []
    for line in (_read(host_path("/etc/resolv.conf")) or "").splitlines():
        m = re.match(r"^\s*nameserver\s+(\d+\.\d+\.\d+\.\d+)\s*$", line)
        if m and not ipaddress.IPv4Address(m.group(1)).is_loopback:
            res.append(m.group(1))
    return res[:3] or ["1.1.1.1", "9.9.9.9"]


def bridge_networks(bridge):
    return [x for x in host_networks() if x["iface"] == bridge]


def _excl(v, subnet):
    """Exclusions: one IP or a-b per item -> normalised strings inside the subnet."""
    out = []
    for item in _as_list(v):
        item = str(item).strip()
        if not item:
            continue
        a, _, b = item.partition("-")
        lo, hi = _ip(a, "exclusion %s" % item), _ip(b or a, "exclusion %s" % item)
        if hi < lo or lo not in subnet or hi not in subnet:
            raise ApiError("exclusion %s must be an address or a range a-b inside %s" % (item, subnet))
        out.append(str(lo) if lo == hi else "%s-%s" % (lo, hi))
    return out[:64]


def dhcp_ranges(n):
    """The pool minus exclusions -> [(first, last)] (dnsmasq gets one dhcp-range per piece)."""
    skip = []
    for e in n["exclusions"]:
        a, _, b = e.partition("-")
        skip.append((int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b or a))))
    pieces, cur = [], int(ipaddress.IPv4Address(n["start"]))
    end = int(ipaddress.IPv4Address(n["end"]))
    for a, b in sorted(skip):
        if b < cur or a > end:
            continue
        if a > cur:
            pieces.append((cur, a - 1))
        cur = max(cur, b + 1)
    if cur <= end:
        pieces.append((cur, end))
    return [(str(ipaddress.IPv4Address(a)), str(ipaddress.IPv4Address(b))) for a, b in pieces]


def validate_dhcp_res(data, net, others, rid=None, checks=True):
    """A reservation: this MAC always gets this IP (and hostname)."""
    if not isinstance(data, dict):
        raise ApiError("reservation must be an object")
    r = {"id": rid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", r["id"]):
        raise ApiError("invalid id")
    r["mac"] = str(data.get("mac", "")).strip().lower().replace("-", ":")
    if not MAC_RE.match(r["mac"]):
        raise ApiError("MAC address must look like bc:24:11:12:34:56")
    if int(r["mac"][:2], 16) & 1:
        raise ApiError("%s is a multicast MAC address, not a network card" % r["mac"])
    ip = _ip(data.get("ip", ""), "IP address")
    subnet = ipaddress.IPv4Network(net["subnet"])
    if ip not in subnet or ip in (subnet.network_address, subnet.broadcast_address):
        raise ApiError("%s is not a usable address in %s" % (ip, subnet))
    r["ip"] = str(ip)
    r["hostname"] = str(data.get("hostname", "") or "").strip().lower()
    if r["hostname"] and not DHCP_HOST_RE.match(r["hostname"]):
        raise ApiError("hostname: letters, digits and - only (one label, max 63), e.g. web-01")
    r["name"] = str(data.get("name", "") or "").strip()
    if not NAME_RE.match(r["name"]):
        raise ApiError("name: max 40 chars, letters/digits/space/_.:/@+- only")
    vmid = str(data.get("vmid", "") or "").strip()
    if vmid and not re.match(r"^\d{3,9}$", vmid):
        raise ApiError("VM / CT ID must be a number like 100")
    r["vmid"] = int(vmid) if vmid else None
    r["nic"] = str(data.get("nic", "") or "").strip()
    if r["nic"] and not re.match(r"^net\d{1,2}$", r["nic"]):
        raise ApiError("network device must look like net0")
    if not checks:
        return r
    if r["ip"] == net["gateway"]:
        raise ApiError("%s is the gateway address" % r["ip"])
    for x in bridge_networks(net["bridge"]):
        if x["ip"] == r["ip"]:
            raise ApiError("%s is the address of %s itself" % (r["ip"], net["bridge"]))
    for o in others:
        who = o["name"] or o["hostname"] or o["mac"]
        if o["ip"] == r["ip"]:
            raise ApiError("%s is already reserved for %s" % (r["ip"], who))
        if o["mac"] == r["mac"]:
            raise ApiError("MAC %s already has a reservation (%s, %s)" % (r["mac"], o["ip"], who))
        if r["hostname"] and o["hostname"] == r["hostname"]:
            raise ApiError("hostname %s is already used by %s" % (r["hostname"], o["ip"]))
    return r


def validate_dhcp_net(data, others, cfg, nid=None, checks=True, reservations=None):
    """A DHCP network on one bridge. checks=False (loading the config) only normalises. reservations: the list to
    keep (edits of the network itself don't send them)."""
    if not isinstance(data, dict):
        raise ApiError("DHCP network must be an object")
    n = {"id": nid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", n["id"]):
        raise ApiError("invalid id")
    n["bridge"] = str(data.get("bridge", "") or "").strip()
    if not IFACE_RE.match(n["bridge"]):
        raise ApiError("choose the bridge the guests are on, e.g. vmbr1")
    n["enabled"] = bool(data.get("enabled", True))
    n["comment"] = " ".join(str(data.get("comment", "") or "").split())[:120]
    start, end = _ip(data.get("start", ""), "range start"), _ip(data.get("end", ""), "range end")
    if end < start:
        raise ApiError("the range must go from the lower to the higher address")
    if int(end) - int(start) > 65535:
        raise ApiError("the range is too large (max 65536 addresses)")
    nets = bridge_networks(n["bridge"]) if checks else []
    if checks:
        if n["bridge"] not in list_ifaces():
            raise ApiError("interface %s does not exist on this host" % n["bridge"])
        if not nets:
            raise ApiError("bridge %s has no IPv4 address - give it one in Proxmox (System > Network) first" % n["bridge"])
        hit = [x for x in nets if start in ipaddress.IPv4Network(x["network"])]
        if not hit:
            raise ApiError("the range %s-%s is not inside a subnet of %s (%s)" % (
                start, end, n["bridge"], ", ".join(x["cidr"] for x in nets)))
        subnet = ipaddress.IPv4Network(hit[0]["network"])
    else:
        try:
            subnet = ipaddress.IPv4Network(str(data.get("subnet", "")), strict=False)
        except ValueError:
            raise ApiError("invalid subnet")
    if start not in subnet or end not in subnet:
        raise ApiError("the range %s-%s is not inside %s" % (start, end, subnet))
    if subnet.prefixlen > 30:
        raise ApiError("subnet %s is too small for DHCP" % subnet)
    n["subnet"], n["start"], n["end"] = str(subnet), str(start), str(end)
    n["exclusions"] = _excl(data.get("exclusions", []), subnet)
    if start == subnet.network_address or end == subnet.broadcast_address:
        raise ApiError("the range includes the network or broadcast address of %s" % subnet)
    gw = str(data.get("gateway", "") or "").strip()
    if gw:
        if _ip(gw, "gateway") not in subnet:
            raise ApiError("gateway %s is not in %s" % (gw, subnet))
        n["gateway"] = str(_ip(gw, "gateway"))
    else:  # default: the bridge's own address (guests route through this host)
        own = [x["ip"] for x in nets if ipaddress.IPv4Address(x["ip"]) in subnet]
        n["gateway"] = own[0] if own else ""
    dns = [str(_ip(x, "DNS server %s" % x)) for x in _as_list(data.get("dns", [])) if str(x).strip()]
    n["dns"] = dns[:4] if dns or not checks else host_resolvers()
    n["lease_time"] = str(data.get("lease_time", "12h") or "12h").strip().lower()
    if not LEASE_RE.match(n["lease_time"]) or n["lease_time"] in ("0m", "1m", "0h", "0d"):
        raise ApiError("lease time like 30m, 12h, 7d or infinite (at least 2m)")
    n["domain"] = str(data.get("domain", "") or "").strip().lower().rstrip(".")
    if n["domain"] and not HOSTNAME_RE.match(n["domain"]):
        raise ApiError("invalid domain name %s" % n["domain"])
    n["known_only"] = bool(data.get("known_only", False))
    n["allow_wan"] = bool(data.get("allow_wan", False))
    if checks:  # addresses the pool must not hand out
        pool = dhcp_ranges(n)
        taken = [(x["ip"], "the address of %s" % n["bridge"]) for x in nets] + ([(n["gateway"], "the gateway")] if n["gateway"] else [])
        for ip, what in taken:
            if any(ipaddress.IPv4Address(a) <= ipaddress.IPv4Address(ip) <= ipaddress.IPv4Address(b) for a, b in pool):
                raise ApiError("the range includes %s, %s - start after it or add it to the exclusions" % (ip, what))
        if not pool:
            raise ApiError("the exclusions leave no address in the range")
        wan = {x["iface"] for x in host_networks() if x["wan"]}
        if n["enabled"] and n["bridge"] in wan and not n["allow_wan"]:
            raise ApiError("%s is the WAN interface (default route) - DHCP there would answer the provider's network; "
                           "tick \"Allow on the WAN interface\" only if you are sure" % n["bridge"])
        if n["bridge"] in sdn_dhcp_vnets():
            raise ApiError("%s is an SDN VNet with Proxmox DHCP - manage its DHCP on the SDN part of this tab" % n["bridge"])
        for o in others:
            if o["bridge"] == n["bridge"]:
                raise ApiError("%s already has a DHCP network (%s-%s) - edit that one" % (n["bridge"], o["start"], o["end"]))
        if n["enabled"]:
            busy = dhcp_port_conflicts(n["bridge"])
            if busy:
                raise ApiError(busy[0])
    res = []
    for r in (reservations if reservations is not None else data.get("reservations", [])) or []:
        try:
            res.append(validate_dhcp_res(r, n, res, r.get("id") if isinstance(r, dict) else None, checks=checks))
        except ApiError as e:
            if checks:
                raise ApiError("reservation %s: %s - move or delete it first" % (
                    (r.get("ip") if isinstance(r, dict) else r), e))
            log("skipping invalid DHCP reservation %r on %s: %s" % (r, n["bridge"], e), "warn")
    n["reservations"] = res
    return n


def build_dnsmasq(n, hosts_path=None):
    lines = [DHCP_MARK + n["id"], "# Generated by pve-gateway %s - managed on the Network tab; changes here are overwritten."
             % VERSION, "port=0", "interface=%s" % n["bridge"], "bind-interfaces", "except-interface=lo",
             "no-resolv", "no-hosts", "dhcp-authoritative", "user=%s" % dnsmasq_user()]
    mask = str(ipaddress.IPv4Network(n["subnet"]).netmask)
    for a, b in dhcp_ranges(n):
        lines.append("dhcp-range=%s,%s,%s,%s" % (a, b, mask, n["lease_time"]))
    lines.append("dhcp-option=option:router,%s" % n["gateway"] if n["gateway"] else "dhcp-option=option:router")
    if n["dns"]:
        lines.append("dhcp-option=option:dns-server,%s" % ",".join(n["dns"]))
    if n["domain"]:
        lines += ["dhcp-option=option:domain-name,%s" % n["domain"], "domain=%s" % n["domain"]]
    if n["known_only"]:
        lines.append("dhcp-ignore=tag:!known")  # only MACs with a reservation get an address
    lines += ["dhcp-hostsfile=%s" % (hosts_path or dhcp_hosts_path(n["bridge"])),
              "dhcp-leasefile=%s" % dhcp_lease_path(n["bridge"]), "pid-file=/run/pvegw-dhcp-%s.pid" % n["bridge"],
              "log-facility=-"]  # stderr -> the journal of pvegw-dhcp@<bridge>
    return "\n".join(lines) + "\n"


def build_hosts(n):
    return "".join("%s,%s%s\n" % (r["mac"], r["ip"], "," + r["hostname"] if r["hostname"] else "")
                   for r in n["reservations"])


def dhcp_unit_state(bridge):
    rc, out = sh(["systemctl", "is-active", dhcp_unit(bridge)])
    lines = out.strip().splitlines()
    st = lines[-1].strip() if lines and not lines[-1].startswith("(") else ("active" if rc == 0 else "inactive")
    for _ in range(10):  # a restart: wait until it settled
        if st not in ("activating", "deactivating", "reloading"):
            break
        time.sleep(0.5)
        rc, out = sh(["systemctl", "is-active", dhcp_unit(bridge)])
        st = out.strip().splitlines()[-1].strip() if out.strip() else "inactive"
    return st


def dhcp_journal(bridge, n=8):
    rc, out = sh(["journalctl", "-u", dhcp_unit(bridge), "-n", str(n), "--no-pager", "-o", "cat"])
    return out.strip() if rc == 0 else ""


def dnsmasq_present():
    return sh(["dnsmasq", "--version"])[0] == 0


DNSMASQ_MISSING = ("dnsmasq is not installed - click Install dnsmasq on the Network tab "
                   "(or run: apt install dnsmasq && systemctl disable --now dnsmasq)")


def dhcp_port_users():
    """Who listens on UDP 67: [{"dev": bound interface or "", "addr", "proc"}]."""
    rc, out = sh(["ss", "-Hlunp", "sport", "=", ":67"])
    res = []
    for line in out.splitlines() if rc == 0 else []:
        m = re.search(r"\s(\S+?)(?:%(\S+?))?:67\s", " " + line + " ")
        if not m:
            continue
        p = re.search(r'users:\(\("([^"]+)"', line)
        res.append({"addr": m.group(1), "dev": m.group(2) or "", "proc": p.group(1) if p else "?"})
    return res


def dhcp_port_conflicts(bridge):
    """Messages for other DHCP servers on this host that would collide with ours on bridge."""
    ours = dhcp_unit_state(bridge) == "active"
    out = []
    for u in dhcp_port_users():
        if not u["dev"] and u["addr"] in ("0.0.0.0", "*"):
            out.append("%s listens on UDP port 67 on all interfaces - stop it (systemctl disable --now %s) or bind it to "
                       "one interface first" % (u["proc"], u["proc"]))
        elif u["dev"] == bridge and not (ours and u["proc"] == "dnsmasq"):
            out.append("%s already serves DHCP on %s - stop it first" % (u["proc"], bridge))
    return out


def _test_dhcp(cfg):
    nets = [n for n in cfg.get("dhcp", {}).get("networks", []) if n["enabled"]]
    if not nets or DRY_RUN:
        return None
    if not dnsmasq_present():
        return DNSMASQ_MISSING
    d = tempfile.mkdtemp(prefix="pvegw-dhcp-")
    try:
        for n in nets:
            hp, cp = os.path.join(d, "h"), os.path.join(d, "c")
            atomic_write(hp, build_hosts(n), 0o600)
            atomic_write(cp, build_dnsmasq(n, hp), 0o600)
            rc, out = run(["dnsmasq", "--test", "-C", cp], check_only=True)
            if rc != 0:
                return "dnsmasq --test (%s): %s" % (n["bridge"], out[-300:])
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return None


def _dhcp_unit_file():
    """Install / update the template unit (daemon-reload only when it changed)."""
    p = host_path(DHCP_UNIT_PATH)
    if _read(p) != dhcp_unit_text():
        atomic_write(p, dhcp_unit_text(), 0o644)
        run(["systemctl", "daemon-reload"])


def apply_dhcp(new, old=None, user="system", what="config change"):
    """Bring every bridge's DHCP instance to the config. Unchanged running instances are left alone; reservations
    only -> reload (SIGHUP). Returns error or None."""
    nb = {n["bridge"]: n for n in new.get("dhcp", {}).get("networks", [])}
    ob = {n["bridge"]: n for n in ((old or {}).get("dhcp") or {}).get("networks", [])}
    on = {b: n for b, n in nb.items() if n["enabled"]}
    if DRY_RUN:
        for b, n in on.items():
            log("[dry-run] would write %s:\n%s" % (dhcp_conf_path(b), build_dnsmasq(n).rstrip()))
        return None
    errs = []
    if on:
        if not dnsmasq_present():
            return DNSMASQ_MISSING
        _dhcp_unit_file()
        os.makedirs(host_path(DHCP_LEASE_DIR), mode=0o755, exist_ok=True)
    gone = [b for b in set(ob) | set(nb) if b not in on]
    if old is None:  # startup: also stop instances whose bridge was removed from the config while we were down
        for d in (host_path(os.path.join(DNSMASQ_DIR, "dhcp")), os.path.join(CONF_DIR, "dhcp")):  # + 1.22.1 and older
            gone += [f[:-5] for f in (os.listdir(d) if os.path.isdir(d) else []) if f.endswith(".conf") and f[:-5] not in on]
    for b in sorted(set(gone)):
        if os.path.exists(host_path(dhcp_conf_path(b))) or os.path.exists(os.path.join(CONF_DIR, "dhcp", b + ".conf")) \
                or dhcp_unit_state(b) in ("active", "failed"):
            run(["systemctl", "disable", "--now", dhcp_unit(b)])
            for p in (host_path(dhcp_conf_path(b)), host_path(dhcp_hosts_path(b))):
                if os.path.exists(p):
                    os.remove(p)
            dnsmasq_legacy_cleanup("dhcp/%s.conf" % b, "dhcp/%s.hosts" % b)
            log("%s: stopped DHCP on %s (%s); its lease file is kept" % (user, b, what))
    if on:
        dnsmasq_dir("dhcp")
    for b, n in sorted(on.items()):
        conf, hosts = build_dnsmasq(n), build_hosts(n)
        cp, hp = dhcp_conf_path(b), dhcp_hosts_path(b)
        cur_conf, cur_hosts = _read(host_path(cp)), _read(host_path(hp))
        state = dhcp_unit_state(b)
        failed = state == "active" and dnsmasq_load_state(dhcp_unit(b), hp)[0] == "fail"
        if conf == cur_conf and hosts == cur_hosts and state == "active" and not failed:
            continue
        atomic_write(host_path(hp), hosts, 0o644, 0o755)
        atomic_write(host_path(cp), conf, 0o644, 0o755)
        err = dnsmasq_read_error(hp)
        if err:  # don't (re)load: a running instance keeps the reservations it has - unless it has none loaded
            if failed:
                run(["systemctl", "stop", dhcp_unit(b)])
                errs.append("DHCP on %s was stopped: dnsmasq did not load its reservations (%s)" % (b, err))
                continue
            errs.append("DHCP on %s: dnsmasq (user %s) can't read its reservations: %s - see Debug > checks" % (
                b, dnsmasq_user(), err))
            continue
        t0 = time.time()
        if conf == cur_conf and state == "active":
            rc, out = run(["systemctl", "reload", dhcp_unit(b)])
            action = "reloaded reservations"
        else:
            rc, out = run(["systemctl", "restart", dhcp_unit(b)])
            action = "started" if state != "active" else "restarted"
            if rc == 0:
                run(["systemctl", "enable", dhcp_unit(b)])
        state = dhcp_unit_state(b) if rc == 0 else "failed"
        if state != "active":
            j = dhcp_journal(b)
            why = out.strip()[-200:] or state
            errs.append("DHCP on %s did not start (%s): %s" % (b, why, j.splitlines()[-1]) if j else
                        "DHCP on %s did not start (%s)" % (b, why))
            continue
        ls, line = dnsmasq_wait_load(dhcp_unit(b), hp, t0)
        if ls == "fail":  # never serve without the reservations: clients would get pool addresses instead
            run(["systemctl", "stop", dhcp_unit(b)])
            errs.append("DHCP on %s was stopped: dnsmasq did not load its reservations (%s)" % (b, line))
            continue
        if ls is None:
            log("DHCP on %s: dnsmasq has not logged loading %s yet" % (b, hp), "debug")
        dnsmasq_legacy_cleanup("dhcp/%s.conf" % b, "dhcp/%s.hosts" % b)
        log("%s: DHCP on %s %s (%s)" % (user, b, action, what))
    return "; ".join(errs) or None


def dhcp_leases(n):
    """Current lease file of a bridge: [{ip, mac, hostname, expires, state}]."""
    res, now = [], time.time()
    for line in (_read(host_path(dhcp_lease_path(n["bridge"]))) or "").splitlines():
        f = line.split()
        if len(f) < 4 or not f[0].isdigit() or not MAC_RE.match(f[1].lower()):
            continue
        exp = int(f[0])
        res.append({"ip": f[2], "mac": f[1].lower(), "hostname": "" if f[3] == "*" else f[3], "expires": exp,
                    "state": "active" if exp == 0 or exp > now else "expired"})
    return res


def dhcp_seen(n, leases):
    """Leases seen before that are gone now (expired / released), kept for DHCP_SEEN_DAYS so they can still be
    turned into reservations. -> [{ip, mac, hostname, last, state: "expired"}]"""
    p = os.path.join(CONF_DIR, "dhcp", n["bridge"] + ".seen.json")
    try:
        with open(p) as f:
            seen = json.load(f)
    except (OSError, ValueError):
        seen = {}
    now, before = int(time.time()), json.dumps(seen, sort_keys=True)
    for l in leases:
        if l["state"] == "active":
            seen[l["mac"]] = {"ip": l["ip"], "hostname": l["hostname"], "last": now}
    seen = dict(sorted(((m, x) for m, x in seen.items() if now - x.get("last", 0) < DHCP_SEEN_DAYS * 86400),
                       key=lambda kv: -kv[1]["last"])[:500])
    if json.dumps(seen, sort_keys=True) != before:
        try:
            atomic_write(p, json.dumps(seen), 0o600, 0o700)
        except OSError:
            pass
    active = {l["mac"] for l in leases if l["state"] == "active"}
    return [dict(x, mac=m, state="expired") for m, x in seen.items() if m not in active]


def dhcp_release(n, ip, mac):
    """End a lease on the server. The client keeps using the address until it renews - this only frees it here."""
    if not any(l["ip"] == ip and l["mac"] == mac for l in dhcp_leases(n)):
        raise ApiError("no lease for %s (%s) on %s" % (ip, mac, n["bridge"]), 404)
    rc, out = run(["dhcp_release", n["bridge"], ip, mac])
    if rc == 127:  # no dnsmasq-utils: stop, drop the line, start
        run(["systemctl", "stop", dhcp_unit(n["bridge"])])
        p = host_path(dhcp_lease_path(n["bridge"]))
        keep = [l for l in (_read(p) or "").splitlines(True) if not (len(l.split()) > 2 and l.split()[1].lower() == mac
                                                                      and l.split()[2] == ip)]
        atomic_write(p, "".join(keep), 0o644)
        rc, out = run(["systemctl", "start", dhcp_unit(n["bridge"])])
    if rc != 0:
        raise ApiError("cannot release the lease: %s" % out[-200:], 500)


def _dhcp_discover(xid, mac):
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                      b"\0" * 4, mac + b"\0" * 10, b"\0" * 64, b"\0" * 128)
    return pkt + b"\x63\x82\x53\x63" + b"\x35\x01\x01" + b"\x37\x03\x01\x03\x06" + b"\xff"


def _dhcp_options(data):
    opts, i = {}, 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        ln = data[i + 1] if i + 1 < len(data) else 0
        opts[code] = data[i + 2:i + 2 + ln]
        i += 2 + ln
    return opts


def dhcp_probe(bridge, timeout=3.0):
    """Send one DHCPDISCOVER on bridge (random MAC) and collect the offers: shows every DHCP server on that network,
    ours included. Run only when the admin asks for it. -> [{"server", "offer"}]"""
    if MOCK:
        return MOCK.dhcp_probe(bridge)
    xid, mac = random.getrandbits(32), bytes([0x02] + [random.getrandbits(8) for _ in range(5)])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, 25, bridge.encode() + b"\0")  # SO_BINDTODEVICE
        s.bind(("0.0.0.0", 68))
        s.sendto(_dhcp_discover(xid, mac), ("255.255.255.255", 67))
        found, end = {}, time.time() + timeout
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                break
            if len(data) < 240 or data[0] != 2 or struct.unpack("!I", data[4:8])[0] != xid:
                continue
            opts = _dhcp_options(data)
            sid = socket.inet_ntoa(opts[54]) if len(opts.get(54, b"")) == 4 else addr[0]
            found[sid] = {"server": sid, "offer": socket.inet_ntoa(data[16:20])}
        return list(found.values())
    except OSError as e:
        raise ApiError("cannot probe on %s: %s (port 68 in use by a DHCP client on this host?)" % (bridge, e), 500)
    finally:
        s.close()


def dhcp_status(cfg):
    """GET /api/dhcp: per network its instance state, leases (with guests mapped by MAC) and seen-before leases."""
    nics = {x["mac"]: x for x in guest_nics()}
    out = {}
    for n in cfg["dhcp"]["networks"]:
        leases = dhcp_leases(n)
        st = dhcp_unit_state(n["bridge"]) if n["enabled"] else "off"
        items = leases + dhcp_seen(n, leases)
        for x in items:
            g = nics.get(x["mac"])
            if g:
                x["guest"] = {"vmid": g["vmid"], "name": g["name"], "nic": g["nic"], "bridge": g["bridge"]}
        size = sum(int(ipaddress.IPv4Address(b)) - int(ipaddress.IPv4Address(a)) + 1 for a, b in dhcp_ranges(n))
        used = sum(1 for l in leases if l["state"] == "active" and any(
            ipaddress.IPv4Address(a) <= ipaddress.IPv4Address(l["ip"]) <= ipaddress.IPv4Address(b) for a, b in dhcp_ranges(n)))
        out[n["id"]] = {"state": st, "leases": items, "pool": size, "used": used,
                        "journal": dhcp_journal(n["bridge"]) if st not in ("active", "off") else ""}
    return out


def dhcp_checks(add, cfg):
    nets = [n for n in cfg.get("dhcp", {}).get("networks", []) if n["enabled"]]
    if not nets:
        return
    if not dnsmasq_present():
        add("native DHCP: dnsmasq", "fail", DNSMASQ_MISSING)
        return
    stat = dhcp_status(cfg)
    for n in nets:
        name, s = "DHCP on %s" % n["bridge"], stat[n["id"]]
        if s["state"] != "active":
            add(name, "fail", "the instance is %s - see Debug > DHCP %s; journal: %s" % (
                s["state"], n["bridge"], (s["journal"].splitlines() or ["(empty)"])[-1]))
        elif not any(ipaddress.IPv4Address(x["ip"]) in ipaddress.IPv4Network(n["subnet"]) for x in bridge_networks(n["bridge"])):
            add(name, "fail", "%s no longer has an address in %s - guests get a gateway that does not answer" % (n["bridge"], n["subnet"]))
        else:
            full = s["used"] >= s["pool"] * 0.9
            add(name, "warn" if full else "ok", (
                "%s-%s, %d of %d addresses leased, %d reservation(s) - the pool is almost full, make the range larger" if full
                else "%s-%s, %d of %d addresses leased, %d reservation(s)") % (
                n["start"], n["end"], s["used"], s["pool"], len(n["reservations"])))
        if s["state"] == "active":
            dnsmasq_file_check(add, name + ": reservations", dhcp_unit(n["bridge"]), dhcp_hosts_path(n["bridge"]))
        for msg in dhcp_port_conflicts(n["bridge"]):
            add(name + ": other DHCP server", "fail", msg)
        if not n["dns"]:
            add(name + ": DNS", "warn", "no DNS server for clients - edit the network and add one")


# DHCP import / export. Files from other DHCP servers (CSV, JSON, XML, dnsmasq leases / dhcp-host lines) become
# reservations: always previewed first, applied only for the rows the admin selected, after a safety backup.

DHCP_IMPORT_MAX = 2 * 1048576
DHCP_IMPORT_ROWS = 5000
IMPORT_FORMATS = ("auto", "csv", "json", "xml", "dnsmasq")
# column / key names other tools use -> ours
IMPORT_KEYS = {
    "ip": "ip", "ipaddress": "ip", "ip_address": "ip", "address": "ip", "ipaddr": "ip", "fixedaddress": "ip",
    "fixed_address": "ip", "yiaddr": "ip", "ipv4": "ip", "ipv4address": "ip",
    "mac": "mac", "macaddress": "mac", "mac_address": "mac", "hwaddress": "mac", "hwaddr": "mac", "hardware": "mac",
    "hardwareaddress": "mac", "chaddr": "mac", "ethernet": "mac",
    "hostname": "hostname", "host": "hostname", "host_name": "hostname", "clienthostname": "hostname", "dnsname": "hostname",
    "name": "name", "description": "name", "comment": "name", "desc": "name", "label": "name",
    "vmid": "vmid", "vm": "vmid",
    "state": "state", "status": "state", "leasestate": "state",
    "type": "kind", "kind": "kind", "leasetype": "kind",
    "expires": "expires", "expiry": "expires", "end": "expires", "leaseexpires": "expires",
}
STATIC_WORDS = ("reservation", "reserved", "static", "fixed", "manual")
INACTIVE_WORDS = ("expired", "released", "declined", "free", "abandoned", "backup", "inactive")


def _imp_key(k):
    return IMPORT_KEYS.get(re.sub(r"[^a-z0-9]", "", str(k).lower()), "")


def _imp_row(d):
    """Any dict -> {ip, mac, hostname, name, vmid, state, kind} with our keys (unknown keys dropped)."""
    out = {}
    for k, v in d.items():
        key = _imp_key(k)
        if key and v not in (None, "") and key not in out:
            out[key] = str(v).strip() if not isinstance(v, (dict, list)) else ""
    return out


XML_TOKEN = re.compile(r"<!--.*?-->|<!\[CDATA\[(.*?)\]\]>|<\?xml[^>]*\?>|<(/?)([A-Za-z_][\w.:-]*)"
                       r"((?:\s+[\w.:-]+\s*=\s*(?:\"[^\"<]*\"|'[^'<]*'))*)\s*(/?)>|([^<]+)", re.S)
XML_ATTR = re.compile(r"([\w.:-]+)\s*=\s*(?:\"([^\"<]*)\"|'([^'<]*)')")
XML_ENT = {"lt": "<", "gt": ">", "amp": "&", "quot": '"', "apos": "'"}


def _xml_text(t):
    def ent(m):
        k = m.group(1)
        if k.startswith("#"):
            try:
                return chr(int(k[2:], 16) if k[1:2] in "xX" else int(k[1:]))
            except (ValueError, OverflowError):
                raise ApiError("invalid character reference &%s;" % k)
        if k not in XML_ENT:
            raise ApiError("XML entity &%s; is refused (only the 5 built-in entities are allowed)" % k[:30])
        return XML_ENT[k]
    return re.sub(r"&([#\w]{1,10});", ent, t)


def safe_xml(text):
    """Parse untrusted XML with a small parser of our own (no expat needed): elements, attributes, text, CDATA and
    comments only. DOCTYPE, entity declarations and processing instructions are refused, so nothing external is ever
    loaded or expanded. Size, element and depth limits. -> ElementTree root element"""
    if re.search(r"<!DOCTYPE|<!ENTITY|<\?(?!xml[\s?])", text, re.I):
        raise ApiError("XML with a DOCTYPE, entities or processing instructions is refused - export it without them")
    root, stack, count, pos = None, [], 0, 0
    while pos < len(text):
        m = XML_TOKEN.match(text, pos)
        if not m:
            raise ApiError("invalid XML near character %d" % pos)
        pos = m.end()
        cdata, close, tag, attrs, selfclose, chars = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6)
        if tag:
            if close:
                if not stack or stack[-1].tag != tag:
                    raise ApiError("invalid XML: unexpected </%s>" % tag[:40])
                stack.pop()
                continue
            count += 1
            if count > 100000 or len(stack) > 64:
                raise ApiError("XML file is too large or too deeply nested")
            el = ET.Element(tag, {a.group(1): _xml_text(a.group(2) if a.group(2) is not None else a.group(3))
                                  for a in XML_ATTR.finditer(attrs or "")})
            if stack:
                stack[-1].append(el)
            elif root is None:
                root = el
            else:
                raise ApiError("invalid XML: more than one root element")
            if not selfclose:
                stack.append(el)
        elif chars is not None or cdata is not None:
            t = cdata if cdata is not None else _xml_text(chars)
            if stack:
                stack[-1].text = (stack[-1].text or "") + t
            elif t.strip():
                raise ApiError("invalid XML: text outside the root element")
    if root is None or stack:
        raise ApiError("invalid XML: %s" % ("no element" if root is None else "<%s> is not closed" % stack[-1].tag[:40]))
    return root


def _xml_rows(root):
    """Elements that carry an IP and a MAC - as attributes, child elements or <variable name="..."> children
    (Kerio Control's config format)."""
    rows = []
    for el in root.iter():
        d = {k: v for k, v in el.attrib.items()}
        for c in list(el):
            tag = c.tag.split("}")[-1]
            if tag.lower() in ("variable", "var", "field", "property") and c.get("name"):
                d.setdefault(c.get("name"), (c.text or "").strip())
            elif len(c) == 0:
                d.setdefault(tag, (c.text or "").strip())
        r = _imp_row(d)
        if r.get("mac") and r.get("ip"):
            rows.append(r)
        if len(rows) > DHCP_IMPORT_ROWS:
            break
    return rows


def _dnsmasq_rows(text):
    rows = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        f = line.split()
        if len(f) >= 4 and f[0].isdigit() and MAC_RE.match(f[1].lower()):  # lease file: expiry mac ip host clientid
            exp = int(f[0])
            rows.append({"ip": f[2], "mac": f[1], "hostname": "" if f[3] == "*" else f[3], "kind": "lease",
                         "state": "active" if exp == 0 or exp > time.time() else "expired"})
            continue
        if line.startswith("dhcp-host="):
            line = line[len("dhcp-host="):]
        parts = [p.strip() for p in line.split(",")]
        mac = next((p for p in parts if MAC_RE.match(p.lower().replace("-", ":"))), "")
        ip = next((p for p in parts if IPV4_RE.match(p)), "")
        host = next((p for p in parts if p not in (mac, ip) and DHCP_HOST_RE.match(p.lower()) and not p.startswith(("set:", "tag:"))
                     and not re.match(r"^(?:\d+[mhd]?|infinite)$", p)), "")
        if mac or ip:
            rows.append({"ip": ip, "mac": mac, "hostname": host, "kind": "reservation"})
    return rows


def import_parse(text, fmt="auto"):
    """-> (detected format, [raw rows])"""
    t = text.lstrip("﻿").strip()
    if fmt == "auto":
        fmt = "xml" if t.startswith("<") else "json" if t[:1] in "[{" else \
            "dnsmasq" if re.search(r"^(?:\d{9,}\s+[0-9a-fA-F:]{17}\s|dhcp-host=)", t, re.M) else "csv"
    if fmt == "json":
        try:
            data = json.loads(t)
        except ValueError as e:
            raise ApiError("invalid JSON: %s" % e)
        if isinstance(data, dict):  # our own export, or {"leases": [...]} / {"reservations": [...]}
            items = []
            for k, v in data.items():
                if isinstance(v, list):
                    kind = "lease" if "lease" in k.lower() else "reservation" if re.search(r"reserv|static|host", k, re.I) else ""
                    items += [dict(x, **({"kind": kind} if kind and "kind" not in x and "type" not in x else {}))
                              for x in v if isinstance(x, dict)]
            data = items
        if not isinstance(data, list):
            raise ApiError("JSON must be a list of entries (or an object with lists)")
        rows = [_imp_row(x) for x in data if isinstance(x, dict)]
    elif fmt == "xml":
        rows = _xml_rows(safe_xml(t))
    elif fmt == "dnsmasq":
        rows = _dnsmasq_rows(t)
    elif fmt == "csv":
        lines = t.splitlines()
        try:
            dialect = csv.Sniffer().sniff("\n".join(lines[:20]), delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = list(csv.reader(lines, dialect))
        if not reader:
            return fmt, []
        head = [_imp_key(h) for h in reader[0]]
        if "ip" in head and "mac" in head:
            rows = [_imp_row(dict(zip(reader[0], r))) for r in reader[1:] if any(c.strip() for c in r)]
        else:  # no header: guess the columns from the values
            rows = _dnsmasq_rows("\n".join(",".join(r) for r in reader))
    else:
        raise ApiError("format must be one of: %s" % ", ".join(IMPORT_FORMATS))
    if len(rows) > DHCP_IMPORT_ROWS:
        raise ApiError("too many entries (max %d)" % DHCP_IMPORT_ROWS)
    return fmt, rows


def _imp_hostname(h):
    h = re.sub(r"[^a-z0-9-]", "-", (h or "").lower().split(".")[0]).strip("-")[:63].strip("-")
    return h if DHCP_HOST_RE.match(h) else ""


def import_preview(n, text, fmt="auto", only_active=True, keep_existing=True, reserve_all=False):
    """Classify every row: add / update / unchanged / conflict / skip, with the reason. Nothing is changed."""
    fmt, raw = import_parse(text, fmt)
    subnet = ipaddress.IPv4Network(n["subnet"])
    own = {x["ip"]: "%%s is the address of %s" % n["bridge"] for x in bridge_networks(n["bridge"])}
    if n["gateway"]:
        own[n["gateway"]] = "%s is the gateway"
    by_mac = {r["mac"]: r for r in n["reservations"]}
    by_ip = {r["ip"]: r for r in n["reservations"]}
    nics = {x["mac"]: x for x in guest_nics()}
    seen_ip, seen_mac, rows = {}, {}, []
    for i, r in enumerate(raw):
        row = {"n": i + 1, "ip": r.get("ip", ""), "mac": r.get("mac", "").lower().replace("-", ":"),
               "hostname": _imp_hostname(r.get("hostname") or r.get("name")), "name": "", "vmid": None, "nic": "",
               "state": (r.get("state") or "").lower(), "kind": (r.get("kind") or "").lower(), "action": "add", "reason": ""}
        nm = re.sub(r"[^A-Za-z0-9 _.:/@+-]", "", r.get("name") or (r.get("hostname") or ""))[:40].strip()
        row["name"] = nm if nm != row["hostname"] else ""
        g = nics.get(row["mac"])
        if g:
            row.update(vmid=g["vmid"], nic=g["nic"], name=row["name"] or (g["name"] if g["name"] != row["hostname"] else ""),
                       guest="%s (%s, %s)" % (g["name"], g["vmid"], g["nic"]))
            if g["bridge"] != n["bridge"]:
                row["note"] = "the guest's NIC is on %s, not %s" % (g["bridge"], n["bridge"])
        if r.get("vmid") and not row["vmid"] and str(r["vmid"]).isdigit():
            row["vmid"] = int(r["vmid"])

        def mark(action, reason):
            row["action"], row["reason"] = action, reason
        dynamic = row["kind"] in ("lease", "dynamic") or (row["kind"] and not any(w in row["kind"] for w in STATIC_WORDS))
        try:
            ip = ipaddress.IPv4Address(row["ip"])
        except ValueError:
            ip = None
        if only_active and any(w in row["state"] for w in INACTIVE_WORDS):
            mark("skip", "state %s (only active entries)" % row["state"])
        elif dynamic and not reserve_all:
            mark("skip", "a dynamic lease - tick \"Turn leases into reservations\" to import it")
        elif not MAC_RE.match(row["mac"]) or int(row["mac"][:2], 16) & 1:
            mark("conflict", "invalid MAC address %s" % (row["mac"] or "(empty)"))
        elif ip is None:
            mark("conflict", "invalid IP address %s" % (row["ip"] or "(empty)"))
        elif ip not in subnet:
            mark("conflict", "%s is outside %s" % (ip, subnet))
        elif ip in (subnet.network_address, subnet.broadcast_address):
            mark("conflict", "%s is the network or broadcast address" % ip)
        elif str(ip) in own:
            mark("conflict", own[str(ip)] % ip)
        elif str(ip) in seen_ip:
            mark("conflict", "IP %s is also in row %d" % (ip, seen_ip[str(ip)]))
        elif row["mac"] in seen_mac:
            mark("conflict", "MAC %s is also in row %d" % (row["mac"], seen_mac[row["mac"]]))
        else:
            cur, other = by_mac.get(row["mac"]), by_ip.get(str(ip))
            if cur and cur["ip"] == str(ip) and (not row["hostname"] or row["hostname"] == cur["hostname"]):
                mark("unchanged", "already reserved")
            elif other and other["mac"] != row["mac"]:
                mark("conflict", "%s is reserved for %s" % (ip, other["name"] or other["hostname"] or other["mac"]))
            elif cur and keep_existing:
                mark("skip", "this MAC already has a reservation (%s) - untick \"Keep existing reservations\" to replace it"
                     % cur["ip"])
            elif cur:
                mark("update", "replaces %s (%s)" % (cur["ip"], cur["hostname"]) if cur["hostname"] else "replaces %s" % cur["ip"])
            if row["action"] in ("add", "update") and row["hostname"]:
                dup = next((x for x in n["reservations"] if x["hostname"] == row["hostname"] and x["mac"] != row["mac"]), None)
                if dup:
                    row["hostname"] = ""
                    row["note2"] = "hostname already used by %s - imported without it" % dup["ip"]
            seen_ip[str(ip)], seen_mac[row["mac"]] = row["n"], row["n"]
        row["selected"] = row["action"] in ("add", "update")
        rows.append(row)
    counts = {}
    for r in rows:
        counts[r["action"]] = counts.get(r["action"], 0) + 1
    return {"format": fmt, "rows": rows, "counts": counts}


def import_apply(n, preview, selected):
    """New reservation list from the selected add/update rows -> (reservations, added, updated)."""
    res = [dict(r) for r in n["reservations"]]
    added = updated = 0
    for row in preview["rows"]:
        if row["n"] not in selected or row["action"] not in ("add", "update"):
            continue
        data = {k: row[k] for k in ("mac", "ip", "hostname", "name", "vmid", "nic")}
        cur = next((i for i, r in enumerate(res) if r["mac"] == row["mac"]), None)
        rid = res[cur]["id"] if cur is not None else None
        others = [r for r in res if r["mac"] != row["mac"]]
        try:
            r = validate_dhcp_res(data, n, others, rid)
        except ApiError as e:
            raise ApiError("row %d (%s): %s - nothing was imported" % (row["n"], row["ip"], e))
        if cur is None:
            res.append(r)
            added += 1
        else:
            res[cur] = r
            updated += 1
    return res, added, updated


def dhcp_export(n, fmt, with_leases=False):
    """-> (filename, content type, text)"""
    rows = [dict(r, type="reservation", state="", expires="") for r in n["reservations"]]
    if with_leases:
        res_macs = {r["mac"] for r in n["reservations"]}
        rows += [{"ip": l["ip"], "mac": l["mac"], "hostname": l["hostname"], "name": "", "vmid": "", "nic": "",
                  "type": "lease", "state": l["state"], "expires": l["expires"]} for l in dhcp_leases(n) if l["mac"] not in res_macs]
    base = "pve-gateway-dhcp-%s-%s" % (n["bridge"], time.strftime("%Y%m%d"))
    cols = ("ip", "mac", "hostname", "name", "vmid", "nic", "type", "state", "expires")
    if fmt == "json":
        return base + ".json", "application/json; charset=utf-8", json.dumps({"bridge": n["bridge"], "subnet": n["subnet"], "range": [n["start"], n["end"]],
                                                               "reservations": [{k: r.get(k) for k in cols if k not in ("type", "state", "expires")}
                                                                                for r in rows if r["type"] == "reservation"],
                                                               "leases": [{k: r.get(k) for k in ("ip", "mac", "hostname", "state", "expires")}
                                                                          for r in rows if r["type"] == "lease"]}, indent=2) + "\n"
    if fmt == "dnsmasq":
        out = ["# DHCP reservations of %s (%s) - pve-gateway %s" % (n["bridge"], n["subnet"], VERSION)]
        out += ["dhcp-host=%s,%s%s" % (r["mac"], r["ip"], "," + r["hostname"] if r["hostname"] else "") for r in rows
                if r["type"] == "reservation"]
        out += ["# lease: %s %s %s (%s)" % (r["mac"], r["ip"], r["hostname"] or "*", r["state"]) for r in rows if r["type"] == "lease"]
        return base + ".conf", "text/plain; charset=utf-8", "\n".join(out) + "\n"
    if fmt != "csv":
        raise ApiError("format must be csv, json or dnsmasq")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow(["" if r.get(k) is None else r.get(k) for k in cols])
    return base + ".csv", "text/csv; charset=utf-8", buf.getvalue()


# --------------------------------------------------------------------------- bridge ips
# Extra IPv4 addresses on existing bridges (a second guest network on vmbr1, another public IP on vmbr0). At runtime
# only that one address is added or removed (`ip addr add|del`), followed by a gratuitous ARP. To survive a reboot or
# an `ifreload -a` it is also written to /etc/network/interfaces.d/pve-gateway (ifupdown2 merges an `iface vmbrN`
# stanza there with the main file); /etc/network/interfaces itself is never touched and networking is never
# restarted. pve-gateway also re-adds missing addresses at start and from the watchdog.

BRIDGE_IPS_FILE = "/etc/network/interfaces.d/pve-gateway"
BRIDGE_IPS_MARK = "# Generated by pve-gateway - extra bridge addresses (Network tab); changes here are overwritten."


def validate_bridge_ip(data, others, cfg, bid=None, checks=True, old=None):
    """An extra address on a bridge. checks=False (loading the config) only normalises; old: the entry being edited."""
    if not isinstance(data, dict):
        raise ApiError("bridge address must be an object")
    b = {"id": bid or uuid.uuid4().hex[:8]}
    if not re.match(r"^[0-9a-f]{1,16}$", b["id"]):
        raise ApiError("invalid id")
    b["bridge"] = str(data.get("bridge", "") or "").strip()
    if not IFACE_RE.match(b["bridge"]):
        raise ApiError("choose the bridge, e.g. vmbr1")
    try:
        itf = ipaddress.IPv4Interface(str(data.get("cidr", "")).strip())
    except ValueError:
        raise ApiError("address must look like 10.10.20.1/24 (address/prefix length)")
    if "/" not in str(data.get("cidr", "")):
        raise ApiError("give the prefix length too, e.g. 10.10.20.1/24")
    if itf.ip.is_loopback or itf.ip.is_multicast or itf.ip.is_unspecified or itf.network.prefixlen == 0:
        raise ApiError("%s is not usable as a host address" % itf)
    if itf.network.prefixlen < 31 and itf.ip in (itf.network.network_address, itf.network.broadcast_address):
        raise ApiError("%s is the network or broadcast address of %s" % (itf.ip, itf.network))
    b["cidr"] = str(itf)
    b["label"] = str(data.get("label", "") or "").strip()
    if not NAME_RE.match(b["label"]):
        raise ApiError("name: max 40 chars, letters/digits/space/_.:/@+- only")
    b["comment"] = " ".join(str(data.get("comment", "") or "").split())[:120]
    b["enabled"] = bool(data.get("enabled", True))
    if not checks:
        return b
    if b["bridge"] not in list_ifaces():
        raise ApiError("interface %s does not exist on this host" % b["bridge"])
    mine = old and old["bridge"] == b["bridge"] and old["cidr"] == b["cidr"]
    for o in others:
        if o["cidr"].split("/")[0] == str(itf.ip):
            raise ApiError("%s is already added (on %s)" % (itf.ip, o["bridge"]))
    for x in host_networks():
        if x["ip"] == str(itf.ip) and not mine and not any(o["cidr"] == x["cidr"] for o in others):
            raise ApiError("%s is already an address of %s" % (itf.ip, x["iface"]))
        if x["iface"] != b["bridge"] and not x["iface"].startswith("wg") and ipaddress.IPv4Network(x["network"]).overlaps(itf.network):
            raise ApiError("%s overlaps %s on %s - use another network (two interfaces with one network break routing)"
                           % (itf.network, x["cidr"], x["iface"]))
    if b["enabled"] and not mine and not data.get("force"):
        mac = arp_probe(b["bridge"], str(itf.ip))
        if mac:
            raise ApiError("%s is already used by %s on %s - tick \"Add even if another device answers\" only if that "
                           "device is gone" % (itf.ip, mac, b["bridge"]))
    return b


def bridge_ip_users(cfg, ip):
    """What depends on this address -> [reason] (it must not be removed or changed while they do)."""
    out = []
    for n in cfg.get("dhcp", {}).get("networks", []):
        if n["gateway"] == ip:
            out.append("it is the gateway of DHCP on %s - change that first" % n["bridge"])
    for n in cfg.get("nat", []):
        if n["mode"] == "snat" and n["snat_ip"] == ip:
            out.append("outbound NAT %s uses it as SNAT address - change that first" % (n["name"] or n["source"]))
    return out


def runtime_addrs(bridge):
    rc, out = sh(["ip", "-4", "-br", "addr", "show", "dev", bridge])
    return [c for line in out.splitlines() if rc == 0 and line.split()[:1] == [bridge] for c in line.split()[2:]]


def ifupdown2_present():
    rc, out = sh(["dpkg-query", "-W", "-f=${Version}", "ifupdown2"])
    return rc == 0 and bool(out.strip())


def bridge_ips_file_text(cfg):
    by = {}
    for b in cfg.get("bridge_ips", []):
        if b["enabled"]:
            by.setdefault(b["bridge"], []).append(b)
    if not by:
        return None
    out = [BRIDGE_IPS_MARK, "# ifupdown2 merges these stanzas with the ones in /etc/network/interfaces.", ""]
    for br in sorted(by):
        out.append("iface %s" % br)
        out += ["    address %s%s" % (b["cidr"], "  # " + b["label"] if b["label"] else "") for b in by[br]]
        out.append("")
    return "\n".join(out)


def bridge_ips_persist():
    """(writes the file?, why not)"""
    if not ifupdown2_present():
        return False, "ifupdown2 is not installed - pve-gateway re-adds the addresses when it starts"
    if not interfaces_sourced():
        return False, ("/etc/network/interfaces does not include interfaces.d - add this line at the end: "
                       "source /etc/network/interfaces.d/*")
    return True, ""


def _arp_frame(src_mac, src_ip, dst_ip):
    return (b"\xff" * 6 + src_mac + b"\x08\x06" +
            struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, src_mac, socket.inet_aton(src_ip), b"\0" * 6,
                        socket.inet_aton(dst_ip)))


def _iface_mac(dev):
    raw = (_read("/sys/class/net/%s/address" % dev) or "").strip()
    return bytes(int(x, 16) for x in raw.split(":")) if MAC_RE.match(raw) else None


def send_garp(bridge, ip):
    """Gratuitous ARP: neighbours (the router, guests) learn the new address at once instead of after a timeout."""
    if MOCK:
        return MOCK.garp(bridge, ip)
    mac = _iface_mac(bridge)
    if not mac or not hasattr(socket, "AF_PACKET") or DRY_RUN:
        return
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        try:
            s.bind((bridge, 0))
            for _ in range(2):
                s.send(_arp_frame(mac, ip, ip))
        finally:
            s.close()
    except OSError as e:
        log("gratuitous ARP for %s on %s failed: %s" % (ip, bridge, e), "debug")


def arp_probe(bridge, ip, timeout=1.5):
    """Does another device answer ARP for ip on bridge? (duplicate address detection: sender 0.0.0.0) -> MAC or None"""
    if MOCK:
        return MOCK.arp_probe(bridge, ip)
    mac = _iface_mac(bridge)
    if not mac or not hasattr(socket, "AF_PACKET"):
        return None
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
    except OSError as e:
        log("ARP probe on %s not possible: %s" % (bridge, e), "debug")
        return None
    try:
        s.bind((bridge, 0x0806))
        s.send(_arp_frame(mac, "0.0.0.0", ip))
        end = time.time() + timeout
        while time.time() < end:
            s.settimeout(max(0.05, end - time.time()))
            try:
                data = s.recv(128)
            except socket.timeout:
                break
            if len(data) < 42 or data[12:14] != b"\x08\x06":
                continue
            sender_mac, sender_ip = data[22:28], socket.inet_ntoa(data[28:32])
            if sender_ip == ip and sender_mac != mac:
                return ":".join("%02x" % x for x in sender_mac)
    except OSError as e:
        log("ARP probe on %s failed: %s" % (bridge, e), "debug")
    finally:
        s.close()
    return None


def apply_bridge_ips(new, old=None, user="system", what="config change"):
    """Remove our addresses that are gone, add the wanted ones (+ gratuitous ARP), then rewrite the interfaces.d file.
    Addresses pve-gateway didn't add are never touched. Returns error or None."""
    want = {(b["bridge"], b["cidr"]) for b in new.get("bridge_ips", []) if b["enabled"]}
    had = {(b["bridge"], b["cidr"]) for b in ((old or {}).get("bridge_ips") or [])}
    errs = []
    for br, cidr in sorted(had - want):
        if cidr in runtime_addrs(br):
            rc, out = run(["ip", "-4", "addr", "del", cidr, "dev", br])
            if rc != 0:
                errs.append("cannot remove %s from %s: %s" % (cidr, br, out[-200:]))
            else:
                log("%s: removed %s from %s (%s)" % (user, cidr, br, what))
    for br, cidr in sorted(want):
        if cidr in runtime_addrs(br):
            continue
        rc, out = run(["ip", "-4", "addr", "add", cidr, "dev", br])
        if rc != 0:
            errs.append("cannot add %s to %s: %s" % (cidr, br, out[-200:]))
            continue
        send_garp(br, cidr.split("/")[0])
        log("%s: added %s to %s (%s)" % (user, cidr, br, what))
    NET_CACHE["t"] = 0
    ok, _ = bridge_ips_persist()
    path = host_path(BRIDGE_IPS_FILE)
    text = bridge_ips_file_text(new)
    if ok and not DRY_RUN and _read(path) != text:
        cur = _read(path)
        if cur is not None and not cur.startswith(BRIDGE_IPS_MARK):
            errs.append("%s exists and was not written by pve-gateway - move it away first" % BRIDGE_IPS_FILE)
        else:
            try:
                atomic_write(path, text, 0o644)
            except OSError as e:
                errs.append("cannot write %s: %s" % (BRIDGE_IPS_FILE, e))
    return "; ".join(errs) or None


def _verify_bridge_ips(cfg):
    missing = [b["cidr"] + " on " + b["bridge"] for b in cfg.get("bridge_ips", [])
               if b["enabled"] and b["cidr"] not in runtime_addrs(b["bridge"])]
    return "not on the bridge after the apply: %s" % ", ".join(missing) if missing and not DRY_RUN else None


def _bridge_ips_artifact(o, n):
    want = {(b["bridge"], b["cidr"]) for b in n["bridge_ips"] if b["enabled"]}
    had = {(b["bridge"], b["cidr"]) for b in o["bridge_ips"]}
    cmds = ["ip -4 addr del %s dev %s" % (c, br) for br, c in sorted(had - want)]
    cmds += ["ip -4 addr add %s dev %s   # if not there yet, then a gratuitous ARP" % (c, br) for br, c in sorted(want)]
    ok, why = bridge_ips_persist()
    return "\n".join(cmds) + "\n\n# %s\n%s" % (BRIDGE_IPS_FILE, (bridge_ips_file_text(n) or "(removed - no addresses)\n")
                                                 if ok else "(not written: %s)\n" % why)


def bridge_ips_repair():
    """Watchdog: a network reload (ifreload -a, Proxmox's Apply Configuration) can drop our addresses - add them back."""
    cfg = STATE["cfg"]
    for b in cfg.get("bridge_ips", []):
        if b["enabled"] and b["bridge"] in list_ifaces() and b["cidr"] not in runtime_addrs(b["bridge"]):
            with LOCK:
                rc, out = run(["ip", "-4", "addr", "add", b["cidr"], "dev", b["bridge"]])
            if rc == 0:
                send_garp(b["bridge"], b["cidr"].split("/")[0])
                NET_CACHE["t"] = 0
            log("%s was missing on %s (network reload?) - %s" % (b["cidr"], b["bridge"], "added it back" if rc == 0
                                                               else "adding it back failed: " + out[-150:]), "warn")


def bridge_ips_status(cfg):
    ok, why = bridge_ips_persist()
    q = {}
    res = {}
    for b in cfg.get("bridge_ips", []):
        if ok and b["bridge"] not in q:
            q[b["bridge"]] = sh(["ifquery", b["bridge"]])[1]
        res[b["id"]] = {"runtime": b["cidr"] in runtime_addrs(b["bridge"]),
                        "persistent": bool(ok and re.search(r"^\s*address\s+%s\s*(?:#.*)?$" % re.escape(b["cidr"]),
                                                            q.get(b["bridge"], ""), re.M)),
                        "users": bridge_ip_users(cfg, b["cidr"].split("/")[0])}
    return res, {"file": BRIDGE_IPS_FILE, "writes": ok, "why": why}


def bridge_ips_checks(add, cfg):
    items = cfg.get("bridge_ips", [])
    if not any(b["enabled"] for b in items):
        return
    st, persist = bridge_ips_status(cfg)
    for b in items:
        if not b["enabled"]:
            continue
        name, s = "bridge address %s on %s" % (b["cidr"], b["bridge"]), st[b["id"]]
        if not s["runtime"]:
            add(name, "fail", "missing on the bridge - the watchdog adds it back within 5 minutes; if it keeps "
                "disappearing, check the bridge in Proxmox (System > Network)")
        elif persist["writes"] and not s["persistent"]:
            add(name, "warn", "active, but ifquery %s does not list it - ifupdown2 did not merge %s; pve-gateway still "
                "adds it at every start" % (b["bridge"], BRIDGE_IPS_FILE))
        elif not persist["writes"]:
            add(name, "info", "active; %s" % persist["why"])
        else:
            add(name, "ok", "active and in %s" % BRIDGE_IPS_FILE)


# --------------------------------------------------------------------------- dns
# A caching DNS server for the guests: one more dnsmasq, `pvegw-dns.service`, listening only on the chosen bridges'
# addresses (port 53). It forwards to upstream servers (and per-domain servers), answers local names (static records
# and native DHCP reservations) and can catch guests' DNS to other servers (redirect). The DHCP instances keep port=0,
# so turning DNS on or off never touches DHCP.

DNS_UNIT, DNS_UNIT_PATH = "pvegw-dns", "/etc/systemd/system/pvegw-dns.service"
DNS_MARK = "# pve-gateway managed DNS"


def dns_conf_path():
    return os.path.join(DNSMASQ_DIR, "dns", "dnsmasq.conf")


def dns_hosts_path():
    return os.path.join(DNSMASQ_DIR, "dns", "hosts")


def dns_unit_text():
    return """# Generated by pve-gateway - DNS server for guests (Network tab)
[Unit]
Description=pve-gateway DNS server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStartPre=/usr/sbin/dnsmasq --test -C %s
# dnsmasq reads the names after dropping root: fail loudly instead of answering without them
ExecStartPre=/sbin/runuser -u %s -- /usr/bin/head -c 0 %s
ExecStart=/usr/sbin/dnsmasq -k -C %s
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
""" % (dns_conf_path(), dnsmasq_user(), dns_hosts_path(), dns_conf_path())


def _dns_server(v, what):
    """An upstream server: IPv4 / IPv6 address, optionally #port (dnsmasq syntax)."""
    v = str(v).strip()
    addr, _, port = v.partition("#")
    try:
        ipaddress.ip_address(addr)
    except ValueError:
        raise ApiError("%s: %s is not an IP address (optionally with #port, e.g. 10.0.0.53#5353)" % (what, v))
    if port and not (port.isdigit() and 0 < int(port) < 65536):
        raise ApiError("%s: invalid port in %s" % (what, v))
    return v


def _dns_name(v, what):
    v = str(v or "").strip().lower().rstrip(".")
    if not HOSTNAME_RE.match(v):
        raise ApiError("%s: %s is not a valid DNS name" % (what, v or "(empty)"))
    return v


def dns_listen(cfg, dns=None):
    """[(bridge, ip)] this DNS server listens on: every IPv4 address of the chosen bridges."""
    dns = dns or cfg["dns"]
    return [(x["iface"], x["ip"]) for b in dns["bridges"] for x in bridge_networks(b)]


def validate_dns(data, cfg, checks=True):
    if not isinstance(data, dict):
        raise ApiError("DNS settings must be an object")
    d = {"enabled": bool(data.get("enabled", False)), "allow_wan": bool(data.get("allow_wan", False)),
         "dhcp_names": bool(data.get("dhcp_names", True)), "log_queries": bool(data.get("log_queries", False))}
    d["bridges"] = []
    for b in _as_list(data.get("bridges", [])):
        b = str(b).strip()
        if b and not IFACE_RE.match(b):
            raise ApiError("invalid interface name %s" % b)
        if b and b not in d["bridges"]:
            d["bridges"].append(b)
    d["redirect"] = [b for b in (str(x).strip() for x in _as_list(data.get("redirect", []))) if b]
    for b in d["redirect"]:
        if b not in d["bridges"]:
            raise ApiError("DNS redirect on %s needs the DNS server to listen on %s too" % (b, b))
    d["upstream"] = [_dns_server(x, "upstream") for x in _as_list(data.get("upstream", [])) if str(x).strip()][:8]
    try:
        d["cache_size"] = int(data.get("cache_size", 1000))
    except (TypeError, ValueError):
        raise ApiError("cache size must be a number")
    if not 0 <= d["cache_size"] <= 10000:
        raise ApiError("cache size must be 0-10000 entries")
    d["domain"] = _dns_name(data["domain"], "local domain") if str(data.get("domain") or "").strip() else ""
    d["forwards"] = []
    for f in data.get("forwards", []) or []:
        if not isinstance(f, dict):
            raise ApiError("a conditional forward must be an object")
        dom = _dns_name(f.get("domain"), "conditional forward")
        servers = [_dns_server(x, "conditional forward %s" % dom) for x in _as_list(f.get("servers", [])) if str(x).strip()]
        if not servers:
            raise ApiError("conditional forward %s: give at least one server" % dom)
        if any(x["domain"] == dom for x in d["forwards"]):
            raise ApiError("conditional forward %s is listed twice" % dom)
        d["forwards"].append({"domain": dom, "servers": servers[:4]})
    d["hosts"] = []
    for h in data.get("hosts", []) or []:
        if not isinstance(h, dict):
            raise ApiError("a host record must be an object")
        name = _dns_name(h.get("name"), "host record")
        try:
            ip = str(ipaddress.ip_address(str(h.get("ip", "")).strip()))
        except ValueError:
            raise ApiError("host record %s: %s is not an IP address" % (name, h.get("ip")))
        d["hosts"].append({"name": name, "ip": ip})
    d["forwards"], d["hosts"] = d["forwards"][:100], d["hosts"][:1000]
    if not checks or not d["enabled"]:
        return d
    if not d["bridges"]:
        raise ApiError("choose at least one bridge the DNS server listens on")
    wan = {x["iface"] for x in host_networks() if x["wan"]}
    for b in d["bridges"]:
        if b not in list_ifaces():
            raise ApiError("interface %s does not exist on this host" % b)
        if not bridge_networks(b):
            raise ApiError("bridge %s has no IPv4 address to listen on" % b)
        if b in wan and not d["allow_wan"]:
            raise ApiError("%s is the WAN interface - a DNS server there answers the internet (open resolver, used for "
                           "attacks); tick \"Allow on the WAN interface\" only if a firewall limits it" % b)
    if not d["upstream"]:
        d["upstream"] = host_resolvers()
    own = {ip for _, ip in dns_listen(cfg, d)}
    for s in d["upstream"] + [x for f in d["forwards"] for x in f["servers"]]:
        if s.partition("#")[0] in own:
            raise ApiError("%s is this DNS server itself - it would ask itself in a loop" % s)
    if not dnsmasq_present():
        raise ApiError(DNSMASQ_MISSING)
    busy = dns_port_conflicts(cfg, d)
    if busy:
        raise ApiError(busy[0])
    return d


def dns_hosts_text(cfg):
    """Static records + native DHCP reservation names (hostname and hostname.<domain>, which dnsmasq adds)."""
    d = cfg["dns"]
    lines = ["%s %s" % (h["ip"], h["name"]) for h in d["hosts"]]
    if d["dhcp_names"]:
        static = {h["name"] for h in d["hosts"]}
        for n in cfg.get("dhcp", {}).get("networks", []):
            if n["enabled"]:
                lines += ["%s %s" % (r["ip"], r["hostname"]) for r in n["reservations"] if r["hostname"] and r["hostname"] not in static]
    return "\n".join(lines) + "\n" if lines else ""


def build_dns(cfg):
    d = cfg["dns"]
    ips = [ip for _, ip in dns_listen(cfg)]
    lines = [DNS_MARK, "# Generated by pve-gateway %s - managed on the Network tab; changes here are overwritten." % VERSION,
             "listen-address=%s" % ",".join(ips), "bind-interfaces", "no-resolv", "no-hosts",
             "domain-needed", "bogus-priv", "cache-size=%d" % d["cache_size"], "addn-hosts=%s" % dns_hosts_path(),
             "user=%s" % dnsmasq_user()]
    lines += ["server=%s" % s for s in d["upstream"]]
    for f in d["forwards"]:  # also reverse zones, e.g. 10.in-addr.arpa
        lines += ["server=/%s/%s" % (f["domain"], s) for s in f["servers"]]
    if d["domain"]:
        lines += ["local=/%s/" % d["domain"], "domain=%s" % d["domain"], "expand-hosts"]
    for b in d["bridges"]:
        lines.append("no-dhcp-interface=%s" % b)  # DHCP stays with pvegw-dhcp@<bridge>
    if d["log_queries"]:
        lines.append("log-queries")
    lines += ["pid-file=/run/pvegw-dns.pid", "log-facility=-"]
    return "\n".join(lines) + "\n"


def dns_unit_state():
    rc, out = sh(["systemctl", "is-active", DNS_UNIT])
    lines = out.strip().splitlines()
    st = lines[-1].strip() if lines and not lines[-1].startswith("(") else ("active" if rc == 0 else "inactive")
    for _ in range(10):
        if st not in ("activating", "deactivating", "reloading"):
            break
        time.sleep(0.5)
        rc, out = sh(["systemctl", "is-active", DNS_UNIT])
        st = out.strip().splitlines()[-1].strip() if out.strip() else "inactive"
    return st


def dns_journal(n=8):
    rc, out = sh(["journalctl", "-u", DNS_UNIT, "-n", str(n), "--no-pager", "-o", "cat"])
    return out.strip() if rc == 0 else ""


def dns_port_users():
    """Who listens on port 53: [{"proto", "addr", "proc"}]."""
    rc, out = sh(["ss", "-Hlntup", "sport", "=", ":53"])
    res = []
    for line in out.splitlines() if rc == 0 else []:
        m = re.search(r"\s(\[?[0-9a-fA-F:.*]+\]?)(?:%\S+)?:53\s", " " + line + " ")
        if not m:
            continue
        p = re.search(r'users:\(\("([^"]+)"', line)
        res.append({"proto": line.split()[0], "addr": m.group(1).strip("[]"), "proc": p.group(1) if p else "?"})
    return res


def dns_port_conflicts(cfg, d=None):
    d = d or cfg["dns"]
    ours = dns_unit_state() == "active"
    mine = {ip for _, ip in dns_listen(cfg, d)} | {ip for _, ip in (dns_listen(cfg) if cfg["dns"]["enabled"] else [])}
    out, seen = [], set()
    for u in dns_port_users():
        if u["addr"] in ("0.0.0.0", "*", "::") and (u["proc"], "*") not in seen:
            seen.add((u["proc"], "*"))
            out.append("%s listens on port 53 on all addresses - stop it, or make it listen on specific addresses "
                       "(for systemd-resolved its stub on 127.0.0.53 is fine)" % u["proc"])
        elif u["addr"] in mine and not (ours and u["proc"] == "dnsmasq") and (u["proc"], u["addr"]) not in seen:
            seen.add((u["proc"], u["addr"]))
            out.append("%s already answers DNS on %s - stop it first" % (u["proc"], u["addr"]))
    return out


def _test_dns(cfg):
    if not cfg["dns"]["enabled"] or DRY_RUN:
        return None
    if not dnsmasq_present():
        return DNSMASQ_MISSING
    d = tempfile.mkdtemp(prefix="pvegw-dns-")
    try:
        p = os.path.join(d, "c")
        atomic_write(p, build_dns(cfg).replace(dns_hosts_path(), os.path.join(d, "h")), 0o600)
        atomic_write(os.path.join(d, "h"), dns_hosts_text(cfg), 0o600)
        rc, out = run(["dnsmasq", "--test", "-C", p], check_only=True)
        return None if rc == 0 else "dnsmasq --test (DNS): %s" % out[-300:]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _dns_view(cfg):
    return (build_dns(cfg), dns_hosts_text(cfg)) if cfg["dns"]["enabled"] else None


def apply_dns(new, old=None, user="system", what="config change"):
    """Start / restart / reload (hosts only) / stop pvegw-dns. Returns error or None."""
    if DRY_RUN:
        if new["dns"]["enabled"]:
            log("[dry-run] would write %s:\n%s" % (dns_conf_path(), build_dns(new).rstrip()))
        return None
    legacy = ("dns-server/dnsmasq.conf", "dns-server/hosts")  # 1.22.1 and older
    if not new["dns"]["enabled"]:
        if os.path.exists(host_path(dns_conf_path())) or os.path.exists(os.path.join(CONF_DIR, legacy[0])) or \
                dns_unit_state() in ("active", "failed"):
            run(["systemctl", "disable", "--now", DNS_UNIT])
            for p in (host_path(dns_conf_path()), host_path(dns_hosts_path())):
                if os.path.exists(p):
                    os.remove(p)
            dnsmasq_legacy_cleanup(*legacy)
            log("%s: stopped the DNS server (%s)" % (user, what))
        return None
    if not dnsmasq_present():
        return DNSMASQ_MISSING
    up = host_path(DNS_UNIT_PATH)
    if _read(up) != dns_unit_text():
        atomic_write(up, dns_unit_text(), 0o644)
        run(["systemctl", "daemon-reload"])
    conf, hosts, hp = build_dns(new), dns_hosts_text(new), dns_hosts_path()
    cur_conf, cur_hosts, state = _read(host_path(dns_conf_path())), _read(host_path(hp)), dns_unit_state()
    if conf == cur_conf and hosts == (cur_hosts or "") and state == "active" and dnsmasq_load_state(DNS_UNIT, hp)[0] != "fail":
        return None
    dnsmasq_dir("dns")
    atomic_write(host_path(hp), hosts, 0o644, 0o755)
    atomic_write(host_path(dns_conf_path()), conf, 0o644, 0o755)
    err = dnsmasq_read_error(hp)
    if err:
        return "the DNS server (user %s) can't read its names: %s - see Debug > checks" % (dnsmasq_user(), err)
    t0 = time.time()
    if conf == cur_conf and state == "active":
        rc, out = run(["systemctl", "reload", DNS_UNIT])
        action = "reloaded its names"
    else:
        rc, out = run(["systemctl", "restart", DNS_UNIT])
        action = "started" if state != "active" else "restarted"
        if rc == 0:
            run(["systemctl", "enable", DNS_UNIT])
    state = dns_unit_state() if rc == 0 else "failed"
    if state != "active":
        j = dns_journal()
        why = out.strip()[-200:] or state
        return ("the DNS server did not start (%s): %s" % (why, j.splitlines()[-1])) if j else \
            "the DNS server did not start (%s)" % why
    ls, line = dnsmasq_wait_load(DNS_UNIT, hp, t0)
    if ls == "fail":  # it still forwards, so it stays up - but the change did not work
        return "the DNS server is running without its local names: %s" % line
    dnsmasq_legacy_cleanup(*legacy)
    log("%s: DNS server %s (%s)" % (user, action, what))
    return None


def _dns_artifact(o, n):
    if not n["dns"]["enabled"]:
        return "(DNS server stopped and its config removed)\n"
    return "# %s\n%s\n# %s\n%s" % (dns_conf_path(), build_dns(n), dns_hosts_path(), dns_hosts_text(n) or "(no names)\n")


def dns_redirect_rules(cfg):
    """nat PREROUTING lines that send guests' DNS for other servers to ours. Deliberately not --dst-type LOCAL:
    these packets are addressed to someone else (8.8.8.8, ...) - only DNS (port 53) from the chosen bridges."""
    d = cfg.get("dns") or {}
    if not d.get("enabled"):
        return []
    out = []
    for br in d.get("redirect", []):
        ips = [x["ip"] for x in bridge_networks(br)]
        if not ips:
            continue
        for p in ("udp", "tcp"):
            out.append('-A %s -i %s -p %s -m %s --dport 53 ! -d %s -m comment --comment "gw:dns" -j DNAT --to-destination %s'
                       % (CH_PRE, br, p, p, ips[0], ips[0]))
    return out


def dns_query(server, name, qtype=1, timeout=2.0):
    """One DNS question over UDP -> (rcode, [answers]) - for the Test button and the health check."""
    if MOCK:
        try:
            return MOCK.dns_query(server, name, qtype)
        except OSError as e:
            raise ApiError("no answer from %s: %s" % (server, e), 502)
    qid = random.getrandbits(16)
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    s = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53))
        data = s.recv(4096)
    except OSError as e:
        raise ApiError("no answer from %s: %s" % (server, e), 502)
    finally:
        s.close()
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != qid:
        raise ApiError("invalid answer from %s" % server, 502)
    flags, qd, an = struct.unpack("!HHH", data[2:8])
    pos = 12

    def skip_name(p):
        while p < len(data):
            ln = data[p]
            if ln == 0:
                return p + 1
            if ln >= 0xC0:
                return p + 2
            p += ln + 1
        return p
    for _ in range(qd):
        pos = skip_name(pos) + 4
    answers = []
    for _ in range(an):
        pos = skip_name(pos)
        if pos + 10 > len(data):
            break
        t, _, _, ln = struct.unpack("!HHIH", data[pos:pos + 10])
        rd = data[pos + 10:pos + 10 + ln]
        pos += 10 + ln
        if t == 1 and ln == 4:
            answers.append(socket.inet_ntoa(rd))
        elif t == 28 and ln == 16:
            answers.append(str(ipaddress.IPv6Address(rd)))
    return flags & 0xF, answers


DNS_RCODES = {0: "ok", 2: "server failure", 3: "no such name", 5: "refused"}


def dns_status(cfg):
    d = cfg["dns"]
    st = dns_unit_state() if d["enabled"] else "off"
    return {"state": st, "listen": [{"bridge": b, "ip": ip} for b, ip in dns_listen(cfg)] if d["enabled"] else [],
            "journal": dns_journal() if st not in ("active", "off") else "",
            "names": len(dns_hosts_text(cfg).splitlines()) if d["enabled"] else 0}


def dns_checks(add, cfg):
    d = cfg["dns"]
    if not d["enabled"]:
        return
    s = dns_status(cfg)
    if s["state"] != "active":
        add("DNS server", "fail", "the instance is %s - see Debug > DNS server; journal: %s" % (
            s["state"], (s["journal"].splitlines() or ["(empty)"])[-1]))
        return
    dnsmasq_file_check(add, "DNS server: local names", DNS_UNIT, dns_hosts_path())
    if not s["listen"]:
        add("DNS server", "fail", "none of %s has an IPv4 address - guests can't reach it" % ", ".join(d["bridges"]))
        return
    ip = s["listen"][0]["ip"]
    try:
        rc, ans = dns_query(ip, "proxmox.com")
        add("DNS server", "ok" if rc == 0 and ans else "warn",
            "answers on %s; proxmox.com -> %s" % (", ".join(x["ip"] for x in s["listen"]), ", ".join(ans)) if rc == 0 and ans else
            "answers on %s, but proxmox.com gives: %s - check the upstream servers" % (ip, DNS_RCODES.get(rc, "error %d" % rc)))
    except ApiError as e:
        add("DNS server", "fail", "running, but %s - check the firewall and the listen addresses" % e)
    for msg in dns_port_conflicts(cfg):
        add("DNS server: port 53", "fail", msg)


# --------------------------------------------------------------------------- updates

UPDATE = {"latest": None, "changes": [], "checked": None, "error": None, "running": False, "started": None}
UPDATE_DIR = "/var/lib/pve-gateway/update"


def parse_version(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3]) or (0,)


def fetch_remote(path, ref):
    """A file from the GitHub repo at ref (TLS verified)."""
    if MOCK:
        return MOCK.remote_file(path)
    req = urllib.request.Request("%s/%s/%s" % (REPO_RAW, urllib.parse.quote(ref, safe=""), path),
                                 headers={"User-Agent": "pve-gateway/" + VERSION})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read(4000000)


def parse_changelog(text, newer_than):
    """[{"version", "notes"}] for CHANGELOG.md sections newer than the given version."""
    out = []
    for block in re.split(r"^## ", text, flags=re.M)[1:]:
        head, _, body = block.partition("\n")
        ver = head.split()[0] if head.split() else ""
        if parse_version(ver) > parse_version(newer_than):
            out.append({"version": ver, "title": head.strip(), "notes": body.strip()})
    return out


def check_update():
    ref = STATE["cfg"].get("update_ref", "master")
    try:
        src = fetch_remote("pve-gateway.py", ref).decode("utf-8", "replace")
        m = re.search(r'^VERSION = "([^"]+)"', src, re.M)
        if not m:
            raise ValueError("no VERSION found in %s/pve-gateway.py" % ref)
        try:
            changes = parse_changelog(fetch_remote("CHANGELOG.md", ref).decode("utf-8", "replace"), VERSION)
        except Exception:
            changes = []
        UPDATE.update(latest=m.group(1), changes=changes, checked=time.time(), error=None)
        log("update check: installed %s, latest %s" % (VERSION, m.group(1)), "debug")
    except Exception as e:
        UPDATE.update(checked=time.time(), error="cannot reach GitHub: %s" % e)
        log("update check failed: %s" % e, "warn")
    return update_info()


def update_info():
    latest, ref = UPDATE["latest"], STATE["cfg"].get("update_ref", "master")
    return {"current": VERSION, "latest": latest, "ref": ref, "checked": UPDATE["checked"], "error": UPDATE["error"],
            "available": bool(latest) and parse_version(latest) > parse_version(VERSION),
            "changes": UPDATE["changes"], "running": UPDATE["running"], "url": "%s/commits/%s" % (REPO_URL, ref)}


def run_update():
    """Download the latest release files, check them, and run install.sh outside our own service
    (systemd-run), because the installer restarts pve-gateway and would otherwise kill itself."""
    if UPDATE["running"] and time.time() - (UPDATE["started"] or 0) < 600:
        raise ApiError("an update is already running", 409)
    ref = STATE["cfg"].get("update_ref", "master")
    try:
        files = {n: fetch_remote(n, ref) for n in ("pve-gateway.py", "pve-gateway.service", "install.sh")}
    except Exception as e:
        raise ApiError("download failed: %s" % e, 502)
    src = files["pve-gateway.py"].decode("utf-8", "replace")
    m = re.search(r'^VERSION = "([^"]+)"', src, re.M)
    try:
        compile(src, "pve-gateway.py", "exec")
    except SyntaxError as e:
        raise ApiError("downloaded pve-gateway.py does not compile (%s) - not installing" % e, 502)
    if not m or not files["install.sh"].startswith(b"#!/bin/sh"):
        raise ApiError("downloaded files look wrong - not installing", 502)
    new = m.group(1)
    if MOCK:
        log("[mock] update to %s: would run install.sh via systemd-run" % new, "warn")
        return {"ok": True, "version": new, "mock": True}
    os.makedirs(UPDATE_DIR, mode=0o700, exist_ok=True)
    for name, data in files.items():
        with open(os.path.join(UPDATE_DIR, name), "wb") as f:
            f.write(data)
    unit = "pve-gateway-update"
    run(["systemctl", "reset-failed", unit + ".service"], check_only=True)
    rc, out = run(["systemd-run", "--unit", unit, "--collect", "--quiet", "--description", "pve-gateway update to " + new,
                   "/bin/sh", os.path.join(UPDATE_DIR, "install.sh")])
    if rc != 0:
        raise ApiError("could not start the update: %s" % out, 500)
    UPDATE.update(running=True, started=time.time())
    log("update to %s started (journalctl -u %s)" % (new, unit))
    return {"ok": True, "version": new}


def update_checker():
    time.sleep(5 if MOCK else 120)
    while True:
        if STATE["cfg"].get("update_check", True):
            info = check_update()
            if info["available"] and STATE["cfg"].get("auto_update") and not MOCK:
                try:
                    log("auto-update: installing %s" % info["latest"])
                    run_update()
                except ApiError as e:
                    log("auto-update failed: %s" % e, "error")
        time.sleep(86400)


# --------------------------------------------------------------------------- backup
# A backup is a .tar.gz: manifest.json, config.json, and optionally the secrets pve-gateway keeps outside config.json
# (dns/<id>.ini, wireguard/<id>.key|.psk) and the Let's Encrypt certificates of its domains / wildcards.
# Local copies live in <config dir>/backups (0700 dir, 0600 files): manual ones, daily ones and a safety copy taken
# before every restore, so a restore can be undone.

BACKUP_NAME_RE = re.compile(r"^pve-gateway-\d{8}-\d{6}(?:-[a-z0-9-]{1,24})?\.tar\.gz$")
BACKUP_MAX = 30 * 1024 * 1024  # uploaded / unpacked size limit
BACKUP_KEEP = {"daily": 7, "manual": 20, "pre-restore": 10, "pre-change": 20, "pre-import": 10, "upload": 10}
# which config keys each restorable part covers; host-specific keys (listen, port, cert, key, nginx_conf,
# nginx_stream_conf, acme_webroot, letsencrypt_dir, protected_ports) are never taken from a backup
BACKUP_PARTS = {
    "rules": ("Port rules", ["rules", "forward_accept"]),
    "nat": ("Outbound NAT", ["nat"]),
    "dhcp": ("Native DHCP (settings and reservations)", ["dhcp"]),
    "bridge_ips": ("Bridge addresses", ["bridge_ips"]),
    "dns": ("DNS server", ["dns"]),
    "domains": ("Domains and wildcard certificates", ["domains", "wildcards", "acme_email", "nginx_ipv6", "nginx_http2",
                                                        "nginx_server_tokens", "nginx_session_tickets"]),
    "monitoring": ("Health checks and alerts", ["monitors", "alerts"]),
    "firewall": ("Firewall", ["firewall"]),
    "fail2ban": ("Fail2ban", ["fail2ban"]),
    "vpn": ("WireGuard VPN", ["wireguard"]),
    "access": ("Web UI access and login", ["ui_allow", "allowed_hosts", "allowed_users", "local_user", "pass_hash"]),
    "updates": ("Update settings", ["update_ref", "update_check", "auto_update", "backup_daily"]),
}
MEMBER_RE = re.compile(r"^(manifest\.json|config\.json|dns/[0-9a-f]{1,16}\.ini|wireguard/[0-9a-f]{1,16}\.(?:key|psk)|"
                       r"letsencrypt/(?:live|archive)/[A-Za-z0-9._-]{1,253}/[A-Za-z0-9._-]{1,64}|"
                       r"letsencrypt/renewal/[A-Za-z0-9._-]{1,253}\.conf)$")


def backup_dir():
    return os.path.join(CONF_DIR, "backups")


def le_root(cfg):
    """/etc/letsencrypt (the parent of the configured live dir)."""
    live = cfg.get("letsencrypt_dir", "/etc/letsencrypt/live")
    return os.path.dirname(MOCK.path_for(live) if MOCK else live)


def backup_cert_names(cfg):
    names = {d["domain"] for d in cfg["domains"] if d["tls"] == "letsencrypt"}
    return sorted(names | {wc_cert_name(w) for w in cfg["wildcards"]})


def _add_bytes(tar, name, data, mode=0o600):
    info = tarfile.TarInfo(name)
    info.size, info.mode, info.mtime = len(data), mode, int(time.time())
    tar.addfile(info, io.BytesIO(data))


def make_backup(cfg, secrets=True, certs=False, reason="manual"):
    """-> (tar.gz bytes, manifest)"""
    files = []
    if secrets:
        for sub in ("dns", "wireguard"):
            d = os.path.join(CONF_DIR, sub)
            for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                if MEMBER_RE.match("%s/%s" % (sub, f)):
                    files.append(("%s/%s" % (sub, f), os.path.join(d, f)))
    cert_names = []
    root = le_root(cfg)
    if certs:
        for name in backup_cert_names(cfg):
            if os.path.isdir(os.path.join(root, "live", name)):
                cert_names.append(name)
    if not secrets:  # config.json holds a few secrets too
        cfg = dict(cfg, pass_hash="", alerts=dict(cfg["alerts"], telegram_token="", webhook=""))
    manifest = {"app": "pve-gateway", "format": 1, "version": VERSION, "created": int(time.time()), "host": node_name(),
                "reason": reason, "secrets": bool(secrets), "certs": cert_names,
                "counts": backup_counts(cfg)}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_bytes(tar, "manifest.json", json.dumps(manifest, indent=2).encode())
        _add_bytes(tar, "config.json", json.dumps(cfg, indent=2).encode())
        for arc, path in files:
            with open(path, "rb") as f:
                _add_bytes(tar, arc, f.read())
        for name in cert_names:
            for sub in ("live", "archive"):
                d = os.path.join(root, sub, name)
                for f in sorted(os.listdir(d)) if os.path.isdir(d) else []:
                    p, arc = os.path.join(d, f), "letsencrypt/%s/%s/%s" % (sub, name, f)
                    if not MEMBER_RE.match(arc):
                        continue
                    if os.path.islink(p):  # live/<name>/x.pem -> ../../archive/<name>/xN.pem
                        info = tarfile.TarInfo(arc)
                        info.type, info.linkname, info.mtime = tarfile.SYMTYPE, os.readlink(p), int(time.time())
                        tar.addfile(info)
                    elif os.path.isfile(p):
                        with open(p, "rb") as fh:
                            _add_bytes(tar, arc, fh.read())
            ren = os.path.join(root, "renewal", name + ".conf")
            if os.path.isfile(ren):
                with open(ren, "rb") as fh:
                    _add_bytes(tar, "letsencrypt/renewal/%s.conf" % name, fh.read(), 0o644)
    return buf.getvalue(), manifest


def backup_counts(cfg):
    return {"rules": len(cfg["rules"]), "nat": len(cfg["nat"]), "dhcp": len(cfg["dhcp"]["networks"]),
            "bridge_ips": len(cfg["bridge_ips"]),
            "reservations": sum(len(n["reservations"]) for n in cfg["dhcp"]["networks"]), "domains": len(cfg["domains"]), "wildcards": len(cfg["wildcards"]),
            "monitors": len(cfg["monitors"]), "firewall_rules": len(cfg["firewall"]["rules"]),
            "tunnels": len(cfg["wireguard"]["tunnels"]),
            "peers": sum(len(t["peers"]) for t in cfg["wireguard"]["tunnels"])}


def store_backup(data, reason):
    """Write a backup into the local backup dir (0600) and prune old ones of the same kind."""
    d = backup_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    name = "pve-gateway-%s-%s.tar.gz" % (time.strftime("%Y%m%d-%H%M%S"), reason)
    while os.path.exists(os.path.join(d, name)):  # two in the same second
        time.sleep(1)
        name = "pve-gateway-%s-%s.tar.gz" % (time.strftime("%Y%m%d-%H%M%S"), reason)
    atomic_write(os.path.join(d, name), data, 0o600)
    same = sorted(f for f in os.listdir(d) if BACKUP_NAME_RE.match(f) and f.endswith("-%s.tar.gz" % reason))
    for old in same[:-BACKUP_KEEP.get(reason, 10)]:
        os.remove(os.path.join(d, old))
    return name


def backup_path(name):
    if not BACKUP_NAME_RE.match(name or ""):
        raise ApiError("invalid backup name", 400)
    p = os.path.join(backup_dir(), name)
    if not os.path.isfile(p):
        raise ApiError("backup %s not found" % name, 404)
    return p


def read_backup(data):
    """Validate an uploaded / stored backup -> (manifest, raw config, {member: bytes}, [(symlink, target)]).
    Only known file names are accepted; symlinks only inside letsencrypt/live pointing at the same archive dir."""
    if len(data) > BACKUP_MAX:
        raise ApiError("backup too large (max %d MB)" % (BACKUP_MAX // 1048576), 413)
    try:
        tar = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
        members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError):
        raise ApiError("not a pve-gateway backup (expected a .tar.gz made by pve-gateway)")
    files, links, total = {}, [], 0
    for m in members:
        if m.isdir():
            continue
        if not MEMBER_RE.match(m.name):
            raise ApiError("unexpected file in backup: %s" % m.name[:100])
        if m.issym():
            parts = m.name.split("/")
            if parts[1] != "live" or not re.match(r"^\.\./\.\./archive/%s/[A-Za-z0-9._-]{1,64}$" % re.escape(parts[2]), m.linkname):
                raise ApiError("unexpected link in backup: %s" % m.name[:100])
            links.append((m.name, m.linkname))
            continue
        if not m.isfile():
            raise ApiError("unexpected entry in backup: %s" % m.name[:100])
        total += m.size
        if total > BACKUP_MAX:
            raise ApiError("backup too large when unpacked", 413)
        files[m.name] = tar.extractfile(m).read()
    try:
        manifest = json.loads(files.get("manifest.json", b"{}"))
        raw = json.loads(files["config.json"])
    except (KeyError, ValueError):
        raise ApiError("backup is missing manifest.json or config.json")
    if manifest.get("app") != "pve-gateway" or not isinstance(raw, dict):
        raise ApiError("not a pve-gateway backup")
    return manifest, raw, files, links


def backup_info(name):
    """Manifest + what each part contains, for the restore preview."""
    with open(backup_path(name), "rb") as f:
        manifest, raw, files, links = read_backup(f.read())
    cfg = normalize_config(raw)
    parts = {}
    for key, (label, _) in BACKUP_PARTS.items():
        n = {"rules": len(cfg["rules"]), "nat": len(cfg["nat"]), "bridge_ips": len(cfg["bridge_ips"]),
             "dhcp": sum(len(x["reservations"]) for x in cfg["dhcp"]["networks"]) + len(cfg["dhcp"]["networks"]), "domains": len(cfg["domains"]) + len(cfg["wildcards"]),
             "monitoring": len(cfg["monitors"]), "firewall": len(cfg["firewall"]["rules"]),
             "vpn": len(cfg["wireguard"]["tunnels"])}.get(key)
        parts[key] = {"label": label, "count": n}
    parts["firewall"]["enabled"] = cfg["firewall"]["enabled"]
    parts["fail2ban"]["managed"] = cfg["fail2ban"]["managed"]
    return {"name": name, "manifest": manifest, "parts": parts,
            "has_secrets": any(k.startswith(("dns/", "wireguard/")) for k in files),
            "certs": sorted({k.split("/")[2] for k in files if k.startswith("letsencrypt/live/")} |
                            {l[0].split("/")[2] for l in links})}


def list_backups():
    d, out = backup_dir(), []
    for f in sorted(os.listdir(d), reverse=True) if os.path.isdir(d) else []:
        if not BACKUP_NAME_RE.match(f):
            continue
        p = os.path.join(d, f)
        item = {"name": f, "size": os.path.getsize(p), "created": int(os.path.getmtime(p)),
                "reason": f[len("pve-gateway-YYYYmmdd-HHMMSS-"):-len(".tar.gz")] or "manual"}
        try:  # the manifest is the first member - cheap to read
            with tarfile.open(p, "r:gz") as tar:
                m = tar.next()
                if m is not None and m.name == "manifest.json":
                    man = json.loads(tar.extractfile(m).read())
                    item.update(version=man.get("version"), secrets=man.get("secrets"), certs=len(man.get("certs") or []),
                                host=man.get("host"), counts=man.get("counts"))
        except (tarfile.TarError, OSError, ValueError, EOFError):
            item["broken"] = True
        out.append(item)
    return out


def _write_secret_file(path, data):
    atomic_write(path, data, 0o600, 0o700)


def restore_backup(name, parts, user, client_ip=None, host=None, fw_window=True):
    """Restore the chosen parts of a stored backup. A safety backup of the current state is taken first; if
    applying fails, the previous config and secret files come back. A restored, enabled firewall is applied with
    the usual 60 s keep-or-revert window. -> result dict for the UI / CLI."""
    parts = [p for p in parts if p in BACKUP_PARTS]
    if not parts:
        raise ApiError("choose what to restore")
    with open(backup_path(name), "rb") as f:
        manifest, raw, files, links = read_backup(f.read())
    with LOCK:
        old = STATE["cfg"]
        src = normalize_config(raw)
        new = json.loads(json.dumps(old))
        for p in parts:
            for k in BACKUP_PARTS[p][1]:
                if k in src:
                    new[k] = json.loads(json.dumps(src[k]))
        if not manifest.get("secrets"):  # a backup without secrets must not wipe the login password or alert tokens
            new["pass_hash"], new["local_user"] = old.get("pass_hash", ""), old.get("local_user", new.get("local_user"))
            for k in ("telegram_token", "webhook"):
                if not new["alerts"].get(k):
                    new["alerts"][k] = old["alerts"].get(k, "")
        if "firewall" in parts:  # applied separately (keep-or-revert); saved with the rest only when off
            fw_new, new["firewall"] = new["firewall"], old["firewall"]
        warnings = []
        if "access" in parts and client_ip:  # same lock-out checks as the Settings page
            hint = " - restore without \"Web UI access and login\", or change it in the backup's source first"
            if not ui_client_allowed(client_ip, new):
                raise ApiError("you would be locked out: the backup allows the web UI only from %s, not from your IP %s%s"
                               % (", ".join(new["ui_allow"]), client_ip, hint))
            if host and not host_allowed(host, new):
                raise ApiError("you would be locked out: you opened the UI as %r, which the backup's allowed hostnames "
                               "don't include%s" % (host, hint))
            if not new.get("pass_hash") and user not in new.get("allowed_users", []):
                raise ApiError("you would be locked out: %s is not among the backup's allowed users%s" % (user, hint))
        if "vpn" in parts and new["wireguard"]["tunnels"] and not wg_installed():
            raise ApiError("the backup has WireGuard tunnels but wireguard-tools is not installed - install it on the VPN "
                           "tab first, or restore without \"WireGuard VPN\"")
        if "fail2ban" in parts and new["fail2ban"]["managed"] and not f2b_installed():
            raise ApiError("the backup manages fail2ban but it is not installed - install it on the Security tab first, "
                           "or restore without \"Fail2ban\"")
        # secret files the restored parts need
        writes = {}
        if "domains" in parts:
            for w in new["wildcards"]:
                data = files.get("dns/%s.ini" % w["id"])
                if data is not None:
                    writes[cred_path(w)] = data
                elif not os.path.exists(cred_path(w)):
                    warnings.append("no DNS credentials for *.%s in the backup - enter them in its Edit dialog" % w["zone"])
        if "vpn" in parts:
            for t in new["wireguard"]["tunnels"]:
                for item in [t] + t["peers"]:
                    for ext in ("key", "psk"):
                        data = files.get("wireguard/%s.%s" % (item["id"], ext))
                        path = os.path.join(CONF_DIR, "wireguard", "%s.%s" % (item["id"], ext))
                        if data is not None:
                            writes[path] = data
                if not files.get("wireguard/%s.key" % t["id"]) and not wg_secret(t["id"] + ".key"):
                    raise ApiError("the backup has no private key for tunnel %s (made without secrets) - restore it "
                                   "without \"WireGuard VPN\", or use a backup that includes secrets" % t["name"])
        safety = safety_backup(old, "pre-restore")
        before = {p: (open(p, "rb").read() if os.path.exists(p) else None) for p in writes}
        for p, data in writes.items():
            _write_secret_file(p, data)

        def undo():  # the secret files go back too when applying fails
            for p, data in before.items():
                if data is None:
                    try:
                        os.remove(p)
                    except OSError:
                        pass
                else:
                    _write_secret_file(p, data)
        if "firewall" in parts:
            new["firewall"] = fw_new
        # a restored, enabled firewall gets the usual keep-or-revert window; the CLI has no browser to confirm in
        confirm = ("firewall",) if "firewall" in parts and fw_window and fw_new["enabled"] else ()
        if "nat" in parts and fw_window and nat_needs_confirm(old, new):
            confirm += ("nat",)
        if "bridge_ips" in parts and fw_window and old["bridge_ips"]:
            confirm += ("bridge_ips",)
        try:
            txn(new, user, "restore of backup %s (%s)" % (name, ", ".join(parts)), old=old, confirm=confirm, undo=undo)
        except ApiError as e:
            msg = str(e)
            raise ApiError(("restore failed: %s" if "nothing was changed" in msg or "also failed" in msg else
                            "restore failed, nothing was changed: %s") % msg, 500)
        restored_certs = []
        if "domains" in parts:
            restored_certs, skipped = restore_certs(new, files, links)
            if restored_certs:
                apply_nginx(new)
            if skipped:
                warnings.append("certificates already on this host were kept: " + ", ".join(skipped))
        missing = [d["domain"] for d in new["domains"] if "domains" in parts and d["enabled"] and d["tls"] == "letsencrypt"
                   and not cert_info(new, d["domain"], fresh=True)["exists"]]
        if missing:
            warnings.append("no certificate yet for %s - click Cert on the Domains tab" % ", ".join(missing[:5]))
    log("%s restored %s from %s (safety backup: %s)" % (user, ", ".join(parts), name, safety))
    return {"ok": True, "safety": safety, "certs": restored_certs, "warnings": warnings,
            "firewall_pending": "firewall" in PENDING}


def restore_certs(cfg, files, links):
    """Unpack certificates from the backup for names that don't exist on this host yet (moving to a new host).
    Existing certificates are never overwritten. -> (restored, skipped)"""
    root = le_root(cfg)
    names = sorted({k.split("/")[2] for k in files if k.startswith(("letsencrypt/live/", "letsencrypt/archive/"))} |
                   {l[0].split("/")[2] for l in links})
    restored, skipped = [], []
    for name in names:
        if os.path.exists(os.path.join(root, "live", name)):
            skipped.append(name)
            continue
        for arc, data in files.items():
            parts = arc.split("/")
            if len(parts) == 4 and parts[2] == name and parts[1] in ("live", "archive"):
                _write_secret_file(os.path.join(root, parts[1], name, parts[3]), data)
        for arc, target in links:
            parts = arc.split("/")
            if parts[2] == name:
                p = os.path.join(root, "live", name, parts[3])
                os.makedirs(os.path.dirname(p), exist_ok=True)
                if os.path.lexists(p):
                    os.remove(p)
                os.symlink(target, p)
        ren = files.get("letsencrypt/renewal/%s.conf" % name)
        if ren is not None:
            os.makedirs(os.path.join(root, "renewal"), exist_ok=True)
            with open(os.path.join(root, "renewal", name + ".conf"), "wb") as f:
                f.write(ren)
        restored.append(name)
    for name in restored:
        CERT_CACHE.pop(name, None)
    return restored, skipped


def backup_loop():
    """Daily local backup (with secrets, without certificates) while backup_daily is on."""
    time.sleep(30 if MOCK else 300)
    while True:
        try:
            if STATE["cfg"].get("backup_daily", True):
                last = [b for b in list_backups() if b["reason"] == "daily"]
                if not last or time.time() - last[0]["created"] > 86400 - 600:
                    data, _ = make_backup(STATE["cfg"], secrets=True, certs=False, reason="daily")
                    log("daily backup: %s" % store_backup(data, "daily"))
        except Exception as e:  # never let the loop die
            log("daily backup failed: %s" % e, "error")
        time.sleep(3600)


# --------------------------------------------------------------------------- transactions
# Every change that touches the host goes through txn(): Validate (the caller) -> safety backup (where required) ->
# Dry-run (build + test) -> Apply -> Verify -> Commit (save_config). If a step fails, the parts already applied go
# back to the previous config, that is verified too, and the error says which state the host is in.
# Risky parts (the firewall; later outbound NAT on the WAN and gateway bridge IPs) are commit-confirmed: applied, but
# saved only once the admin confirms within CONFIRM_SECONDS. A server-side timer reverts them otherwise, so a lost
# browser or session can't leave the host locked out.

CONFIRM_SECONDS = 60
PENDING = {}  # component -> {"old": {cfg key: value}, "deadline": ts, "timer": Timer, "token": object, "user", "what"}
CONFIRMABLE = {"firewall": ("firewall",), "nat": ("nat",), "bridge_ips": ("bridge_ips",)}  # pending part -> the config keys it holds back
SECRET_FIELDS = ("pass_hash", "telegram_token", "webhook", "private_key", "preshared_key", "psk", "password", "secret")


class DryRun(Exception):
    """Raised by txn(dry_run=True): the HTTP layer answers 200 with the preview, nothing was changed."""

    def __init__(self, preview):
        Exception.__init__(self, "dry run")
        self.preview = preview


def atomic_write(path, data, mode=0o600, dir_mode=None):
    """Write <path>.tmp, fsync, rename: readers never see half a file. data: str or bytes; None removes the file."""
    if data is None:
        if os.path.lexists(path):
            os.remove(path)
        return
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d, **({"mode": dir_mode} if dir_mode else {}))
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)  # O_CREAT's mode is ignored for an existing .tmp
        with os.fdopen(fd, "wb" if isinstance(data, bytes) else "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def _secret_key(k):
    return any(s in str(k).lower() for s in SECRET_FIELDS)


def _masked(v, key=""):
    if _secret_key(key):
        return "(hidden)" if v else v
    if isinstance(v, dict):
        return {k: _masked(x, k) for k, x in v.items()}
    if isinstance(v, list):
        return [_masked(x) for x in v]
    return v


def _brief(v, key=""):
    v = _masked(v, key)
    s = v if isinstance(v, str) else json.dumps(v, sort_keys=True, ensure_ascii=False)
    return s if len(s) <= 120 else s[:117] + "..."


def _item_label(x):
    for k in ("name", "label", "cidr", "bridge", "domain", "zone", "ext_port", "source", "hostname", "ip"):
        if x.get(k):
            return str(x[k])
    return str(x.get("id", "?"))


def _keyed(v):
    return isinstance(v, list) and all(isinstance(x, dict) and "id" in x for x in v)


def cfg_diff(old, new, path=""):
    """What changes between two configs: [{"op": add|remove|change, "path", "old", "new"}], secrets hidden.
    Lists of objects are matched by id, so editing one rule shows as that rule's fields, not as a new list."""
    out = []

    def d(op, p, o, n, key=""):
        out.append({"op": op, "path": p, "old": None if o is None else _brief(o, key),
                    "new": None if n is None else _brief(n, key)})
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new), key=str):
            p = "%s.%s" % (path, k) if path else str(k)
            if k not in old:
                d("add", p, None, new[k], k)
            elif k not in new:
                d("remove", p, old[k], None, k)
            elif old[k] != new[k]:
                if _secret_key(k):
                    d("change", p, "(hidden)", "(hidden)")
                else:
                    out.extend(cfg_diff(old[k], new[k], p))
    elif _keyed(old) and _keyed(new) and (old or new):
        ob, nb = {x["id"]: x for x in old}, {x["id"]: x for x in new}
        for x in old:
            if x["id"] not in nb:
                d("remove", "%s[%s]" % (path, _item_label(x)), x, None)
        for x in new:
            p = "%s[%s]" % (path, _item_label(x))
            if x["id"] not in ob:
                d("add", p, None, x)
            elif ob[x["id"]] != x:
                out.extend(cfg_diff(ob[x["id"]], x, p))
        if [i for i in (x["id"] for x in old) if i in nb] != [i for i in (x["id"] for x in new) if i in ob]:
            d("change", path + " (order)", [_item_label(x) for x in old], [_item_label(x) for x in new])
    else:
        d("change", path, old, new, path.rsplit(".", 1)[-1])
    return out


def fmt_diff(x):
    return {"add": "+ %s = %s" % (x["path"], x["new"]), "remove": "- %s (was %s)" % (x["path"], x["old"])}.get(
        x["op"], "~ %s: %s -> %s" % (x["path"], x["old"], x["new"]))


def _nginx_view(cfg):
    if not cfg.get("domains") and not proxy_rules(cfg):
        return None
    return build_nginx(cfg), build_nginx_stream(cfg, True)


def _fw_changed(o, n):
    return o["firewall"] != n["firewall"] or (n["firewall"]["enabled"] and fw_safety(o) != fw_safety(n))


def _verify_rules(cfg):
    return None if DRY_RUN or hooks_active() else "pve-gateway's iptables hooks are missing after the apply"


def _test_rules(cfg):
    if DRY_RUN:
        return None
    rc, out = run(["iptables-restore", "--test", "--noflush"], build_ruleset(cfg), check_only=True)
    return None if rc == 0 else "iptables-restore --test: " + out[-300:]


def _test_fw(cfg):
    if cfg["firewall"]["backend"] != "custom" or DRY_RUN:
        return None
    for v6, restore in ((False, "iptables-restore"), (True, "ip6tables-restore")):
        rc, out = run([restore, "--test", "--noflush"], fw_iptables(cfg, v6), check_only=True)
        if rc != 0:
            return "%s --test: %s" % (restore, out[-300:])
    return None


def _fw_artifact(cfg):
    if cfg["firewall"]["backend"] == "custom":
        return fw_iptables(cfg, False) + fw_iptables(cfg, True)
    rows = [(a, p, ",".join(po), s or "any", why) for a, p, po, s, why, _ in fw_safety(cfg)] if cfg["firewall"]["enabled"] else []
    rows += [(r["action"], r["proto"], ",".join(r["ports"]), r["source"] or "any", r["comment"] or r["id"])
             for r in cfg["firewall"]["rules"] if r["enabled"] and cfg["firewall"]["enabled"]]
    return "".join("%s %s %s from %s (%s)\n" % r for r in rows) or "(no pve-gateway rules in the Proxmox firewall)\n"


def _wg_artifact(o, n):
    ob = {t["id"]: t for t in o["wireguard"]["tunnels"]}
    out = []
    for t in n["wireguard"]["tunnels"]:
        if ob.get(t["id"]) != t:
            conf = re.sub(r"(?m)^(PrivateKey|PresharedKey) = .*$", r"\1 = (hidden)", wg_server_conf(t))
            out.append("# %s\n%s" % (wg_conf_path(t), scrub(conf)))
    gone = [t["name"] for t in o["wireguard"]["tunnels"] if t["id"] not in {x["id"] for x in n["wireguard"]["tunnels"]}]
    if gone:
        out.append("# stopped and removed: %s\n" % ", ".join(gone))
    return "\n".join(out)


def _dhcp_artifact(o, n):
    ob = {x["id"]: x for x in o["dhcp"]["networks"]}
    out = []
    for x in n["dhcp"]["networks"]:
        if ob.get(x["id"]) != x:
            out.append("# %s\n%s# %s\n%s" % (dhcp_conf_path(x["bridge"]), build_dnsmasq(x) if x["enabled"] else "(disabled - instance stopped)\n",
                                             dhcp_hosts_path(x["bridge"]), build_hosts(x) or "(no reservations)\n"))
    gone = [x["bridge"] for x in o["dhcp"]["networks"] if x["id"] not in {y["id"] for y in n["dhcp"]["networks"]}]
    if gone:
        out.append("# DHCP stopped and removed on: %s\n" % ", ".join(gone))
    return "\n".join(out)


# (key, changed(old, new), apply(new, old, user, what) -> error, verify(cfg) -> error, test(cfg) -> error,
#  artifact(old, new) -> text). Applied in this order and rolled back in reverse.
COMPONENTS = (
    ("wireguard", lambda o, n: o["wireguard"]["tunnels"] != n["wireguard"]["tunnels"],
     lambda n, o, u, w: apply_wg(n, o, u, w), None, None, _wg_artifact),
    ("bridge_ips", lambda o, n: o["bridge_ips"] != n["bridge_ips"], lambda n, o, u, w: apply_bridge_ips(n, o, u, w),
     _verify_bridge_ips, None, _bridge_ips_artifact),
    ("rules", lambda o, n: build_ruleset(o) != build_ruleset(n), lambda n, o, u, w: apply_rules(n),
     _verify_rules, _test_rules, lambda o, n: build_ruleset(n)),
    ("nginx", lambda o, n: _nginx_view(o) != _nginx_view(n), lambda n, o, u, w: apply_nginx(n), None, None,
     lambda o, n: "\n".join(x for x in (_nginx_view(n) or ("(no nginx config)",)) if x)),
    ("dhcp", lambda o, n: o["dhcp"] != n["dhcp"], lambda n, o, u, w: apply_dhcp(n, o, u, w), None, _test_dhcp, _dhcp_artifact),
    ("dns", lambda o, n: _dns_view(o) != _dns_view(n), lambda n, o, u, w: apply_dns(n, o, u, w), None, _test_dns, _dns_artifact),
    ("firewall", _fw_changed, lambda n, o, u, w: apply_fw(n, o["firewall"]), None, _test_fw, lambda o, n: _fw_artifact(n)),
    ("fail2ban", lambda o, n: o["fail2ban"] != n["fail2ban"], lambda n, o, u, w: apply_f2b(n), None, None,
     lambda o, n: json.dumps(n["fail2ban"], indent=2) + "\n"),
)
COMP = {c[0]: c for c in COMPONENTS}


def changed_components(old, new):
    """The parts of the host a config change touches, in apply order - only those are applied."""
    return [c[0] for c in COMPONENTS if c[1](old, new)]


def safety_backup(cfg, reason="pre-change"):
    """A local backup of the config (with secrets) before a risky change, so it can be undone from Settings > Backups."""
    try:
        data, _ = make_backup(cfg, secrets=True, certs=False, reason=reason)
        return store_backup(data, reason)
    except (OSError, ApiError, tarfile.TarError) as e:
        raise ApiError("cannot take the safety backup, nothing was changed: %s" % e, 500)


def txn_preview(old, new, comps, diff, confirm):
    res = {"dry_run": True, "changes": diff, "components": comps, "confirm": confirm, "tests": {}, "artifacts": {}}
    for c in comps:
        _, _, _, _, test, artifact = COMP[c]
        res["tests"][c] = (test(new) if test else None) or "ok"
        try:
            res["artifacts"][c] = artifact(old, new)
        except (ApiError, OSError, ValueError) as e:
            res["artifacts"][c] = "(cannot build: %s)" % e
    return res


def _apply_parts(keys, new, old, user, what):
    """Apply the given components (in COMPONENTS order) -> [error per failed part]."""
    errs = []
    for c in keys:
        _, _, apply, verify, _, _ = COMP[c]
        err = apply(new, old, user, what) or (verify(new) if verify else None)
        if err:
            errs.append("%s: %s" % (c, err))
    return errs


def txn(new, user, what, old=None, confirm=(), safety=None, dry_run=False, undo=None):
    """Apply a validated config and save it, or change nothing. confirm: components kept only if confirmed in time
    (pending_confirm); safety: take a safety backup (reason) first; undo: called after a rollback (e.g. to restore
    files the caller wrote). -> {"changed", "changes", "pending", "safety"}; raises ApiError or DryRun."""
    with LOCK:
        old = STATE["cfg"] if old is None else old
        diff = cfg_diff(old, new)
        comps = changed_components(old, new)
        touched = [c for c in CONFIRMABLE if any(old.get(k) != new.get(k) for k in CONFIRMABLE[c])]
        # a part changed again while it waits stays on probation: keeping it means confirming the newest state
        confirm = [c for c in touched if (comps and c in confirm) or c in PENDING]
        if dry_run:
            raise DryRun(txn_preview(old, new, comps, diff, confirm))
        for c in comps:  # dry-run first: a ruleset iptables-restore refuses never reaches the host
            test = COMP[c][4]
            err = test(new) if test else None
            if err:
                raise ApiError("%s - nothing was changed" % err, 400)
        saved = safety_backup(old, safety) if safety and comps else None
        applied, err = [], None
        for c in comps:
            applied.append(c)
            errs = _apply_parts([c], new, old, user, what)
            if errs:
                err = errs[0].split(": ", 1)[1]
                break
        if err:
            problems = _apply_parts(list(reversed(applied)), old, new, user, "rollback: " + what)
            if undo:
                undo()
            log("%s: %s failed (%s) - %s" % (user, what, err, "rolled back" if not problems else
                                               "ROLLBACK FAILED: " + "; ".join(problems)), "error")
            if problems:
                raise ApiError("%s (restoring the previous configuration also failed: %s)" % (err, "; ".join(problems)), 500)
            raise ApiError(err, 500)
        for c in confirm:
            pending_start(c, old, user, what)
        STATE["cfg"] = new
        save_config(new)  # pending parts are saved with their previous values
    log("%s: %s (%s)%s" % (user, what, ", ".join(comps) or "settings only",
                          " - waiting for confirmation" if confirm else ""))
    for x in diff[:100]:
        log("  " + fmt_diff(x), "debug")
    return {"changed": comps, "changes": diff, "pending": confirm, "safety": saved}


def persisted(cfg):
    """The config as it is saved: parts waiting for confirmation keep their previous value on disk."""
    held = {}
    for p in PENDING.values():
        held.update(p["old"])
    return dict(cfg, **held) if held else cfg


def pending_start(comp, old, user, what):
    p = PENDING.get(comp)
    if p:  # changed again within the window: going back still means the last confirmed state
        p["timer"].cancel()
        held = p["old"]
    else:
        held = {k: json.loads(json.dumps(old[k])) for k in CONFIRMABLE[comp]}
    token = object()
    t = threading.Timer(CONFIRM_SECONDS, pending_revert, args=(comp, "timer", token))
    t.daemon = True
    PENDING[comp] = {"old": held, "deadline": time.time() + CONFIRM_SECONDS, "timer": t, "token": token,
                     "user": user, "what": what}
    t.start()


def _pending_drop(comp):
    p = PENDING.pop(comp, None)
    if p:
        p["timer"].cancel()


def pending_confirm(comp, user):
    with LOCK:
        if comp not in PENDING:
            raise ApiError("nothing to confirm - the change was already reverted or kept", 409)
        what = PENDING[comp]["what"]
        _pending_drop(comp)
        save_config(STATE["cfg"])
    log("%s confirmed: %s" % (user, what))


def pending_revert(comp, user, token=None):
    """Put the held-back part back (Revert button or the timer). -> list of problems."""
    with LOCK:
        p = PENDING.get(comp)
        if not p or (token is not None and p["token"] is not token):
            return []  # already confirmed / reverted, or a newer change restarted the window
        _pending_drop(comp)
        cur = STATE["cfg"]
        back = dict(cur, **p["old"])
        problems = _apply_parts(changed_components(cur, back), back, cur, user, "revert: " + p["what"])
        STATE["cfg"] = back
        save_config(back)
    if token is not None:
        log("%s was not confirmed within %d s - the previous state is back" % (p["what"], CONFIRM_SECONDS), "warn")
    else:
        log("%s reverted: %s" % (user, p["what"]))
    for x in problems:
        log("revert: " + x, "error")
    return problems


def pending_state():
    now = time.time()
    return [{"component": c, "what": p["what"], "user": p["user"], "seconds": max(0, int(p["deadline"] - now))}
            for c, p in sorted(PENDING.items())]


# --------------------------------------------------------------------------- auth

def hash_password(pw, iters=200000):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iters)
    return "pbkdf2_sha256$%d$%s$%s" % (iters, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def check_password(pw, stored):
    try:
        _, iters, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), int(iters))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


def pve_ticket(params):
    """POST /access/ticket on the local Proxmox API. Returns the "data" dict or None."""
    body = urllib.parse.urlencode(params).encode()
    ctx = ssl._create_unverified_context()  # localhost only
    try:
        with urllib.request.urlopen("https://127.0.0.1:8006/api2/json/access/ticket", body,
                                    timeout=10, context=ctx) as resp:
            return json.load(resp).get("data") or None
    except Exception:
        return None


def pve_login(user, pw):
    """Returns (canonical user, None) on success, (user, challenge ticket) if a second factor is needed."""
    if "@" not in user:
        user += "@pam"
    d = pve_ticket({"username": user, "password": pw})
    if not d or not d.get("ticket"):
        return None, None
    if d.get("NeedTFA"):
        return d.get("username") or user, d["ticket"]
    return d.get("username"), None


def pve_tfa(user, challenge, code):
    """Second step: TOTP code (or "recovery:<code>") against the challenge ticket."""
    code = code if ":" in code else "totp:" + code
    d = pve_ticket({"username": user, "tfa-challenge": challenge, "password": code})
    return d.get("username") if d and d.get("ticket") and not d.get("NeedTFA") else None


def authenticate(user, pw):
    """(user, None) ok, (None, None) failed, (user, challenge) second factor needed."""
    cfg = STATE["cfg"]
    if cfg.get("pass_hash"):
        ok = hmac.compare_digest(user.encode(), cfg.get("local_user", "admin").encode()) and check_password(pw, cfg["pass_hash"])
        return (user if ok else None), None
    u, challenge = pve_login(user, pw)
    if not u or u not in cfg.get("allowed_users", []):
        return None, None
    return u, challenge


# --------------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "pve-gateway/" + VERSION
    sys_version = ""
    timeout = 30

    def log_message(self, fmt, *args):
        log("%s %s" % (self.client_address[0], fmt % args), "debug")

    def send(self, code, body, ctype="application/json", cookies=(), headers=()):
        if ctype == "application/json":
            body = json.dumps(body)
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype if "charset" in ctype or not ctype.startswith(("text/", "application/j"))
                         else ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def dry_run(self):
        return "dry_run=1" in (urllib.parse.urlsplit(self.path).query or "")

    def body(self):
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not raw.isdigit():  # "-1" would make rfile.read() read until the client hangs up
            raise ApiError("invalid Content-Length", 400)
        n = int(raw)
        if n > 65536:
            raise ApiError("request too large", 413)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise ApiError("invalid JSON")

    def body_raw(self, limit):
        raw = (self.headers.get("Content-Length") or "0").strip()
        if not raw.isdigit():
            raise ApiError("invalid Content-Length", 400)
        if int(raw) > limit:
            raise ApiError("upload too large (max %d MB)" % (limit // 1048576), 413)
        return self.rfile.read(int(raw))

    def cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return None

    def client_ip(self):
        return norm_ip(self.client_address[0])

    def ua_hash(self):
        return hashlib.sha256((self.headers.get("User-Agent") or "").encode()).hexdigest()[:16]

    def sid_cookie(self):
        # __Host- needs Secure; cookies are not isolated by port, so the session is also bound to IP + browser
        return "__Host-pvegw_sid" if self.server.tls else "pvegw_sid"

    def session_user(self):
        tok = self.cookie(self.sid_cookie())
        s = SESSIONS.get(tok) if tok else None
        if s and s[1] > time.time() and s[2] == self.client_ip() and s[3] == self.ua_hash():
            s[1] = time.time() + SESSION_TTL
            return s[0]
        return None

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        path = urllib.parse.urlsplit(self.path).path
        try:
            if not host_allowed(self.headers.get("Host"), STATE["cfg"]):
                log("rejected Host %r from %s" % (self.headers.get("Host"), self.client_ip()), "warn")
                return self.send(421, "pve-gateway: unknown hostname %r. Open the UI by IP address, or allow the name:\n"
                                 "  pve-gateway ui-host %s\n" % (self.headers.get("Host"), (self.headers.get("Host") or "").split(":")[0]),
                                 "text/plain")
            if method == "GET" and path in STATIC:
                ctype, content = STATIC[path]
                return self.send(200, content, ctype)
            if not path.startswith("/api/"):
                return self.send(404, {"error": "not found"})
            # custom header can't be sent cross-site without CORS preflight -> CSRF protection
            if method != "GET" and self.headers.get("X-PVEGW") != "1":
                return self.send(403, {"error": "missing X-PVEGW header"})
            if path == "/api/login" and method == "POST":
                return self.login()
            if path == "/api/authinfo" and method == "GET":
                local = bool(STATE["cfg"].get("pass_hash"))
                return self.send(200, {"mode": "local" if local else "pve", "mock": bool(MOCK),
                                       "user": "admin" if MOCK else "" if local else "root@pam"})
            user = self.session_user()
            if not user:
                return self.send(401, {"error": "login required"})
            self.api(method, path, user)
        except DryRun as e:  # ?dry_run=1: what would change, nothing applied
            self.send(200, e.preview)
        except ApiError as e:
            self.send(e.code, {"error": str(e)})
        except Exception:
            traceback.print_exc()
            self.send(500, {"error": "internal error"})

    def login(self):
        ip, now = self.client_ip(), time.time()
        with LOGIN_LOCK:
            for k in [k for k, v in FAILS.items() if now - v[1] > LOGIN_WINDOW]:
                FAILS.pop(k, None)
            for k in [k for k, v in TFA_PENDING.items() if v["exp"] < now]:
                TFA_PENDING.pop(k, None)
            f = FAILS.get(ip)
            if f and f[0] >= LOGIN_MAX_FAILS:
                raise ApiError("too many failed attempts - try again in %d minutes"
                               % max(1, int((f[1] + LOGIN_WINDOW - now) // 60) + 1), 429)
            if ip in LOGIN_INFLIGHT or len(LOGIN_INFLIGHT) >= 8:
                raise ApiError("another login is being checked - try again in a moment", 429)
            LOGIN_INFLIGHT.add(ip)
            FAILS.setdefault(ip, [0, now])[0] += 1  # counted before checking, so parallel guesses can't skip it
        try:
            d = self.body()
            if d.get("tfa_id"):
                p = TFA_PENDING.pop(str(d["tfa_id"]), None)
                user = None
                if p and p["ip"] == ip and p["exp"] > now:
                    user = pve_tfa(p["user"], p["ticket"], str(d.get("code", "")).strip())
                    user = user if user in STATE["cfg"].get("allowed_users", []) else None
            else:
                user, challenge = authenticate(str(d.get("username", "")), str(d.get("password", "")))
                if user and challenge:
                    tid = secrets.token_urlsafe(16)
                    TFA_PENDING[tid] = {"user": user, "ticket": challenge, "ip": ip, "exp": now + 300}
                    return self.send(200, {"tfa": tid})
        finally:
            with LOGIN_LOCK:
                LOGIN_INFLIGHT.discard(ip)
        if not user:
            time.sleep(1)
            log("login failed from %s" % ip, "warn")  # fail2ban jail "pve-gateway" matches this line
            raise ApiError("invalid credentials or user not allowed", 401)
        with LOGIN_LOCK:
            FAILS.pop(ip, None)
        for k in [k for k, v in SESSIONS.items() if v[1] < now]:
            SESSIONS.pop(k, None)
        tok = secrets.token_urlsafe(32)
        SESSIONS[tok] = [user, now + SESSION_TTL, ip, self.ua_hash()]
        log("login %s from %s" % (user, ip))
        secure = "; Secure" if self.server.tls else ""
        self.send(200, {"user": user}, cookies=["%s=%s; Path=/; HttpOnly; SameSite=Strict%s" % (self.sid_cookie(), tok, secure)])

    def api(self, method, path, user):
        cfg = STATE["cfg"]
        if path == "/api/logout" and method == "POST":
            SESSIONS.pop(self.cookie(self.sid_cookie()), None)
            return self.send(200, {"ok": True}, cookies=["%s=; Path=/; Max-Age=0%s" % (
                self.sid_cookie(), "; Secure" if self.server.tls else "")])
        if path == "/api/state" and method == "GET":
            return self.send(200, {
                "user": user, "version": VERSION, "rules": cfg["rules"], "counters": counters(),
                "ui_open": not cfg.get("ui_allow"),
                "update": {"available": update_info()["available"], "latest": UPDATE["latest"]},
                "web_ports": [{"name": n, "status": st, "detail": dt} for n, st, dt in port_checks(cfg)]
                if cfg["domains"] and view_wants_ports(self) else None,
                "ifaces": list_ifaces(), "networks": host_networks(), "dry_run": DRY_RUN, "mock": bool(MOCK),
                "status": {"ip_forward": ip_forward_on(), "active": DRY_RUN or hooks_active(),
                           "last_apply": STATE["last_apply"], "last_error": STATE["last_error"]},
                "domains": cfg["domains"], "domain_status": domain_status(cfg), "acme_email": cfg.get("acme_email", ""),
                "wildcards": cfg["wildcards"], "wildcard_status": wildcard_status(cfg), "dns_providers": DNS_PROVIDERS,
                "nginx": {"last_apply": NGINX["last_apply"], "last_error": NGINX["last_error"]},
                "pending": pending_state(),
            })
        if path == "/api/wireguard" and method == "GET":
            tunnels = []
            for t in cfg["wireguard"]["tunnels"]:
                tunnels.append(dict(t, status=wg_status(t), health=wg_health(t),
                                    peers=[dict(p, has_key=bool(wg_secret(p["id"] + ".key"))) for p in t["peers"]]))
            return self.send(200, {"installed": wg_installed(), "job": WG_JOB, "tunnels": tunnels, "defaults": wg_defaults(cfg),
                                   "unknown": wg_orphans(cfg) if wg_installed() else [],
                                   "auto_recover": bool(cfg["wireguard"].get("auto_recover"))})
        if path == "/api/wireguard/settings" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], wireguard=dict(STATE["cfg"]["wireguard"],
                                                        auto_recover=bool(self.body().get("auto_recover"))))
                save_config(new)
                STATE["cfg"] = new
            log("%s turned WireGuard auto-recovery %s" % (user, "on" if new["wireguard"]["auto_recover"] else "off"))
            return self.send(200, {"ok": True})
        if path == "/api/wireguard/adopt" and method == "POST":
            name = str(self.body().get("name", "")).strip()
            with LOCK:
                cfg = STATE["cfg"]
                t, before = wg_adopt(cfg, name)
                new = dict(cfg, wireguard=dict(cfg["wireguard"], tunnels=cfg["wireguard"]["tunnels"] + [t]))
                try:
                    wg_save(new, cfg, user, "adopted WireGuard tunnel %s (%d peer(s))" % (name, len(t["peers"])), dry_run=self.dry_run())
                except (ApiError, DryRun):  # a preview or a failure leaves the key files as they were
                    for p, data in before.items():
                        if data is None:
                            try:
                                os.remove(p)
                            except OSError:
                                pass
                        else:
                            _write_secret_file(p, data.encode())
                    raise
            return self.send(200, {"ok": True, "tunnel": t["name"], "peers": len(t["peers"]),
                                   "keys": sum(1 for p in t["peers"] if wg_secret(p["id"] + ".key"))})
        if path == "/api/wireguard/install" and method == "POST":
            wg_install()
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/wireguard/tunnels(?:/([0-9a-f]{1,16}))?(?:/peers(?:/([0-9a-f]{1,16}))?(/config)?)?$", path)
        if m:
            return self.wireguard_api(method, path, m.group(1), m.group(2), bool(m.group(3)), user)
        if path == "/api/sdn" and method == "GET":
            return self.send(200, sdn_info())
        if path == "/api/nginx/stream-install" and method == "POST":
            log("%s started the nginx stream module installation" % user)
            err = stream_install()
            if err:
                raise ApiError(err, 500)
            return self.send(200, {"ok": True})
        if path == "/api/sdn/install" and method == "POST":
            dnsmasq_install()
            log("%s started the dnsmasq installation" % user)
            return self.send(200, {"ok": True})
        if path == "/api/sdn/apply" and method == "POST":
            sdn_apply()
            log("%s applied the SDN configuration" % user)
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/sdn/(zones|vnets)(?:/([a-z][a-z0-9]{1,7}))?(?:/(subnets|ips)(?:/([0-9a-z.-]{1,40}))?)?$", path)
        if m:
            return self.sdn_api(method, m.group(1), m.group(2), m.group(3), m.group(4), user)
        if path == "/api/nat" and method == "GET":
            return self.send(200, {"rules": cfg["nat"], "counters": nat_counters(), "conflicts": nat_foreign(cfg),
                                   "ifaces": list_ifaces(), "networks": host_networks(), "ip_forward": ip_forward_on(),
                                   "forward_accept": cfg.get("forward_accept", True)})
        if path == "/api/dns" and method == "GET":
            return self.send(200, {"settings": cfg["dns"], "status": dns_status(cfg), "port53": dns_port_users(),
                                   "bridges": [x for x in host_networks() if not x["iface"].startswith("wg")],
                                   "dnsmasq": dnsmasq_present(), "resolvers": host_resolvers(), "job": SDN_JOB})
        if path == "/api/dns" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], dns=validate_dns(self.body(), STATE["cfg"]))
                txn(new, user, "DNS server settings", dry_run=self.dry_run())
            return self.send(200, {"ok": True, "status": dns_status(STATE["cfg"])})
        if path == "/api/dns/test" and method == "POST":
            d = self.body()
            name = _dns_name(d.get("name"), "name")
            st = dns_status(cfg)
            if not st["listen"]:
                raise ApiError("the DNS server is not running")
            server = st["listen"][0]["ip"]
            t0 = time.time()
            rc, ans = dns_query(server, name)
            if rc == 0 and not ans:
                rc, ans = dns_query(server, name, 28)
            return self.send(200, {"server": server, "result": DNS_RCODES.get(rc, "error %d" % rc), "answers": ans,
                                   "ms": int((time.time() - t0) * 1000)})
        if path == "/api/bridge-ips" and method == "GET":
            st, persist = bridge_ips_status(cfg)
            return self.send(200, {"entries": cfg["bridge_ips"], "status": st, "persist": persist,
                                   "ifaces": [i for i in list_ifaces() if not i.startswith("wg")], "networks": host_networks(),
                                   "via": self.local_ip()})
        m = re.match(r"^/api/bridge-ips(?:/([0-9a-f]{1,16}))?$", path)
        if m:
            return self.bridge_ips_api(method, m.group(1), user)
        if path == "/api/dhcp" and method == "GET":
            wan = {x["iface"] for x in host_networks() if x["wan"]}
            return self.send(200, {"networks": cfg["dhcp"]["networks"], "status": dhcp_status(cfg),
                                   "bridges": [dict(x, sdn=x["iface"] in sdn_dhcp_vnets()) for x in host_networks()
                                               if not x["iface"].startswith("wg")],
                                   "wan": sorted(wan), "dnsmasq": dnsmasq_present(), "job": SDN_JOB,
                                   "release": sh(["dhcp_release"])[0] != 127, "nics": guest_nics(),
                                   "port67": dhcp_port_users(), "resolvers": host_resolvers()})
        m = re.match(r"^/api/dhcp(?:/([0-9a-f]{1,16})(?:/(reservations|release|probe|import|export)(?:/([0-9a-f]{1,16}))?)?)?$", path)
        if m:
            return self.dhcp_api(method, m.group(1), m.group(2), m.group(3), user)
        m = re.match(r"^/api/nat(?:/([0-9a-f]{1,16}))?$", path)
        if m:
            return self.nat_api(method, m.group(1), user)
        if path == "/api/firewall" and method == "GET":
            return self.send(200, dict(fw_state(cfg), client_ip=self.client_ip()))
        if path == "/api/firewall" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], firewall=validate_fw(self.body(), STATE["cfg"]["firewall"], STATE["cfg"]))
                fw_change(new, user, self.dry_run())
            return self.send(200, dict(fw_state(STATE["cfg"]), client_ip=self.client_ip()))
        if path in ("/api/firewall/confirm", "/api/firewall/revert") and method == "POST":  # older UIs
            path = "/api/pending/firewall/" + path.rsplit("/", 1)[1]
        if path == "/api/pending" and method == "GET":
            return self.send(200, {"pending": pending_state()})
        m = re.match(r"^/api/pending/([a-z_]{1,20})/(confirm|revert)$", path)
        if m and method == "POST":
            if m.group(2) == "confirm":
                pending_confirm(m.group(1), user)
                return self.send(200, {"ok": True})
            return self.send(200, {"ok": True, "problems": pending_revert(m.group(1), user)})
        m = re.match(r"^/api/firewall/template/([\w-]{1,30})$", path)
        if m and method == "GET":
            return self.send(200, {"rules": fw_template_rules(m.group(1))})
        if path == "/api/fail2ban" and method == "GET":
            return self.send(200, dict(f2b_status(), settings=cfg["fail2ban"], jail_info={j: d for j, (d, _) in F2B_JAILS.items()},
                                       file=F2B_JAIL_FILE, client_ip=self.client_ip()))
        if path == "/api/fail2ban/install" and method == "POST":
            f2b_install()
            return self.send(200, {"ok": True})
        if path == "/api/fail2ban" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], fail2ban=validate_f2b(self.body(), STATE["cfg"]["fail2ban"]))
                txn(new, user, "fail2ban settings", dry_run=self.dry_run())
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/fail2ban/(ban|unban|unban-all)$", path)
        if m and method == "POST":
            d = self.body()
            ip, jail = str(d.get("ip", "")).strip(), str(d.get("jail", "")).strip()
            if m.group(1) == "unban-all":
                rc, out = run(["fail2ban-client", "unban", "--all"])
            else:
                if not _is_ip(ip) or not re.match(r"^[\w.-]{1,40}$", jail):
                    raise ApiError("give a jail and an IP address")
                if m.group(1) == "ban" and (ip == self.client_ip() or ipaddress.ip_address(ip).is_loopback):
                    raise ApiError("refusing to ban your own address or localhost")
                rc, out = run(["fail2ban-client", "set", jail, "%sip" % m.group(1), ip])
            if rc != 0:
                raise ApiError("fail2ban-client: %s" % out[-200:], 500)
            log("%s fail2ban %s %s %s" % (user, m.group(1), jail, ip))
            return self.send(200, {"ok": True})
        if path == "/api/monitors" and method == "GET":
            return self.send(200, {"monitors": cfg.get("monitors", []), "status": monitor_status(),
                                   "alerts": masked_alerts(cfg.get("alerts", {})),
                                   "scans": sorted(SCANS.values(), key=lambda x: -x["started"])})
        if path == "/api/monitors/suggest" and method == "POST":
            with LOCK:
                mons = list(STATE["cfg"].get("monitors", []))
                added = [validate_monitor(m, mons) for m in suggest_monitors(STATE["cfg"])]
                new = dict(STATE["cfg"], monitors=mons + added)
                save_config(new)
                STATE["cfg"] = new
            for m in added:
                threading.Thread(target=check_now, args=(m,), daemon=True).start()
            return self.send(200, {"added": len(added)})
        m = re.match(r"^/api/monitors(?:/([0-9a-f]{1,16}))?(/run)?$", path)
        if m:
            mid = m.group(1)
            if m.group(2):
                mon = next((x for x in cfg.get("monitors", []) if x["id"] == mid), None)
                if not mon or method != "POST":
                    raise ApiError("check not found", 404)
                check_now(mon)
                return self.send(200, {"status": monitor_status().get(mid)})
            with LOCK:
                mons = list(STATE["cfg"].get("monitors", []))
                idx = next((i for i, x in enumerate(mons) if x["id"] == mid), None) if mid else None
                if mid and idx is None:
                    raise ApiError("check not found", 404)
                if method == "POST" and not mid:
                    mon = validate_monitor(self.body(), mons)
                    mons.append(mon)
                elif method == "PUT" and mid:
                    mon = validate_monitor(self.body(), [x for x in mons if x["id"] != mid], mid)
                    mons[idx] = mon
                elif method == "DELETE" and mid:
                    mons.pop(idx)
                    mon = None
                    with MON_LOCK:
                        MON.pop(mid, None)
                else:
                    raise ApiError("method not allowed", 405)
                new = dict(STATE["cfg"], monitors=mons)
                save_config(new)
                STATE["cfg"] = new
            if mon and mon["enabled"]:
                threading.Thread(target=check_now, args=(mon,), daemon=True).start()
            return self.send(200, {"ok": True})
        if path == "/api/alerts" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], alerts=validate_alerts(self.body(), STATE["cfg"].get("alerts")))
                save_config(new)
                STATE["cfg"] = new
            return self.send(200, {"alerts": masked_alerts(new["alerts"])})
        if path == "/api/alerts/test" and method == "POST":
            send_alert("test alert", "If you can read this, alerts from pve-gateway reach you.")
            return self.send(200, {"ok": True})
        if path == "/api/scan" and method == "POST":
            d = self.body()
            return self.send(200, start_scan(str(d.get("target", "")).strip(), parse_port_list(d.get("ports", "common"))))
        m = re.match(r"^/api/scan/([0-9a-f]{1,16})$", path)
        if m and method == "GET":
            if m.group(1) not in SCANS:
                raise ApiError("scan not found", 404)
            return self.send(200, SCANS[m.group(1)])
        if path == "/api/update" and method == "GET":
            return self.send(200, update_info())
        if path == "/api/update/check" and method == "POST":
            return self.send(200, check_update())
        if path == "/api/update" and method == "POST":
            log("%s started an update" % user)
            return self.send(200, run_update())
        if path == "/api/settings" and method == "GET":
            return self.send(200, {"ui_allow": cfg.get("ui_allow", []), "allowed_hosts": cfg.get("allowed_hosts", []),
                                   "client_ip": self.client_ip(), "own_hosts": sorted(own_hostnames()),
                                   "allowed_users": cfg.get("allowed_users", []), "auth": "local" if cfg.get("pass_hash") else "pve",
                                   "auto_update": bool(cfg.get("auto_update")),
                                   **{k: bool(cfg.get(k, DEFAULTS[k])) for k in NGINX_SETTINGS},
                                   "nginx_version": "%d.%d.%d" % nginx_version(),
                                   "http2_shared": nginx_version() < (1, 25, 1)})
        if path == "/api/settings" and method == "PUT":
            d = self.body()
            with LOCK:
                new = dict(STATE["cfg"])
                if "ui_allow" in d:
                    new["ui_allow"] = parse_networks(d["ui_allow"])
                if "allowed_hosts" in d:
                    new["allowed_hosts"] = parse_hostnames(d["allowed_hosts"])
                if "auto_update" in d:
                    new["auto_update"] = bool(d["auto_update"])
                new.update({k: bool(d[k]) for k in NGINX_SETTINGS if k in d})
                if "allowed_users" in d:
                    users = [u.strip() for u in _as_list(d["allowed_users"]) if u.strip()]
                    bad = [u for u in users if not re.match(r"^[\w.-]{1,64}@[\w.-]{1,64}$", u)]
                    if bad:
                        raise ApiError("invalid Proxmox user '%s' (format: name@realm, e.g. admin@pve)" % bad[0])
                    if not new.get("pass_hash") and user not in users:
                        raise ApiError("this would lock you out: keep %s in the allowed users" % user)
                    new["allowed_users"] = users
                if not ui_client_allowed(self.client_ip(), new):
                    raise ApiError("this would lock you out: your IP %s is not in the allowed list" % self.client_ip())
                if not host_allowed(self.headers.get("Host"), new):
                    raise ApiError("this would lock you out: you opened the UI as %r, keep it in allowed hostnames"
                                   % self.headers.get("Host"))
                # nginx settings are checked with nginx -t; a changed UI allow list also updates the firewall's
                # safety rule for the UI port
                txn(new, user, "settings", dry_run=self.dry_run())
            log("%s changed settings: allow %s, hosts %s, users %s, auto-update %s" % (
                user, ", ".join(new["ui_allow"]) or "anyone", ", ".join(new["allowed_hosts"]) or "-",
                ", ".join(new.get("allowed_users", [])), "on" if new.get("auto_update") else "off"))
            return self.send(200, {"ok": True})
        if path.startswith("/api/backups"):
            return self.backups_api(method, path, user)
        if path == "/api/guests" and method == "GET":
            return self.send(200, {"guests": list_guests()})
        if path == "/api/apply" and method == "POST":
            err = apply_rules() or apply_nginx()
            if err:
                raise ApiError(err, 500)
            return self.send(200, {"ok": True})
        if path == "/api/debug" and method == "GET":
            return self.send(200, diagnostics())
        if path == "/api/debug/report" and method == "GET":
            return self.send(200, report_text(diagnostics()), "text/plain")
        if path == "/api/debug" and method == "POST":
            global VERBOSE
            VERBOSE = bool(self.body().get("verbose"))
            log("verbose logging %s by %s" % ("enabled" if VERBOSE else "disabled", user))
            return self.send(200, {"verbose": VERBOSE})
        if path == "/api/mock" and method == "POST":
            if not MOCK:
                raise ApiError("only available with --mock", 404)
            name = str(self.body().get("scenario", ""))
            try:
                desc = MOCK.scenario(name)
            except ValueError as e:
                raise ApiError(str(e))
            log("mock scenario '%s': %s" % (name, desc), "warn")
            return self.send(200, {"ok": True, "message": desc})
        m = re.match(r"^/api/domains/([0-9a-f]{1,16})/(test|cert)$", path)
        if m and method == "POST":
            dom = next((d for d in cfg["domains"] if d["id"] == m.group(1)), None)
            if not dom:
                raise ApiError("domain not found", 404)
            if m.group(2) == "test":
                return self.send(200, {"steps": test_domain(dom)})
            check_unlocked(dom, "domain %s" % dom["domain"])  # automatic renewals (certbot timer) still run
            name, key = domain_cert(cfg, dom)
            if not name or not dom["enabled"]:
                raise ApiError("domain is disabled, HTTP only, or no wildcard covers it")
            CERT_JOBS.pop(key, None)
            issue_cert(dom["id"], force=True)
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/wildcards/([0-9a-f]{1,16})/cert$", path)
        if m and method == "POST":
            w = next((x for x in cfg["wildcards"] if x["id"] == m.group(1)), None)
            if not w or not w["enabled"]:
                raise ApiError("wildcard not found or disabled", 404)
            CERT_JOBS.pop(w["id"], None)
            issue_wildcard(w["id"])
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/wildcards(?:/([0-9a-f]{1,16}))?$", path)
        if m:
            return self.wildcards_api(method, m.group(1), cfg, user)
        m = re.match(r"^/api/domains(?:/([0-9a-f]{1,16}))?$", path)
        if m:
            return self.domains_api(method, m.group(1), cfg, user)
        if path == "/api/groups" and method == "POST":
            return self.groups_api(self.body(), user)
        m = re.match(r"^/api/rules/([0-9a-f]{1,16})/test$", path)
        if m and method == "POST":
            rule = next((r for r in cfg["rules"] if r["id"] == m.group(1)), None)
            if not rule:
                raise ApiError("rule not found", 404)
            return self.send(200, {"steps": test_rule(rule)})

        m = re.match(r"^/api/(rules|domains)/([0-9a-f]{1,16})/lock$", path)
        if m and method == "POST":
            return self.lock_api(m.group(1), m.group(2), self.body(), user)
        m = re.match(r"^/api/rules(?:/([0-9a-f]{1,16}))?$", path)
        if not m:
            raise ApiError("not found", 404)
        rid = m.group(1)
        with LOCK:
            rules = list(cfg["rules"])
            idx = next((i for i, r in enumerate(rules) if r["id"] == rid), None) if rid else None
            if rid and idx is None:
                raise ApiError("rule not found", 404)
            if rid:
                check_unlocked(rules[idx], "rule %s" % (rules[idx]["name"] or rules[idx]["ext_port"]))
            if method == "POST" and not rid:
                rule = dict(validate_rule(self.body(), rules, cfg), locked=False)  # locking is its own action
                rules.append(rule)
            elif method == "PUT" and rid:
                rule = dict(validate_rule(self.body(), [r for r in rules if r["id"] != rid], cfg, rid), locked=False)
                rules[idx] = rule
            elif method == "DELETE" and rid:
                rules.pop(idx)
            else:
                raise ApiError("method not allowed", 405)
            new = dict(cfg, rules=rules)
            # iptables, plus nginx for PROXY protocol rules and the firewall's safety ports when those change
            txn(new, user, "%s rule %s" % (method, rid or "new"), dry_run=self.dry_run())
        return self.send(200, {"ok": True, "rules": new["rules"]})


    def backups_api(self, method, path, user):
        if path == "/api/backups" and method == "GET":
            return self.send(200, {"backups": list_backups(), "daily": bool(STATE["cfg"].get("backup_daily", True)),
                                   "dir": backup_dir(), "parts": {k: v[0] for k, v in BACKUP_PARTS.items()}})
        if path == "/api/backups" and method == "POST":
            d = self.body()
            data, man = make_backup(STATE["cfg"], secrets=bool(d.get("secrets", True)), certs=bool(d.get("certs")))
            name = store_backup(data, "manual")
            log("%s created backup %s" % (user, name))
            return self.send(200, {"ok": True, "name": name, "certs": man["certs"]})
        if path == "/api/backups/upload" and method == "POST":
            data = self.body_raw(BACKUP_MAX)
            man = read_backup(data)[0]
            name = store_backup(data, "upload")
            log("%s uploaded backup %s (from %s, v%s)" % (user, name, man.get("host"), man.get("version")))
            return self.send(200, {"ok": True, "name": name})
        if path == "/api/backups/settings" and method == "PUT":
            with LOCK:
                new = dict(STATE["cfg"], backup_daily=bool(self.body().get("daily")))
                save_config(new)
                STATE["cfg"] = new
            log("%s turned daily backups %s" % (user, "on" if new["backup_daily"] else "off"))
            return self.send(200, {"ok": True})
        m = re.match(r"^/api/backups/([A-Za-z0-9._-]{1,80})(/download|/restore)?$", path)
        if not m:
            raise ApiError("not found", 404)
        name, action = m.group(1), m.group(2)
        p = backup_path(name)
        if action == "/download" and method == "GET":
            with open(p, "rb") as f:
                data = f.read()
            log("%s downloaded backup %s" % (user, name))
            return self.send(200, data, "application/gzip", headers=[("Content-Disposition", 'attachment; filename="%s"' % name)])
        if action == "/restore" and method == "POST":
            parts = _as_list(self.body().get("parts", []))
            return self.send(200, restore_backup(name, parts, user, self.client_ip(), self.headers.get("Host")))
        if not action and method == "GET":
            return self.send(200, backup_info(name))
        if not action and method == "DELETE":
            os.remove(p)
            log("%s deleted backup %s" % (user, name))
            return self.send(200, {"ok": True})
        raise ApiError("method not allowed", 405)

    def lock_api(self, kind, oid, body, user):
        """Lock / unlock one rule or domain. Only the flag changes, so nothing is re-applied."""
        with LOCK:
            cfg = STATE["cfg"]
            items = [dict(x) for x in cfg[kind]]
            item = next((x for x in items if x["id"] == oid), None)
            if not item:
                raise ApiError("%s not found" % kind[:-1], 404)
            item["locked"] = bool(body.get("locked"))
            new = dict(cfg, **{kind: items})
            save_config(new)
            STATE["cfg"] = new
        log("%s %s %s %s" % (user, "locked" if item["locked"] else "unlocked", kind[:-1],
                             item.get("domain") or item.get("name") or item.get("ext_port")))
        return self.send(200, {"ok": True, "locked": item["locked"]})

    def groups_api(self, body, user):
        """Rename a group of rules or domains; renaming to "default" (or empty) ungroups them. Display only:
        nothing is re-applied."""
        kind = body.get("kind")
        if kind not in ("rules", "domains"):
            raise ApiError("kind must be rules or domains")
        old, new_name = clean_group(body.get("from")), clean_group(body.get("to"))
        with LOCK:
            cfg = STATE["cfg"]
            items = [dict(x) for x in cfg[kind]]
            hit = [x for x in items if x.get("group", DEFAULT_GROUP) == old]
            if not hit:
                raise ApiError("group %s not found" % old, 404)
            locked = [x.get("name") or x.get("domain") or x.get("ext_port") or x["id"] for x in hit if x.get("locked")]
            if locked:
                raise ApiError("locked: %s - unlock them first" % ", ".join(locked[:5]), 423)
            for x in hit:
                x["group"] = new_name
            new = dict(cfg, **{kind: items})
            save_config(new)
            STATE["cfg"] = new
        log("%s moved %d %s from group %s to %s" % (user, len(hit), kind, old, new_name))
        return self.send(200, {"ok": True, "moved": len(hit)})

    def domains_api(self, method, did, cfg, user):
        with LOCK:
            domains = list(cfg["domains"])
            idx = next((i for i, d in enumerate(domains) if d["id"] == did), None) if did else None
            if did and idx is None:
                raise ApiError("domain not found", 404)
            old = domains[idx] if idx is not None else None
            check_unlocked(old, "domain %s" % (old or {}).get("domain"))
            dom, body = None, {}
            if method in ("POST", "PUT") and (method == "POST") == (not did):
                body = self.body()
                dom = dict(validate_domain(body, [d for d in domains if d["id"] != did], cfg, did), locked=False)
                if idx is None:
                    domains.append(dom)
                else:
                    domains[idx] = dom
            elif method == "DELETE" and did:
                domains.pop(idx)
            else:
                raise ApiError("method not allowed", 405)
            new = dict(cfg, domains=domains)
            email = str(body.get("acme_email", "") or "").strip()
            if email:
                if not EMAIL_RE.match(email):
                    raise ApiError("invalid Let's Encrypt email")
                new["acme_email"] = email
            # nginx (checked with nginx -t), plus iptables / firewall when ports 80/443 are taken or released
            txn(new, user, "%s domain %s" % (method, dom["domain"] if dom else did), dry_run=self.dry_run())
        want = bool(dom) and cert_needed(new, dom, old)
        if want:
            issue_cert(dom["id"])
        return self.send(200, {"ok": True, "cert": want})

    def dhcp_api(self, method, nid, sub, rid, user):
        if sub == "export" and method == "GET":
            net = next((n for n in STATE["cfg"]["dhcp"]["networks"] if n["id"] == nid), None)
            if not net:
                raise ApiError("DHCP network not found", 404)
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            name, ctype, text = dhcp_export(net, (q.get("format") or ["csv"])[0], (q.get("leases") or ["0"])[0] == "1")
            log("%s exported the DHCP reservations of %s (%s)" % (user, net["bridge"], name))
            return self.send(200, text, ctype, headers=[("Content-Disposition", 'attachment; filename="%s"' % name)])
        if sub == "import" and method == "POST":
            try:
                d = json.loads(self.body_raw(DHCP_IMPORT_MAX) or b"{}")
            except ValueError:
                raise ApiError("invalid JSON")
            text, fmt = str(d.get("text", "")), str(d.get("format", "auto"))
            if fmt not in IMPORT_FORMATS:
                raise ApiError("format must be one of: %s" % ", ".join(IMPORT_FORMATS))
            if not text.strip():
                raise ApiError("the file is empty")
            opts = {k: bool(d.get(k, dflt)) for k, dflt in (("only_active", True), ("keep_existing", True), ("reserve_all", False))}
            with LOCK:
                cfg = STATE["cfg"]
                nets = json.loads(json.dumps(cfg["dhcp"]["networks"]))
                idx = next((i for i, n in enumerate(nets) if n["id"] == nid), None)
                if idx is None:
                    raise ApiError("DHCP network not found", 404)
                pv = import_preview(nets[idx], text, fmt, **opts)
                if d.get("mode", "preview") != "apply":
                    return self.send(200, pv)
                selected = {int(x) for x in _as_list(d.get("rows", [])) if str(x).isdigit()}
                res, added, updated = import_apply(nets[idx], pv, selected)
                if not added and not updated:
                    raise ApiError("nothing to import - select rows marked add or update")
                nets[idx]["reservations"] = res
                what = "imported %d new and %d changed DHCP reservation(s) on %s (%s)" % (added, updated, nets[idx]["bridge"], pv["format"])
                out = txn(dict(cfg, dhcp=dict(cfg["dhcp"], networks=nets)), user, what, safety="pre-import", dry_run=self.dry_run())
            return self.send(200, {"ok": True, "added": added, "updated": updated, "safety": out["safety"]})
        if sub == "probe" and method == "POST":
            net = next((n for n in STATE["cfg"]["dhcp"]["networks"] if n["id"] == nid), None)
            if not net:
                raise ApiError("DHCP network not found", 404)
            offers = dhcp_probe(net["bridge"])
            own = {x["ip"] for x in bridge_networks(net["bridge"])}
            for o in offers:
                o["this_host"] = o["server"] in own
            log("%s probed for DHCP servers on %s: %s" % (user, net["bridge"], ", ".join(o["server"] for o in offers) or "none"))
            return self.send(200, {"offers": offers})
        with LOCK:
            cfg = STATE["cfg"]
            nets = json.loads(json.dumps(cfg["dhcp"]["networks"]))
            idx = next((i for i, n in enumerate(nets) if n["id"] == nid), None) if nid else None
            if nid and idx is None:
                raise ApiError("DHCP network not found", 404)
            if sub == "release" and method == "POST":
                d = self.body()
                dhcp_release(nets[idx], str(d.get("ip", "")).strip(), str(d.get("mac", "")).strip().lower())
                log("%s released the DHCP lease of %s on %s" % (user, d.get("ip"), nets[idx]["bridge"]))
                return self.send(200, {"ok": True})
            if sub == "reservations":
                net = nets[idx]
                res = net["reservations"]
                ri = next((i for i, r in enumerate(res) if r["id"] == rid), None) if rid else None
                if rid and ri is None:
                    raise ApiError("reservation not found", 404)
                others = [r for r in res if r["id"] != rid]
                if method == "POST" and not rid:
                    r = validate_dhcp_res(self.body(), net, others)
                    res.append(r)
                elif method == "PUT" and rid:
                    r = validate_dhcp_res(self.body(), net, others, rid)
                    res[ri] = r
                elif method == "DELETE" and rid:
                    r = res.pop(ri)
                else:
                    raise ApiError("method not allowed", 405)
                what = "%s DHCP reservation %s (%s) on %s" % ({"POST": "added", "PUT": "changed", "DELETE": "removed"}[method],
                                                            r["ip"], r["mac"], net["bridge"])
            elif not sub:
                others = [n for n in nets if n["id"] != nid]
                if method == "POST" and not nid:
                    n = validate_dhcp_net(self.body(), others, cfg, reservations=[])
                    nets.append(n)
                elif method == "PUT" and nid:
                    n = validate_dhcp_net(self.body(), others, cfg, nid, reservations=nets[idx]["reservations"])
                    nets[idx] = n
                elif method == "DELETE" and nid:
                    n = nets.pop(idx)
                else:
                    raise ApiError("method not allowed", 405)
                what = "%s DHCP on %s" % ({"POST": "added", "PUT": "changed", "DELETE": "removed"}[method], n["bridge"])
            else:
                raise ApiError("method not allowed", 405)
            txn(dict(cfg, dhcp=dict(cfg["dhcp"], networks=nets)), user, what, dry_run=self.dry_run())
        return self.send(200, {"ok": True})

    def local_ip(self):
        """The address this request came in on (the UI must not remove it from under itself)."""
        try:
            return norm_ip(self.connection.getsockname()[0])
        except (OSError, AttributeError, IndexError):
            return ""

    def bridge_ips_api(self, method, bid, user):
        with LOCK:
            cfg = STATE["cfg"]
            items = [dict(b) for b in cfg["bridge_ips"]]
            idx = next((i for i, b in enumerate(items) if b["id"] == bid), None) if bid else None
            if bid and idx is None:
                raise ApiError("bridge address not found", 404)
            old = items[idx] if idx is not None else None
            others = [b for b in items if b["id"] != bid]
            if method == "POST" and not bid:
                b = validate_bridge_ip(self.body(), others, cfg)
                items.append(b)
            elif method == "PUT" and bid:
                b = validate_bridge_ip(self.body(), others, cfg, bid, old=old)
                items[idx] = b
            elif method == "DELETE" and bid:
                b = items.pop(idx)
            else:
                raise ApiError("method not allowed", 405)
            if old and old["enabled"] and (method == "DELETE" or not b["enabled"] or b["cidr"] != old["cidr"] or b["bridge"] != old["bridge"]):
                ip = old["cidr"].split("/")[0]
                if ip == self.local_ip() or ip == (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]"):
                    raise ApiError("you opened this page through %s - open it through another address first" % ip)
                users = bridge_ip_users(cfg, ip)
                if users:
                    raise ApiError("%s can't be removed: %s" % (ip, users[0]))
            new = dict(cfg, bridge_ips=items)
            wan = {x["iface"] for x in host_networks() if x["wan"]}
            # removing / changing an address, or anything on the WAN bridge, is kept only when confirmed in time
            key = lambda x: (x["bridge"], x["cidr"], x["enabled"])
            moved = method == "DELETE" or not old or key(old) != key(b)  # a new label or comment changes nothing on the host
            risky = moved and (bool(old) or b["bridge"] in wan)
            what = "%s bridge address %s on %s" % ({"POST": "added", "PUT": "changed", "DELETE": "removed"}[method], b["cidr"], b["bridge"])
            res = txn(new, user, what, confirm=("bridge_ips",) if risky else (), safety="pre-change" if risky else None,
                      dry_run=self.dry_run())
        return self.send(200, {"ok": True, "pending": res["pending"]})

    def nat_api(self, method, nid, user):
        with LOCK:
            cfg = STATE["cfg"]
            rules = list(cfg["nat"])
            idx = next((i for i, n in enumerate(rules) if n["id"] == nid), None) if nid else None
            if nid and idx is None:
                raise ApiError("NAT rule not found", 404)
            others = [n for n in rules if n["id"] != nid]
            if method == "POST" and not nid:
                n = validate_nat(self.body(), others, cfg)
                rules.append(n)
            elif method == "PUT" and nid:
                n = validate_nat(self.body(), others, cfg, nid)
                rules[idx] = n
            elif method == "DELETE" and nid:
                n = rules.pop(idx)
            else:
                raise ApiError("method not allowed", 405)
            new = dict(cfg, nat=rules)
            what = "%s outbound NAT %s" % ({"POST": "added", "PUT": "changed", "DELETE": "removed"}[method],
                                           n["name"] or n["source"])
            try:
                res = txn(new, user, what, confirm=("nat",) if nat_needs_confirm(cfg, new) else (), dry_run=self.dry_run())
            except DryRun as e:  # the preview also lists other tools' SNAT rules that match the same traffic
                e.preview["conflicts"] = [c for c in nat_foreign(new) if c["nat"] == n["id"]] if method != "DELETE" else []
                raise
        return self.send(200, {"ok": True, "pending": res["pending"],
                               "conflicts": [c for c in nat_foreign(new) if c["nat"] == n["id"]] if method != "DELETE" else []})

    def wireguard_api(self, method, path, tid, pid, config, user):
        with LOCK:  # validate -> apply -> save as one step: two edits at once can't overwrite each other
            return self._wireguard_api(method, path, tid, pid, config, user)

    def _wireguard_api(self, method, path, tid, pid, config, user):
        cfg = STATE["cfg"]
        tunnels = json.loads(json.dumps(cfg["wireguard"]["tunnels"]))
        t = next((x for x in tunnels if x["id"] == tid), None) if tid else None
        if tid and not t:
            raise ApiError("tunnel not found", 404)
        forget, created = [], []  # key files to delete after success / to clean up after a failure

        def save(what):
            try:
                wg_save(dict(cfg, wireguard=dict(cfg["wireguard"], tunnels=tunnels)), cfg, user, what, forget,
                        dry_run=self.dry_run())
            except (ApiError, DryRun):  # a preview leaves no new keys behind either
                for k in created:
                    wg_forget(k)
                raise
        if "/peers" not in path:  # tunnel itself
            if method == "POST" and not tid:
                if not wg_installed():
                    raise ApiError("wireguard-tools is not installed - click Install first")
                new_t = validate_wg_tunnel(self.body(), tunnels, cfg)
                priv, new_t["public_key"] = wg_genkey()
                wg_secret(new_t["id"] + ".key", priv)
                created.append(new_t["id"] + ".key")
                tunnels.append(new_t)
                what = "created WireGuard tunnel %s" % new_t["name"]
            elif method == "PUT" and t:
                upd = validate_wg_tunnel(dict(t, **self.body()), [x for x in tunnels if x["id"] != tid], cfg, tid)
                net = ipaddress.ip_interface(upd["address"]).network
                out = [p for p in t["peers"] if ipaddress.ip_interface(p["address"]).ip not in net]
                if out:  # they would lose their VPN address (and older versions dropped the whole tunnel on restart)
                    raise ApiError("the peers %s have addresses outside %s - keep the subnet, or remove those peers first"
                                   % (", ".join("%s (%s)" % (p["name"], p["address"].replace("/32", "")) for p in out[:5]), net))
                upd.update(public_key=t["public_key"], peers=t["peers"])
                tunnels[tunnels.index(t)] = upd
                what = "changed WireGuard tunnel %s" % upd["name"]
            elif method == "DELETE" and t:
                tunnels.remove(t)
                forget += [x["id"] + ext for x in [t] + t["peers"] for ext in (".key", ".psk")]
                what = "deleted WireGuard tunnel %s" % t["name"]
            else:
                raise ApiError("method not allowed", 405)
            save(what)
            return self.send(200, {"ok": True})
        if not t:
            raise ApiError("tunnel not found", 404)
        peer = next((x for x in t["peers"] if x["id"] == pid), None) if pid else None
        if pid and not peer:
            raise ApiError("peer not found", 404)
        if config:
            if method != "GET":
                raise ApiError("method not allowed", 405)
            conf = wg_client_conf(t, peer)
            fname = re.sub(r"[^A-Za-z0-9_.-]+", "-", peer["name"]).strip("-")[:30] or "peer"
            return self.send(200, conf, "text/plain", headers=[("Content-Disposition", 'attachment; filename="%s.conf"' % fname)])
        result = {"ok": True}
        others = [x for x in tunnels if x["id"] != t["id"]]
        if method == "POST" and not pid:
            np_ = validate_wg_peer(self.body(), t, others=others)
            if np_["kind"] == "device":
                priv, np_["public_key"] = wg_genkey()
                wg_secret(np_["id"] + ".key", priv)
                created.append(np_["id"] + ".key")
            if np_["psk"]:
                rc, psk = run(["wg", "genpsk"], check_only=True, secret=True)
                if rc == 0 and WG_KEY_RE.match(psk.strip()):
                    wg_secret(np_["id"] + ".psk", psk.strip())
                    created.append(np_["id"] + ".psk")
            t["peers"].append(np_)
            what, peer = "added WireGuard peer %s to %s" % (np_["name"], t["name"]), np_
        elif method == "PUT" and peer:
            body = self.body()
            upd = validate_wg_peer(dict(peer, **body), t, pid, others=others)
            if upd["kind"] == "device":
                upd["public_key"] = peer["public_key"]
            t["peers"][t["peers"].index(peer)] = upd
            what, peer = "changed WireGuard peer %s" % upd["name"], upd
        elif method == "DELETE" and peer:
            t["peers"].remove(peer)
            forget += [peer["id"] + ".key", peer["id"] + ".psk"]
            what, peer = "removed WireGuard peer %s" % peer["name"], None
        else:
            raise ApiError("method not allowed", 405)
        save(what)
        if peer and method == "POST" and peer["kind"] == "device":
            result["config"] = wg_client_conf(t, peer)
            result["peer"] = peer["id"]
        return self.send(200, result)

    def sdn_api(self, method, kind, oid, sub, sid, user):
        with LOCK:
            sdn = sdn_state(fresh=True)
            if not sdn["available"]:
                raise ApiError(sdn["error"])
            if kind == "zones":
                z = next((x for x in sdn["zones"] if x["zone"] == oid), None) if oid else None
                if sub or (oid and not z):
                    raise ApiError("zone not found", 404)
                if method == "POST" and not oid:
                    opts, _ = validate_sdn_zone(self.body(), sdn)
                    pvesh_do("create", "/cluster/sdn/zones", opts)
                    what = "created SDN zone %s" % opts["zone"]
                elif method == "PUT" and z:
                    opts, delete = validate_sdn_zone(self.body(), sdn, oid)
                    pvesh_do("set", "/cluster/sdn/zones/" + oid, opts, delete)
                    what = "changed SDN zone %s" % oid
                elif method == "DELETE" and z:
                    left = [v["vnet"] for v in sdn["vnets"] if v["zone"] == oid and v["state"] != "deleted"]
                    if left:
                        raise ApiError("zone %s still has VNets (%s) - delete them first" % (oid, ", ".join(left)))
                    pvesh_do("delete", "/cluster/sdn/zones/" + oid)
                    what = "deleted SDN zone %s" % oid
                else:
                    raise ApiError("method not allowed", 405)
                log("%s %s" % (user, what))
                return self.send(200, {"ok": True})
            v = next((x for x in sdn["vnets"] if x["vnet"] == oid), None) if oid else None
            if oid and not v:
                raise ApiError("VNet not found", 404)
            base = "/cluster/sdn/vnets/%s" % oid
            if not sub:
                if method == "POST" and not oid:
                    opts, alias = validate_sdn_vnet(self.body(), sdn)
                    if alias:
                        opts["alias"] = alias
                    pvesh_do("create", "/cluster/sdn/vnets", opts)
                    what = "created SDN VNet %s" % opts["vnet"]
                elif method == "PUT" and v:
                    alias = str(self.body().get("alias", "") or "").strip()
                    if not NAME_RE.match(alias):
                        raise ApiError("description: up to 40 chars, letters/digits/space/_.:/@+- only")
                    pvesh_do("set", base, {"alias": alias} if alias else {}, [] if alias else ["alias"])
                    what = "changed SDN VNet %s" % oid
                elif method == "DELETE" and v:
                    nics = ["%s (%s)" % (n["name"] or n["vmid"], n["nic"]) for n in guest_nics() if n["bridge"] == oid]
                    if nics:
                        raise ApiError("still used by %s - move those network devices to another bridge first" % ", ".join(nics))
                    if any(s_["state"] != "deleted" for s_ in v["subnets"]):
                        raise ApiError("delete the subnets of %s first" % oid)
                    pvesh_do("delete", base)
                    what = "deleted SDN VNet %s" % oid
                else:
                    raise ApiError("method not allowed", 405)
            elif sub == "subnets" and v:
                s_ = next((x for x in v["subnets"] if x["id"] == sid), None) if sid else None
                if sid and (not s_ or not SDN_SUBNET_RE.match(sid)):
                    raise ApiError("subnet not found", 404)
                if method == "POST" and not sid:
                    opts, _ = validate_sdn_subnet(self.body(), v, sdn, STATE["cfg"])
                    pvesh_do("create", base + "/subnets", opts)
                    what = "added subnet %s to VNet %s" % (opts["subnet"], oid)
                elif method == "PUT" and s_:
                    opts, delete = validate_sdn_subnet(self.body(), v, sdn, STATE["cfg"], sid)
                    pvesh_do("set", base + "/subnets/" + sid, opts, delete)
                    what = "changed subnet %s" % s_["cidr"]
                elif method == "DELETE" and s_:
                    pvesh_do("delete", base + "/subnets/" + sid)
                    what = "deleted subnet %s" % s_["cidr"]
                else:
                    raise ApiError("method not allowed", 405)
            elif sub == "ips" and v:
                if method == "POST" and not sid:
                    opts = validate_sdn_ip(self.body(), v, sdn)
                    pvesh_do("create", base + "/ips", opts)
                    what = "reserved %s for %s on %s" % (opts["ip"], opts["mac"], oid)
                elif method == "DELETE" and sid:
                    e = next((x for x in sdn["ipam"] if x["vnet"] == oid and x["ip"] == sid), None)
                    if not e:
                        raise ApiError("no IPAM entry for %s on %s" % (sid, oid), 404)
                    if e["gateway"]:
                        raise ApiError("that is the subnet's gateway - change the subnet instead")
                    opts = {"zone": v["zone"], "ip": sid}
                    if e["mac"]:
                        opts["mac"] = e["mac"]
                    pvesh_do("delete", base + "/ips", opts)
                    what = "removed IPAM entry %s on %s" % (sid, oid)
                else:
                    raise ApiError("method not allowed", 405)
            else:
                raise ApiError("not found", 404)
        GUEST_CACHE["t"] = 0
        log("%s %s" % (user, what))
        return self.send(200, {"ok": True})

    def wildcards_api(self, method, wid, cfg, user):
        with LOCK:
            wcs = list(cfg["wildcards"])
            idx = next((i for i, w in enumerate(wcs) if w["id"] == wid), None) if wid else None
            if wid and idx is None:
                raise ApiError("wildcard not found", 404)
            old = wcs[idx] if idx is not None else None
            w, body, creds = None, {}, None
            if method in ("POST", "PUT") and (method == "POST") == (not wid):
                body = self.body()
                w = validate_wildcard(body, [x for x in wcs if x["id"] != wid], wid)
                if old and w["zone"] != old["zone"]:
                    raise ApiError("the zone can't be changed - add a new wildcard instead")
                creds = build_creds(w, body.get("credentials"), old)
                if idx is None:
                    wcs.append(w)
                else:
                    wcs[idx] = w
            elif method == "DELETE" and wid:
                wcs.pop(idx)
            else:
                raise ApiError("method not allowed", 405)
            new = dict(cfg, wildcards=wcs)
            orphans = [d["domain"] for d in cfg["domains"] if d["enabled"] and d["tls"] == "wildcard"
                       and wildcard_for(cfg, d) and not wildcard_for(new, d)]
            if orphans:
                raise ApiError("still used by %s - switch those domains to another HTTPS option first" % ", ".join(orphans))
            email = str(body.get("acme_email", "") or "").strip()
            if email:
                if not EMAIL_RE.match(email):
                    raise ApiError("invalid Let's Encrypt email")
                new["acme_email"] = email
            if creds is not None:
                write_creds(w, creds)
            elif old:
                try:
                    os.remove(cred_path(old))
                except OSError:
                    pass
            save_config(new)
            STATE["cfg"] = new
            log("%s %s wildcard *.%s" % (user, method, (w or old)["zone"]))
            err = apply_nginx(new)  # enabling/disabling changes which certificate domains use
        if w and w["enabled"]:
            issue_wildcard(w["id"])
        return self.send(200, {"ok": True, "warning": err})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    tls = False
    max_conns, max_per_ip = 64, 16  # one thread per connection: cap them (slowloris)

    def __init__(self, *a, **kw):
        self.conn_lock, self.active = threading.Lock(), {}
        super().__init__(*a, **kw)

    def verify_request(self, request, client_address):
        ip = norm_ip(client_address[0])
        if not ui_client_allowed(ip, STATE["cfg"]):
            log("refused connection from %s (not in ui_allow)" % ip, "debug")
            return False
        with self.conn_lock:
            if sum(self.active.values()) >= self.max_conns or self.active.get(ip, 0) >= self.max_per_ip:
                log("too many connections, dropping %s" % ip, "debug")
                return False
            self.active[ip] = self.active.get(ip, 0) + 1
        return True

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            ip = norm_ip(client_address[0])
            with self.conn_lock:
                self.active[ip] = self.active.get(ip, 1) - 1
                if self.active[ip] <= 0:
                    self.active.pop(ip, None)


def tls_context(cfg):
    pairs = [(cfg["cert"], cfg["key"])] if cfg.get("cert") else [
        ("/etc/pve/local/pveproxy-ssl.pem", "/etc/pve/local/pveproxy-ssl.key"),
        ("/etc/pve/local/pve-ssl.pem", "/etc/pve/local/pve-ssl.key"),
    ]
    for cert, key in pairs:
        if os.path.exists(cert) and os.path.exists(key):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            return ctx, cert, key
    return None, None, None


def cert_reloader(ctx, cert, key):
    """Pick up renewed certificates (e.g. Proxmox ACME/Let's Encrypt) without a restart."""
    def mtime():
        try:
            return os.stat(cert).st_mtime, os.stat(key).st_mtime
        except OSError:
            return None
    last = mtime()
    while True:
        time.sleep(300)
        cur = mtime()
        if cur and cur != last:
            try:
                ctx.load_cert_chain(cert, key)  # new connections use the new cert
                last = cur
                log("reloaded TLS certificate %s" % cert)
            except (OSError, ssl.SSLError) as e:
                log("certificate reload failed: %s" % e, "error")


def serve(cfg):
    apply_rules()
    apply_nginx()
    if cfg["wireguard"]["tunnels"]:  # running, unchanged tunnels are left alone (systemd may have started them)
        err = apply_wg(cfg, None, "system", "startup")
        if err:
            log(err, "error")
    if cfg["bridge_ips"]:  # back after a reboot even where ifupdown2 does not read interfaces.d
        err = apply_bridge_ips(cfg, None, "system", "startup")
        if err:
            log(err, "error")
    if cfg["dhcp"]["networks"] or os.path.isdir(os.path.join(CONF_DIR, "dhcp")) or os.path.isdir(host_path(os.path.join(DNSMASQ_DIR, "dhcp"))):
        err = apply_dhcp(cfg, None, "system", "startup")  # running, unchanged instances are left alone
        if err:
            log(err, "error")
    if cfg["dns"]["enabled"] or os.path.exists(host_path(dns_conf_path())) or os.path.exists(os.path.join(CONF_DIR, "dns-server", "dnsmasq.conf")):
        err = apply_dns(cfg, None, "system", "startup")  # a running, unchanged server is left alone
        if err:
            log(err, "error")
    if cfg["firewall"]["enabled"] and cfg["firewall"]["backend"] == "custom":
        err = apply_fw(cfg)
        if err:
            log(err, "error")
    threading.Thread(target=watchdog, daemon=True).start()
    threading.Thread(target=update_checker, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=backup_loop, daemon=True).start()
    try:
        httpd = Server((cfg["listen"], int(cfg["port"])), Handler)
    except OSError as e:
        sys.exit("cannot listen on %s:%s: %s\n(is it already running? stop it, or use --port N)"
                 % (cfg["listen"], cfg["port"], e.strerror or e))
    ctx, cert, key = tls_context(cfg)
    if ctx:
        threading.Thread(target=cert_reloader, args=(ctx, cert, key), daemon=True).start()
        # handshake happens lazily in the worker thread, so a slow client can't block accept()
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
        httpd.tls = True
    scheme = "https" if ctx else "http"
    log("listening on %s://%s:%s/%s" % (scheme, cfg["listen"], cfg["port"], " (cert %s)" % cert if cert else " (NO TLS!)"))
    if MOCK:
        log("MOCK MODE: simulated Proxmox host, state in %s" % MOCK.path)
    log("auth: " + ("local user '%s'" % cfg["local_user"] if cfg.get("pass_hash")
                    else "Proxmox login, allowed: %s" % ", ".join(cfg["allowed_users"])))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


# --------------------------------------------------------------------------- i18n
# English is the source language. I18N maps an English UI text or message template ({0}, {1}, ... stand for values)
# to its [Russian, Uzbek (Latin)] translation. The browser translates text as it enters the page, so UI strings and
# the server's messages share this one catalog; anything missing stays English. The CLI and the log stay English.
I18N = {
    " - restore without \"Web UI access and login\", or change it in the backup's source first": [" - восстановите без \"Доступ к веб-интерфейсу и вход\" или сначала измените это в исходной системе", " - \"Veb interfeysga kirish va login\" siz tiklang yoki avval buni manba tizimda oʻzgartiring"],
    "(and localhost)": ["(и localhost)", "(va localhost)"],
    "(command not found: {0})": ["(команда не найдена: {0})", "(buyruq topilmadi: {0})"],
    "(conntrack table not readable: apt install conntrack)": ["(таблица conntrack недоступна: apt install conntrack)", "(conntrack jadvalini oʻqib boʻlmadi: apt install conntrack)"],
    "(empty - no certbot run yet)": ["(пусто - certbot ещё не запускался)", "(boʻsh - certbot hali ishga tushirilmagan)"],
    "(expected {0})": ["(ожидалось {0})", "(kutilgan: {0})"],
    "(give a rule id, name, host port or domain)": ["(укажите id правила, имя, порт хоста или домен)", "(qoida id, nomi, xost porti yoki domenni kiriting)"],
    "(no enabled rules)": ["(нет включённых правил)", "(yoqilgan qoidalar yoʻq)"],
    "(no guest agent)": ["(нет гостевого агента)", "(guest agent yoʻq)"],
    "(no output, exit {0})": ["(нет вывода, код выхода {0})", "(chiqish yoʻq, chiqish kodi {0})"],
    "(no tracked connections to forwarded guests)": ["(нет отслеживаемых соединений с гостями, на которые пробрасываются порты)", "(port yoʻnaltirilgan mehmonlarga kuzatilayotgan ulanishlar yoʻq)"],
    "(no tunnels)": ["(нет туннелей)", "(tunnellar yoʻq)"],
    "(none loaded)": ["(ничего не загружено)", "(hech narsa yuklanmagan)"],
    "(not written - no SDN applied)": ["(не записан - SDN не применялся)", "(yozilmagan - SDN qoʻllanmagan)"],
    "(not written yet)": ["(ещё не записан)", "(hali yozilmagan)"],
    "(read last, so it overrides jail.local) and its own": ["(читается последним, поэтому переопределяет jail.local) и собственный", "(oxirida oʻqiladi, shuning uchun jail.local ni bekor qiladi) va oʻzining"],
    "(the same check worked from this host, so something between the internet and this host blocks Let's Encrypt: your hosting provider's firewall or a router)": ["(та же проверка с этого хоста прошла, значит, Let's Encrypt блокирует что-то между интернетом и этим хостом: файрвол хостинг-провайдера или роутер)", "(xuddi shu tekshiruv ushbu xostdan muvaffaqiyatli oʻtdi, demak internet va ushbu xost orasidagi biror narsa Let's Encrypt ni bloklayapti: xosting provayderingiz fayrvoli yoki router)"],
    "(timed out after {0}s)": ["(тайм-аут через {0} с)", "({0} s dan keyin vaqt tugadi)"],
    "({0} of {1})": ["({0} из {1})", "({0} / {1})"],
    "). Leave empty to allow everyone. Connections from this host itself (localhost) always work, so you can't lock yourself out of an ssh tunnel - and": ["). Оставьте пустым, чтобы разрешить всем. Подключения с самого этого хоста (localhost) работают всегда, поэтому вы не сможете заблокировать себе доступ через ssh-туннель - и", "). Hammaga ruxsat berish uchun boʻsh qoldiring. Ushbu xostning oʻzidan (localhost) ulanishlar har doim ishlaydi, shuning uchun ssh tunnel orqali kirishni oʻzingizga yopib qoʻya olmaysiz - va"],
    "). With Let's Encrypt, certbot gets and renews certificates automatically. DNS must point at this host's public IP, and if the host is behind a router, the router must forward ports 80 and 443 to it.": ["). С Let's Encrypt certbot получает и продлевает сертификаты автоматически. DNS должен указывать на публичный IP этого хоста, а если хост за роутером, роутер должен пробрасывать на него порты 80 и 443.", "). Let's Encrypt bilan certbot sertifikatlarni avtomatik oladi va yangilaydi. DNS ushbu xostning ommaviy IP manziliga yoʻnaltirilgan boʻlishi kerak, xost router ortida boʻlsa, router 80 va 443 portlarini unga yoʻnaltirishi kerak."],
    "*.example.com": ["*.example.com", "*.example.com"],
    "+ Add": ["+ Добавить", "+ Qoʻshish"],
    "+ Add check": ["+ Добавить проверку", "+ Tekshiruv qoʻshish"],
    "+ Add domain": ["+ Добавить домен", "+ Domen qoʻshish"],
    "+ Add rule": ["+ Добавить правило", "+ Qoida qoʻshish"],
    "+ Add wildcard": ["+ Добавить wildcard", "+ Wildcard qoʻshish"],
    "+ Device": ["+ Устройство", "+ Qurilma"],
    "+ New tunnel": ["+ Новый туннель", "+ Yangi tunnel"],
    "+ Reservation": ["+ Резервирование", "+ Rezervatsiya"],
    "+ Site": ["+ Площадка", "+ Obyekt"],
    "+ Subnet": ["+ Подсеть", "+ Quyi tarmoq"],
    "+ VNet": ["+ VNet", "+ VNet"],
    "+ Zone": ["+ Зона", "+ Zona"],
    "+ add it": ["+ добавить", "+ qoʻshish"],
    ", SNAT on": [", SNAT включён", ", SNAT yoqilgan"],
    ", verified through your DNS provider's API. It doesn't need port 80, and new subdomains get HTTPS instantly: pick": [", с подтверждением через API вашего DNS-провайдера. Порт 80 не нужен, а новые поддомены сразу получают HTTPS: выберите", ", DNS provayderingiz API orqali tasdiqlanadi. 80-port kerak emas, yangi subdomenlar esa darhol HTTPS oladi: tanlang"],
    "- Proxmox web UI logins (port 8006)": ["- входы в веб-интерфейс Proxmox (порт 8006)", "- Proxmox veb-interfeysiga kirishlar (8006-port)"],
    "- SSH logins": ["- входы по SSH", "- SSH orqali kirishlar"],
    "- bots probing nginx for missing pages (Let's Encrypt challenges are never counted)": ["- боты, ищущие в nginx несуществующие страницы (проверки Let's Encrypt никогда не учитываются)", "- nginx da mavjud boʻlmagan sahifalarni qidiruvchi botlar (Let's Encrypt tekshiruvlari hech qachon hisobga olinmaydi)"],
    "- enter your password again": ["- введите пароль ещё раз", "- parolni qayta kiriting"],
    "- localhost is always excluded.": ["- localhost всегда исключён.", "- localhost har doim istisno qilinadi."],
    "- pve-gateway logins": ["- входы в pve-gateway", "- pve-gateway ga kirishlar"],
    "- repeat offenders: banned again within a day -> banned for a week": ["- повторные нарушители: забанен снова в течение суток -> бан на неделю", "- takroriy buzuvchilar: bir kun ichida yana bloklansa -> bir haftaga bloklanadi"],
    ". Download one to keep it somewhere else - it is the way to move pve-gateway to a new host. Before every restore the current state is saved, so a restore can be undone.": [". Скачайте копию, чтобы хранить её в другом месте, - так же pve-gateway переносится на новый хост. Перед каждым восстановлением текущее состояние сохраняется, поэтому восстановление можно отменить.", ". Boshqa joyda saqlash uchun nusxani yuklab oling - pve-gateway ni yangi xostga koʻchirish ham shu yoʻl bilan amalga oshiriladi. Har bir tiklashdan oldin joriy holat saqlanadi, shuning uchun tiklashni bekor qilish mumkin."],
    ". One level only: a.example.com yes, a.b.example.com no.": [". Только один уровень: a.example.com - да, a.b.example.com - нет.", ". Faqat bitta daraja: a.example.com - ha, a.b.example.com - yoʻq."],
    "100m, 2g, 0 = unlimited": ["100m, 2g, 0 = без ограничений", "100m, 2g, 0 = cheklovsiz"],
    "123456 (or recovery:…)": ["123456 (или recovery:…)", "123456 (yoki recovery:…)"],
    "123456:ABC…": ["123456:ABC…", "123456:ABC…"],
    "1h (10m, 1d, -1 = forever)": ["1h (10m, 1d, -1 = навсегда)", "1h (10m, 1d, -1 = abadiy)"],
    "44 characters, ends with =": ["44 символа, заканчивается на =", "44 ta belgi, = bilan tugaydi"],
    "80,443 or 8000-8100": ["80,443 или 8000-8100", "80,443 yoki 8000-8100"],
    "8080 or 8000-8010": ["8080 или 8000-8010", "8080 yoki 8000-8010"],
    "A backup holds the configuration (rules, domains, checks, firewall, fail2ban, VPN, settings) and, if you choose, the secrets kept outside it (DNS API credentials, WireGuard keys, alert tokens) and the Let's Encrypt certificates. Copies are kept on this host in": ["Резервная копия содержит конфигурацию (правила, домены, проверки, файрвол, fail2ban, VPN, настройки) и, по желанию, секреты, хранящиеся отдельно от неё (учётные данные DNS API, ключи WireGuard, токены оповещений), и сертификаты Let's Encrypt. Копии хранятся на этом хосте в", "Zaxira nusxada konfiguratsiya (qoidalar, domenlar, tekshiruvlar, fayrvol, fail2ban, VPN, sozlamalar) va xohlasangiz, undan tashqarida saqlanadigan maxfiy maʼlumotlar (DNS API kirish maʼlumotlari, WireGuard kalitlari, ogohlantirish tokenlari) hamda Let's Encrypt sertifikatlari boʻladi. Nusxalar ushbu xostda saqlanadi:"],
    "A certificate is requested through {0} DNS.": ["Сертификат запрашивается через DNS {0}.", "Sertifikat {0} DNS orqali soʻraladi."],
    "A guest that still uses it keeps it until its lease ends.": ["Гостевая система, которая ещё использует его, сохранит его до окончания аренды.", "Undan hali foydalanayotgan mehmon tizim uni ijara muddati tugaguncha saqlaydi."],
    "A restored, enabled firewall must be confirmed within 60 s, like any firewall change.": ["Восстановленный включённый файрвол нужно подтвердить в течение 60 с, как любое изменение файрвола.", "Tiklangan va yoqilgan fayrvolni, fayrvoldagi har qanday oʻzgarish kabi, 60 s ichida tasdiqlash kerak."],
    "A {0} zone - VNets and subnets are shown here, but create them in the Proxmox UI (they need VLAN/VXLAN settings).": ["Зона {0} - VNet и подсети показаны здесь, но создавайте их в интерфейсе Proxmox (им нужны настройки VLAN/VXLAN).", "{0} zonasi - VNet va quyi tarmoqlar shu yerda koʻrsatiladi, lekin ularni Proxmox UI da yarating (ular uchun VLAN/VXLAN sozlamalari kerak)."],
    "AAAA record {0} {1} - IPv6 visitors will fail: fix or delete the AAAA record": ["AAAA-запись {0} {1} - посетители по IPv6 не смогут зайти: исправьте или удалите AAAA-запись", "AAAA yozuvi {0} {1} - IPv6 tashrifchilari kira olmaydi: AAAA yozuvini tuzating yoki oʻchiring"],
    "AAAA {0}": ["AAAA {0}", "AAAA {0}"],
    "ACCEPT - allow": ["ACCEPT - разрешить", "ACCEPT - ruxsat berish"],
    "API token": ["API-токен", "API token"],
    "API token with Zone / DNS / Edit permission for the zone": ["API-токен с правом Zone / DNS / Edit для зоны", "Zona uchun Zone / DNS / Edit ruxsatiga ega API token"],
    "Account API token": ["API-токен аккаунта", "Akkaunt API tokeni"],
    "Action": ["Действие", "Amal"],
    "Add": ["Добавить", "Qoʻshish"],
    "Add check": ["Добавить проверку", "Tekshiruv qoʻshish"],
    "Add check \"": ["Добавить проверку \"", "Tekshiruv qoʻshish \""],
    "Add check \"{0}\"?": ["Добавить проверку \"{0}\"?", "\"{0}\" tekshiruvini qoʻshasizmi?"],
    "Add checks for my domains & ports": ["Добавить проверки для моих доменов и портов", "Domenlarim va portlarim uchun tekshiruvlar qoʻshish"],
    "Add checks for your domains and ports?": ["Добавить проверки для ваших доменов и портов?", "Domenlaringiz va portlaringiz uchun tekshiruvlar qoʻshilsinmi?"],
    "Add device": ["Добавить устройство", "Qurilma qoʻshish"],
    "Add device {0}?": ["Добавить устройство {0}?", "{0} qurilmasini qoʻshasizmi?"],
    "Add domain": ["Добавить домен", "Domen qoʻshish"],
    "Add domain {0}?": ["Добавить домен {0}?", "{0} domenini qoʻshasizmi?"],
    "Add from template…": ["Добавить из шаблона…", "Shablondan qoʻshish…"],
    "Add rule": ["Добавить правило", "Qoida qoʻshish"],
    "Add site": ["Добавить площадку", "Obyekt qoʻshish"],
    "Add site {0}?": ["Добавить площадку {0}?", "{0} obyektini qoʻshasizmi?"],
    "Add this line at the end, or SDN bridges never come up:\nsource /etc/network/interfaces.d/*": ["Добавьте эту строку в конец, иначе мосты SDN никогда не поднимутся:\nsource /etc/network/interfaces.d/*", "Ushbu qatorni oxiriga qoʻshing, aks holda SDN koʻpriklari hech qachon ishga tushmaydi:\nsource /etc/network/interfaces.d/*"],
    "Add wildcard *.": ["Добавить wildcard *.", "Wildcard qoʻshish *."],
    "Add wildcard *.{0}?": ["Добавить wildcard *.{0}?", "*.{0} wildcard qoʻshilsinmi?"],
    "Add wildcard certificate": ["Добавить wildcard-сертификат", "Wildcard sertifikat qoʻshish"],
    "Added {0} check(s)": ["Добавлено проверок: {0}", "{0} ta tekshiruv qoʻshildi"],
    "Address = {0}": ["Address = {0}", "Address = {0}"],
    "Alert after failures in a row": ["Оповещать после сбоев подряд", "Ketma-ket nosozliklardan keyin ogohlantirish"],
    "Alerts": ["Оповещения", "Ogohlantirishlar"],
    "Alerts are sent to the channels you filled in.": ["Оповещения отправляются в заполненные вами каналы.", "Ogohlantirishlar siz toʻldirgan kanallarga yuboriladi."],
    "Aliases": ["Псевдонимы", "Taxalluslar"],
    "Aliases redirect (301) to the main domain instead of showing the same site": ["Псевдонимы перенаправляют (301) на основной домен вместо показа того же сайта", "Taxalluslar xuddi shu saytni koʻrsatish oʻrniga asosiy domenga yoʻnaltiradi (301)"],
    "Allowed": ["Разрешено", "Ruxsat etilgan"],
    "Allowed source": ["Разрешённый источник", "Ruxsat etilgan manba"],
    "Allowed source IPs / networks": ["Разрешённые IP / сети источников", "Ruxsat etilgan manba IP / tarmoqlari"],
    "Allowed sources": ["Разрешённые источники", "Ruxsat etilgan manbalar"],
    "AllowedIPs = {0}": ["AllowedIPs = {0}", "AllowedIPs = {0}"],
    "Always allowed: any IP address, {0}.": ["Всегда разрешено: любой IP-адрес, {0}.", "Har doim ruxsat etilgan: istalgan IP manzil, {0}."],
    "Always open while enabled (so you are never locked out): {0}. Already open connections are kept.": ["Всегда открыты, пока включено (чтобы вы никогда не потеряли доступ): {0}. Уже открытые соединения сохраняются.", "Yoqilgan paytda har doim ochiq (kirish hech qachon yopilib qolmasligi uchun): {0}. Ochiq ulanishlar saqlanib qoladi."],
    "Always open while enabled (so you are never locked out): {0}. Already open connections are kept. The Proxmox firewall is enabled too - pve-gateway's rules run first.": ["Всегда открыты, пока включено (чтобы вы никогда не потеряли доступ): {0}. Уже открытые соединения сохраняются. Файрвол Proxmox тоже включён - правила pve-gateway выполняются первыми.", "Yoqilgan paytda har doim ochiq (kirish hech qachon yopilib qolmasligi uchun): {0}. Ochiq ulanishlar saqlanib qoladi. Proxmox fayrvoli ham yoqilgan - pve-gateway qoidalari birinchi ishlaydi."],
    "Answer ping": ["Отвечать на ping", "Ping ga javob berish"],
    "Application key": ["Application key", "Application key"],
    "Application secret": ["Application secret", "Application secret"],
    "Applied": ["Применено", "Qoʻllandi"],
    "Apply": ["Применить", "Qoʻllash"],
    "Apply SDN changes": ["Применить изменения SDN", "SDN oʻzgarishlarini qoʻllash"],
    "Apply SDN changes?": ["Применить изменения SDN?", "SDN oʻzgarishlari qoʻllansinmi?"],
    "Apply fail2ban settings?": ["Применить настройки fail2ban?", "fail2ban sozlamalari qoʻllansinmi?"],
    "Apply the firewall changes?": ["Применить изменения файрвола?", "Fayrvol oʻzgarishlari qoʻllansinmi?"],
    "Backend": ["Бэкенд", "Backend"],
    "Backup created: {0}": ["Копия создана: {0}", "Nusxa yaratildi: {0}"],
    "Backups": ["Резервные копии", "Zaxira nusxalar"],
    "Ban": ["Забанить", "Bloklash"],
    "Ban this IP?": ["Забанить этот IP?", "Bu IP bloklansinmi?"],
    "Ban time": ["Время бана", "Bloklash vaqti"],
    "Ban {0}?": ["Забанить {0}?", "{0} bloklansinmi?"],
    "Banned IPs": ["Заблокированные IP", "Bloklangan IP lar"],
    "Banned now / total": ["Заблокировано сейчас / всего", "Hozir bloklangan / jami"],
    "Behind the Cloudflare proxy (orange cloud): pass the real visitor IP to the guest and to \"Allowed sources\"": ["За прокси Cloudflare (оранжевое облако): передавать реальный IP посетителя гостю и в \"Allowed sources\"", "Cloudflare proksi ortida (toʻq sariq bulut): tashrifchining haqiqiy IP manzilini mehmonga va \"Allowed sources\" ga uzatish"],
    "Break the simulated host on purpose and see what the checks report:": ["Намеренно сломайте симулированный хост и посмотрите, что покажут проверки:", "Simulyatsiya qilingan xostni ataylab buzing va tekshiruvlar nima koʻrsatishini koʻring:"],
    "CERTIFICATE: {0}": ["СЕРТИФИКАТ: {0}", "SERTIFIKAT: {0}"],
    "CLI on the host:": ["CLI на хосте:", "Xostdagi CLI:"],
    "Can you still reach this page?": ["Эта страница всё ещё открывается?", "Bu sahifa hali ham ochilyaptimi?"],
    "Cancel": ["Отмена", "Bekor qilish"],
    "Cert": ["Серт.", "Sert."],
    "Certificate": ["Сертификат", "Sertifikat"],
    "Certificates in it: {0} (only restored where this host has none).": ["Сертификаты в ней: {0} (восстанавливаются, только если на этом хосте их нет).", "Undagi sertifikatlar: {0} (faqat ushbu xostda yoʻq boʻlsa tiklanadi)."],
    "Certificates restored: {0}.": ["Восстановлены сертификаты: {0}.", "Tiklangan sertifikatlar: {0}."],
    "Changes are saved in Proxmox but not active yet.": ["Изменения сохранены в Proxmox, но ещё не активны.", "Oʻzgarishlar Proxmox da saqlandi, lekin hali faol emas."],
    "Check now": ["Проверить сейчас", "Hozir tekshirish"],
    "Choose what to restore.": ["Выберите, что восстановить.", "Nimani tiklashni tanlang."],
    "Choose what to restore. Everything else stays as it is now. Host-specific settings (listen port, TLS certificate of this page, file paths) are never taken from a backup.": ["Выберите, что восстановить. Всё остальное останется как сейчас. Настройки, зависящие от хоста (порт, TLS-сертификат этой страницы, пути к файлам), из копии никогда не берутся.", "Nimani tiklashni tanlang. Qolgan hammasi hozirgidek qoladi. Xostga bogʻliq sozlamalar (port, ushbu sahifaning TLS sertifikati, fayl yoʻllari) hech qachon nusxadan olinmaydi."],
    "Click to run the test and see why": ["Нажмите, чтобы запустить проверку и узнать причину", "Tekshiruvni ishga tushirib, sababini bilish uchun bosing"],
    "Client configuration": ["Конфигурация клиента", "Mijoz konfiguratsiyasi"],
    "Client configuration - {0}": ["Конфигурация клиента - {0}", "Mijoz konfiguratsiyasi - {0}"],
    "Clients reach the tunnel network and the routes you list (e.g. the guest bridges). With NAT on, guests see this host's bridge address, so they need no route back to the VPN. The WireGuard port is opened in pve-gateway's firewall automatically.": ["Клиенты получают доступ к сети туннеля и указанным вами маршрутам (например, мостам гостевых систем). При включённом NAT гости видят адрес моста этого хоста, поэтому им не нужен обратный маршрут к VPN. Порт WireGuard открывается в файрволе pve-gateway автоматически.", "Mijozlar tunnel tarmogʻiga va siz koʻrsatgan marshrutlarga (masalan, mehmon tizimlar koʻpriklariga) kira oladi. NAT yoqilganda mehmonlar ushbu xost koʻprigi manzilini koʻradi, shuning uchun ularga VPN ga qaytish marshruti kerak emas. WireGuard porti pve-gateway fayrvolida avtomatik ochiladi."],
    "Close": ["Закрыть", "Yopish"],
    "Comment": ["Комментарий", "Izoh"],
    "Config": ["Конфигурация", "Konfiguratsiya"],
    "Consumer key": ["Consumer key", "Consumer key"],
    "Contents": ["Содержимое", "Tarkibi"],
    "Copied": ["Скопировано", "Nusxalandi"],
    "Copied {0}": ["Скопировано: {0}", "{0} nusxalandi"],
    "Copy": ["Копировать", "Nusxalash"],
    "Copy failed ({0}), use Download": ["Не удалось скопировать ({0}), используйте Скачать", "Nusxalab boʻlmadi ({0}), Yuklab olish dan foydalaning"],
    "Copy list": ["Копировать список", "Roʻyxatni nusxalash"],
    "Copy report": ["Копировать отчёт", "Hisobotni nusxalash"],
    "Copy {0}": ["Копировать {0}", "{0} nusxalash"],
    "Count failures within": ["Считать сбои в течение", "Nosozliklarni hisoblash davri"],
    "Covers": ["Охватывает", "Qamrab oladi"],
    "Create": ["Создать", "Yaratish"],
    "Create VNet {0} in zone {1}?": ["Создать VNet {0} в зоне {1}?", "{1} zonasida {0} VNet yaratilsinmi?"],
    "Create a backup now?": ["Создать копию сейчас?", "Hozir nusxa yaratilsinmi?"],
    "Create backup": ["Создать копию", "Nusxa yaratish"],
    "Create keys at https://api.ovh.com/createToken/ with GET/POST/PUT/DELETE on /domain/zone/*": ["Создайте ключи на https://api.ovh.com/createToken/ с GET/POST/PUT/DELETE на /domain/zone/*", "Kalitlarni https://api.ovh.com/createToken/ da /domain/zone/* uchun GET/POST/PUT/DELETE bilan yarating"],
    "Create rule": ["Создать правило", "Qoida yaratish"],
    "Create rule \"{0}\"?": ["Создать правило \"{0}\"?", "\"{0}\" qoidasi yaratilsinmi?"],
    "Create subnet": ["Создать подсеть", "Quyi tarmoq yaratish"],
    "Create subnet {0} on {1}?": ["Создать подсеть {0} в {1}?", "{1} da {0} quyi tarmogʻi yaratilsinmi?"],
    "Create tunnel": ["Создать туннель", "Tunnel yaratish"],
    "Create tunnel {0}?": ["Создать туннель {0}?", "{0} tunneli yaratilsinmi?"],
    "Create zone": ["Создать зону", "Zona yaratish"],
    "Create zone {0}?": ["Создать зону {0}?", "{0} zonasi yaratilsinmi?"],
    "Created": ["Создана", "Yaratilgan"],
    "Credentials are stored on this host only (mode 0600) and are never shown again.": ["Учётные данные хранятся только на этом хосте (режим 0600) и больше никогда не показываются.", "Kirish maʼlumotlari faqat ushbu xostda saqlanadi (0600 rejimi) va boshqa hech qachon koʻrsatilmaydi."],
    "Currently banned": ["Сейчас заблокированы", "Hozir bloklangan"],
    "Currently failed": ["Сейчас с ошибками", "Hozir xatolar bilan"],
    "Custom ports": ["Свои порты", "Maxsus portlar"],
    "DHCP (dnsmasq)": ["DHCP (dnsmasq)", "DHCP (dnsmasq)"],
    "DHCP needs Proxmox VE 8.1 or newer": ["Для DHCP нужен Proxmox VE 8.1 или новее", "DHCP uchun Proxmox VE 8.1 yoki undan yangisi kerak"],
    "DHCP off.": ["DHCP выключен.", "DHCP oʻchirilgan."],
    "DHCP off. Pending in Proxmox until you click Apply SDN changes.": ["DHCP выключен. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "DHCP oʻchirilgan. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "DHCP on.": ["DHCP включён.", "DHCP yoqilgan."],
    "DHCP on. Pending in Proxmox until you click Apply SDN changes.": ["DHCP включён. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "DHCP yoqilgan. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "DHCP range": ["Диапазон DHCP", "DHCP diapazoni"],
    "DHCP range end": ["Конец диапазона DHCP", "DHCP diapazoni oxiri"],
    "DHCP range start": ["Начало диапазона DHCP", "DHCP diapazoni boshi"],
    "DHCP range {0} contains the gateway {1}": ["Диапазон DHCP {0} содержит шлюз {1}", "DHCP diapazoni {0} shlyuz {1} ni oʻz ichiga oladi"],
    "DHCP range {0}: the start must come before the end": ["Диапазон DHCP {0}: начало должно быть меньше конца", "DHCP diapazoni {0}: boshi oxiridan oldin boʻlishi kerak"],
    "DHCP ranges (start-end, one per line)": ["Диапазоны DHCP (начало-конец, по одному на строку)", "DHCP diapazonlari (boshi-oxiri, har qatorda bittadan)"],
    "DNS = {0}": ["DNS = {0}", "DNS = {0}"],
    "DNS for clients": ["DNS для клиентов", "Mijozlar uchun DNS"],
    "DNS plugin": ["DNS-плагин", "DNS plagin"],
    "DNS provider": ["DNS-провайдер", "DNS provayder"],
    "DNS server IP": ["IP DNS-сервера", "DNS server IP manzili"],
    "DNS server for DHCP clients": ["DNS-сервер для DHCP-клиентов", "DHCP mijozlari uchun DNS server"],
    "DNS server for DHCP clients must be an IP address": ["DNS-сервер для DHCP-клиентов должен быть IP-адресом", "DHCP mijozlari uchun DNS server IP manzil boʻlishi kerak"],
    "DNS servers must be IP addresses": ["DNS-серверы должны быть IP-адресами", "DNS serverlar IP manzillar boʻlishi kerak"],
    "DNS zone (domain for guest names)": ["DNS-зона (домен для имён гостей)", "DNS zona (mehmon nomlari uchun domen)"],
    "DNS zone must be a domain, e.g. lab.example.com": ["DNS-зона должна быть доменом, например lab.example.com", "DNS zona domen boʻlishi kerak, masalan lab.example.com"],
    "DNS {0}": ["DNS {0}", "DNS {0}"],
    "DNS {0} · {1}": ["DNS {0} · {1}", "DNS {0} · {1}"],
    "DOWN: {0}": ["НЕДОСТУПЕН: {0}", "ISHLAMAYAPTI: {0}"],
    "DROP - silently block": ["DROP - молча блокировать", "DROP - jimgina bloklash"],
    "DRY RUN": ["ПРОБНЫЙ ЗАПУСК", "SINOV REJIMI"],
    "Daily automatic backup on this host (keeps the last 7)": ["Ежедневная автоматическая копия на этом хосте (хранятся последние 7)", "Ushbu xostda har kuni avtomatik nusxa (oxirgi 7 tasi saqlanadi)"],
    "Databases from private networks only": ["Базы данных только из частных сетей", "Maʼlumotlar bazalari faqat xususiy tarmoqlardan"],
    "Debug": ["Отладка", "Diagnostika"],
    "Delete": ["Удалить", "Oʻchirish"],
    "Delete VNet {0}?": ["Удалить VNet {0}?", "{0} VNet oʻchirilsinmi?"],
    "Delete backup?": ["Удалить копию?", "Nusxani oʻchirasizmi?"],
    "Delete check \"{0}\"?": ["Удалить проверку \"{0}\"?", "\"{0}\" tekshiruvi oʻchirilsinmi?"],
    "Delete domain {0}?": ["Удалить домен {0}?", "{0} domeni oʻchirilsinmi?"],
    "Delete rule \"{0}\"?": ["Удалить правило \"{0}\"?", "\"{0}\" qoidasi oʻchirilsinmi?"],
    "Delete subnet {0}?": ["Удалить подсеть {0}?", "{0} quyi tarmogʻi oʻchirilsinmi?"],
    "Delete tunnel {0}?": ["Удалить туннель {0}?", "{0} tunneli oʻchirilsinmi?"],
    "Delete wildcard *.{0}?": ["Удалить wildcard *.{0}?", "*.{0} wildcard oʻchirilsinmi?"],
    "Delete zone {0}?": ["Удалить зону {0}?", "{0} zonasi oʻchirilsinmi?"],
    "Deleted": ["Удалено", "Oʻchirildi"],
    "Description": ["Описание", "Tavsif"],
    "Description of VNet {0}": ["Описание VNet {0}", "{0} VNet tavsifi"],
    "Description: (none)": ["Описание: (нет)", "Tavsif: (yoʻq)"],
    "Description: {0}": ["Описание: {0}", "Tavsif: {0}"],
    "Destination": ["Назначение", "Manzil"],
    "Destination IP": ["IP назначения", "Manzil IP"],
    "Destination port": ["Порт назначения", "Manzil porti"],
    "Device (phone, laptop) - keys generated here": ["Устройство (телефон, ноутбук) - ключи генерируются здесь", "Qurilma (telefon, noutbuk) - kalitlar shu yerda yaratiladi"],
    "Disable": ["Выключить", "Oʻchirib qoʻyish"],
    "Disable {0}?": ["Выключить {0}?", "{0} oʻchirib qoʻyilsinmi?"],
    "Docker API": ["Docker API", "Docker API"],
    "Docker API (TLS)": ["Docker API (TLS)", "Docker API (TLS)"],
    "Docker registry": ["Реестр Docker", "Docker registry"],
    "Domain": ["Домен", "Domen"],
    "Domains": ["Домены", "Domenlar"],
    "Domains and wildcard certificates": ["Домены и wildcard-сертификаты", "Domenlar va wildcard sertifikatlar"],
    "Download": ["Скачать", "Yuklab olish"],
    "Download report": ["Скачать отчёт", "Hisobotni yuklab olish"],
    "Downloading…": ["Загрузка…", "Yuklab olinmoqda…"],
    "Dynamic DNS updates signed with a TSIG key": ["Динамические обновления DNS, подписанные ключом TSIG", "TSIG kaliti bilan imzolangan dinamik DNS yangilanishlari"],
    "E-mail to": ["E-mail для", "E-mail manzili"],
    "Edit": ["Изменить", "Tahrirlash"],
    "Edit check": ["Изменить проверку", "Tekshiruvni tahrirlash"],
    "Edit domain": ["Изменить домен", "Domenni tahrirlash"],
    "Edit rule": ["Изменить правило", "Qoidani tahrirlash"],
    "Edit subnet {0}": ["Изменить подсеть {0}", "{0} quyi tarmogʻini tahrirlash"],
    "Edit tunnel {0}": ["Изменить туннель {0}", "{0} tunnelini tahrirlash"],
    "Edit wildcard *.{0}": ["Изменить wildcard *.{0}", "*.{0} wildcard ni tahrirlash"],
    "Edit zone {0}": ["Изменить зону {0}", "{0} zonasini tahrirlash"],
    "Edit {0}": ["Изменить {0}", "{0} ni tahrirlash"],
    "Enable": ["Включить", "Yoqish"],
    "Enable {0}?": ["Включить {0}?", "{0} yoqilsinmi?"],
    "Enabled": ["Включено", "Yoqilgan"],
    "Enabled (up now and at boot)": ["Включено (сейчас и при загрузке)", "Yoqilgan (hozir va yuklanishda)"],
    "Endpoint": ["Endpoint", "Endpoint"],
    "Endpoint = {0}": ["Endpoint = {0}", "Endpoint = {0}"],
    "Endpoint = {0}:{1}": ["Endpoint = {0}:{1}", "Endpoint = {0}:{1}"],
    "Enter the domain to find its wildcard certificate.": ["Введите домен, чтобы найти его wildcard-сертификат.", "Wildcard sertifikatini topish uchun domenni kiriting."],
    "Every (seconds)": ["Каждые (секунд)", "Har (soniya)"],
    "Every domain and port rule already has a check": ["У каждого домена и правила портов уже есть проверка", "Har bir domen va port qoidasida allaqachon tekshiruv bor"],
    "Expected status": ["Ожидаемый статус", "Kutilgan status"],
    "Extra hostnames for this UI": ["Дополнительные имена хостов для этого интерфейса", "Ushbu UI uchun qoʻshimcha xost nomlari"],
    "FORWARD policy": ["Политика FORWARD", "FORWARD siyosati"],
    "Fail2ban": ["Fail2ban", "Fail2ban"],
    "Fail2ban settings": ["Настройки fail2ban", "Fail2ban sozlamalari"],
    "Failed now / total": ["Ошибок сейчас / всего", "Hozirgi xatolar / jami"],
    "Failures before a ban": ["Ошибок до бана", "Bloklashdan oldingi xatolar"],
    "Firewall": ["Файрвол", "Fayrvol"],
    "Firewall enabled": ["Файрвол включён", "Fayrvol yoqilgan"],
    "Forwarded ports are reachable at": ["Проброшенные порты доступны по адресу", "Yoʻnaltirilgan portlar quyidagi manzilda mavjud:"],
    "Forwarded ports are reachable at {0}.": ["Проброшенные порты доступны по адресу {0}.", "Yoʻnaltirilgan portlar {0} manzilida mavjud."],
    "From jail {0}.": ["Из jail {0}.", "{0} jail dan."],
    "Gateway": ["Шлюз", "Shlyuz"],
    "Gateway (this host)": ["Шлюз (этот хост)", "Shlyuz (ushbu xost)"],
    "Gateway first address, SNAT on. Pending in Proxmox until you click Apply SDN changes.": ["Шлюз - первый адрес, SNAT включён. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "Shlyuz - birinchi manzil, SNAT yoqilgan. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "Gateway first address. Pending in Proxmox until you click Apply SDN changes.": ["Шлюз - первый адрес. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "Shlyuz - birinchi manzil. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "Gateway {0}, SNAT on. Pending in Proxmox until you click Apply SDN changes.": ["Шлюз {0}, SNAT включён. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "Shlyuz {0}, SNAT yoqilgan. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "Gateway {0}. Pending in Proxmox until you click Apply SDN changes.": ["Шлюз {0}. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "Shlyuz {0}. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "Generated ruleset (iptables-restore input)": ["Сгенерированный набор правил (ввод iptables-restore)", "Yaratilgan qoidalar toʻplami (iptables-restore kirish maʼlumoti)"],
    "Group": ["Группа", "Guruh"],
    "Group saved": ["Группа сохранена", "Guruh saqlandi"],
    "Guest": ["Гость", "Mehmon"],
    "Guest / name": ["Гость / имя", "Mehmon / nom"],
    "Guest network device": ["Сетевое устройство гостя", "Mehmon tarmoq qurilmasi"],
    "Guests on {0} answer forwarded traffic directly only if their gateway is this host ({1}); behind another router (e.g. a firewall VM), enable Masquerade on the rule.": ["Гостевые системы в {0} отвечают на проброшенный трафик напрямую, только если их шлюз - этот хост ({1}); за другим роутером (например, ВМ с файрволом) включите Masquerade в правиле.", "{0} dagi mehmon tizimlar yoʻnaltirilgan trafikka toʻgʻridan-toʻgʻri faqat shlyuzi ushbu xost ({1}) boʻlsa javob beradi; boshqa router ortida (masalan, fayrvol VM) boʻlsa, qoidada Masquerade ni yoqing."],
    "Guests: {0}": ["Гости: {0}", "Mehmonlar: {0}"],
    "HSTS: browsers insist on HTTPS for this domain for 180 days": ["HSTS: браузеры требуют HTTPS для этого домена в течение 180 дней", "HSTS: brauzerlar 180 kun davomida ushbu domen uchun HTTPS ni talab qiladi"],
    "HTTP alt": ["HTTP alt", "HTTP alt"],
    "HTTP checks for every domain, TCP checks for every port rule": ["HTTP-проверки для каждого домена, TCP-проверки для каждого правила портов", "Har bir domen uchun HTTP tekshiruvlar, har bir port qoidasi uchun TCP tekshiruvlar"],
    "HTTP only - pick Let's Encrypt to get HTTPS": ["Только HTTP - выберите Let's Encrypt, чтобы получить HTTPS", "Faqat HTTP - HTTPS olish uchun Let's Encrypt ni tanlang"],
    "HTTP {0}": ["HTTP {0}", "HTTP {0}"],
    "HTTP(S)": ["HTTP(S)", "HTTP(S)"],
    "HTTPS": ["HTTPS", "HTTPS"],
    "HTTPS alt": ["HTTPS alt", "HTTPS alt"],
    "Health checks and alerts": ["Проверки и оповещения", "Tekshiruvlar va ogohlantirishlar"],
    "Hits": ["Обращения", "Murojaatlar"],
    "Host network": ["Сеть хоста", "Xost tarmogʻi"],
    "Host port": ["Порт хоста", "Xost porti"],
    "Host port {0} stops forwarding to {1}.": ["Порт хоста {0} перестаёт пробрасываться на {1}.", "Xost porti {0} endi {1} ga yoʻnaltirilmaydi."],
    "ICMP (ping)": ["ICMP (ping)", "ICMP (ping)"],
    "IP": ["IP", "IP"],
    "IP address": ["IP-адрес", "IP manzil"],
    "IP must be an IPv4 address": ["IP должен быть адресом IPv4", "IP IPv4 manzil boʻlishi kerak"],
    "IP of this guest not detected. Type it in the IP field - inside the guest, `ip -4 addr` shows it.": ["IP этой гостевой системы не определён. Введите его в поле IP - внутри гостя его покажет `ip -4 addr`.", "Ushbu mehmon tizimning IP manzili aniqlanmadi. Uni IP maydoniga kiriting - mehmon ichida `ip -4 addr` uni koʻrsatadi."],
    "IP of this guest not detected: {0}. Type it in the IP field - inside the guest, `ip -4 addr` shows it.": ["IP этой гостевой системы не определён: {0}. Введите его в поле IP - внутри гостя его покажет `ip -4 addr`.", "Ushbu mehmon tizimning IP manzili aniqlanmadi: {0}. Uni IP maydoniga kiriting - mehmon ichida `ip -4 addr` uni koʻrsatadi."],
    "IP of {0} not detected. Type it in the IP field - inside the guest, `ip -4 addr` shows it.": ["IP {0} не определён. Введите его в поле IP - внутри гостя его покажет `ip -4 addr`.", "{0} ning IP manzili aniqlanmadi. Uni IP maydoniga kiriting - mehmon ichida `ip -4 addr` uni koʻrsatadi."],
    "IP of {0} not detected: {1}. Type it in the IP field - inside the guest, `ip -4 addr` shows it.": ["IP {0} не определён: {1}. Введите его в поле IP - внутри гостя его покажет `ip -4 addr`.", "{0} ning IP manzili aniqlanmadi: {1}. Uni IP maydoniga kiriting - mehmon ichida `ip -4 addr` uni koʻrsatadi."],
    "IP to ban": ["IP для бана", "Bloklanadigan IP"],
    "IPAM": ["IPAM", "IPAM"],
    "IPv4 and IPv6 serve different certificates - check other nginx sites listening on [::]:443 for the same name": ["IPv4 и IPv6 отдают разные сертификаты - проверьте другие сайты nginx, слушающие [::]:443 с тем же именем", "IPv4 va IPv6 turli sertifikatlarni beradi - xuddi shu nom bilan [::]:443 ni tinglayotgan boshqa nginx saytlarini tekshiring"],
    "IPv6 listener: {0}": ["Слушатель IPv6: {0}", "IPv6 tinglovchisi: {0}"],
    "If you can read this, alerts from pve-gateway reach you.": ["Если вы читаете это, оповещения от pve-gateway до вас доходят.", "Agar buni oʻqiyotgan boʻlsangiz, pve-gateway ogohlantirishlari sizga yetib keladi."],
    "Iface": ["Интерф.", "Interf."],
    "Import this into the WireGuard app on the device. It contains the device's private key - keep it private.": ["Импортируйте это в приложение WireGuard на устройстве. Здесь содержится закрытый ключ устройства - храните его в тайне.", "Buni qurilmadagi WireGuard ilovasiga import qiling. Unda qurilmaning shaxsiy kaliti bor - uni maxfiy saqlang."],
    "In all jails.": ["Во всех jail.", "Barcha jail larda."],
    "In jail {0}. It can no longer reach the services that jail protects.": ["В jail {0}. Он больше не сможет обращаться к сервисам, которые защищает этот jail.", "{0} jail da. U endi ushbu jail himoya qiladigan xizmatlarga kira olmaydi."],
    "Include Let's Encrypt certificates": ["Включить сертификаты Let's Encrypt", "Let's Encrypt sertifikatlarini qoʻshish"],
    "Include secrets (keep such a file private)": ["Включить секреты (храните такой файл в тайне)", "Maxfiy maʼlumotlarni qoʻshish (bunday faylni maxfiy saqlang)"],
    "Incoming interface": ["Входящий интерфейс", "Kiruvchi interfeys"],
    "Install": ["Установить", "Oʻrnatish"],
    "Install WireGuard": ["Установить WireGuard", "WireGuard ni oʻrnatish"],
    "Install WireGuard?": ["Установить WireGuard?", "WireGuard oʻrnatilsinmi?"],
    "Install dnsmasq": ["Установить dnsmasq", "dnsmasq ni oʻrnatish"],
    "Install dnsmasq?": ["Установить dnsmasq?", "dnsmasq oʻrnatilsinmi?"],
    "Install fail2ban": ["Установить fail2ban", "fail2ban ni oʻrnatish"],
    "Install fail2ban?": ["Установить fail2ban?", "fail2ban oʻrnatilsinmi?"],
    "Install new versions automatically (checked once a day)": ["Устанавливать новые версии автоматически (проверка раз в день)", "Yangi versiyalarni avtomatik oʻrnatish (kuniga bir marta tekshiriladi)"],
    "Installed v{0} · checked {1}": ["Установлена v{0} · проверено {1}", "Oʻrnatilgan v{0} · tekshirildi {1}"],
    "Installed v{0} · checked {1} · up to date": ["Установлена v{0} · проверено {1} · актуальна", "Oʻrnatilgan v{0} · tekshirildi {1} · eng soʻnggi"],
    "Installed v{0} · latest v{1} ({2}) · checked {3}": ["Установлена v{0} · последняя v{1} ({2}) · проверено {3}", "Oʻrnatilgan v{0} · soʻnggi v{1} ({2}) · tekshirildi {3}"],
    "Installed v{0} · latest v{1} ({2}) · checked {3} · up to date": ["Установлена v{0} · последняя v{1} ({2}) · проверено {3} · актуальна", "Oʻrnatilgan v{0} · soʻnggi v{1} ({2}) · tekshirildi {3} · eng soʻnggi"],
    "Installed v{0} · latest v{1} ({2}) · not checked yet": ["Установлена v{0} · последняя v{1} ({2}) · ещё не проверялось", "Oʻrnatilgan v{0} · soʻnggi v{1} ({2}) · hali tekshirilmagan"],
    "Installed v{0} · latest v{1} ({2}) · not checked yet · up to date": ["Установлена v{0} · последняя v{1} ({2}) · ещё не проверялось · актуальна", "Oʻrnatilgan v{0} · soʻnggi v{1} ({2}) · hali tekshirilmagan · eng soʻnggi"],
    "Installed v{0} · not checked yet": ["Установлена v{0} · ещё не проверялось", "Oʻrnatilgan v{0} · hali tekshirilmagan"],
    "Installed v{0} · not checked yet · up to date": ["Установлена v{0} · ещё не проверялось · актуальна", "Oʻrnatilgan v{0} · hali tekshirilmagan · eng soʻnggi"],
    "Installing v{0}… the page reloads when pve-gateway is back (you will need to sign in again).": ["Установка v{0}… страница перезагрузится, когда pve-gateway снова заработает (нужно будет войти заново).", "v{0} oʻrnatilmoqda… pve-gateway qayta ishga tushganda sahifa qayta yuklanadi (qaytadan kirishingiz kerak boʻladi)."],
    "Interface": ["Интерфейс", "Interfeys"],
    "Interfaces": ["Интерфейсы", "Interfeyslar"],
    "Issue": ["Выдан", "Beruvchi"],
    "It becomes a bridge on this host. Pending in Proxmox until you click Apply SDN changes.": ["Он станет мостом на этом хосте. Ожидает в Proxmox, пока вы не нажмёте Применить изменения SDN.", "U ushbu xostda koʻprik boʻladi. SDN oʻzgarishlarini qoʻllash tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "It can be edited, switched off and deleted again.": ["Его снова можно будет изменять, выключать и удалять.", "Uni yana tahrirlash, oʻchirib qoʻyish va oʻchirish mumkin boʻladi."],
    "It can connect with its own key.": ["Он сможет подключаться со своим ключом.", "U oʻz kaliti bilan ulana oladi."],
    "It can no longer be edited, switched off, deleted or moved to another group until you unlock it.": ["Его больше нельзя будет изменять, выключать, удалять или переносить в другую группу, пока вы его не открепите.", "Uni qulfdan chiqarmaguningizcha tahrirlash, oʻchirib qoʻyish, oʻchirish yoki boshqa guruhga koʻchirish mumkin boʻlmaydi."],
    "It can no longer connect, and its keys are deleted.": ["Он больше не сможет подключаться, а его ключи будут удалены.", "U endi ulana olmaydi va uning kalitlari oʻchiriladi."],
    "It includes secrets (DNS credentials, WireGuard keys, alert tokens) - keep downloaded copies private.": ["Она включает секреты (учётные данные DNS, ключи WireGuard, токены оповещений) - храните скачанные копии в тайне.", "Unda maxfiy maʼlumotlar bor (DNS kirish maʼlumotlari, WireGuard kalitlari, ogohlantirish tokenlari) - yuklab olingan nusxalarni maxfiy saqlang."],
    "It is reverted in": ["Изменение будет отменено через", "Oʻzgarish bekor qilinadi:"],
    "Its endpoint": ["Его endpoint", "Uning endpoint i"],
    "Its history is removed too.": ["Его история тоже удаляется.", "Uning tarixi ham oʻchiriladi."],
    "Its public key": ["Его открытый ключ", "Uning ochiq kaliti"],
    "Its stored DNS credentials are removed (the certificate files are kept).": ["Сохранённые учётные данные DNS удаляются (файлы сертификатов сохраняются).", "Saqlangan DNS kirish maʼlumotlari oʻchiriladi (sertifikat fayllari saqlanadi)."],
    "Its {0} peer(s) disconnect, and all their keys are deleted.": ["Его узлы ({0}) отключаются, а все их ключи удаляются.", "Uning {0} ta tuguni uziladi va ularning barcha kalitlari oʻchiriladi."],
    "Jail": ["Jail", "Jail"],
    "Jail list": ["Список jail", "Jail roʻyxati"],
    "Keep": ["Оставить", "Qoldirish"],
    "Keepalive (s)": ["Keepalive (с)", "Keepalive (s)"],
    "Keys are generated and you get its configuration.": ["Ключи будут сгенерированы, и вы получите его конфигурацию.", "Kalitlar yaratiladi va siz uning konfiguratsiyasini olasiz."],
    "Kubernetes API": ["Kubernetes API", "Kubernetes API"],
    "Language": ["Язык", "Til"],
    "Language of this web interface (saved in this browser)": ["Язык веб-интерфейса (сохраняется в этом браузере)", "Veb interfeys tili (shu brauzerda saqlanadi)"],
    "Last 60": ["Последние 60", "Oxirgi 60"],
    "Last handshake": ["Последнее рукопожатие", "Oxirgi handshake"],
    "Let pve-gateway manage fail2ban": ["Разрешить pve-gateway управлять fail2ban", "fail2ban boshqaruvini pve-gateway ga topshirish"],
    "Let's Encrypt (automatic)": ["Let's Encrypt (автоматически)", "Let's Encrypt (avtomatik)"],
    "Let's Encrypt email": ["E-mail для Let's Encrypt", "Let's Encrypt uchun e-mail"],
    "Let's Encrypt log (latest run, {0})": ["Журнал Let's Encrypt (последний запуск, {0})", "Let's Encrypt jurnali (oxirgi ishga tushirish, {0})"],
    "Linode / Akamai": ["Linode / Akamai", "Linode / Akamai"],
    "ListenPort = {0}": ["ListenPort = {0}", "ListenPort = {0}"],
    "Listening sockets on host": ["Прослушиваемые сокеты на хосте", "Xostdagi tinglovchi soketlar"],
    "Loaded rules: filter [packets:bytes]": ["Загруженные правила: filter [пакеты:байты]", "Yuklangan qoidalar: filter [paketlar:baytlar]"],
    "Loaded rules: nat [packets:bytes]": ["Загруженные правила: nat [пакеты:байты]", "Yuklangan qoidalar: nat [paketlar:baytlar]"],
    "Local username [{0}]:": ["Локальное имя пользователя [{0}]:", "Mahalliy foydalanuvchi nomi [{0}]:"],
    "Lock": ["Закрепить", "Qulflash"],
    "Lock {0}?": ["Закрепить {0}?", "{0} qulflansinmi?"],
    "Lock: protect against edits, switching off and deleting": ["Закрепить: защита от изменения, выключения и удаления", "Qulflash: tahrirlash, oʻchirib qoʻyish va oʻchirishdan himoya"],
    "Locked": ["Закреплено", "Qulflangan"],
    "Locked - click to unlock": ["Закреплено - нажмите, чтобы открепить", "Qulflangan - qulfdan chiqarish uchun bosing"],
    "Login required": ["Требуется вход", "Kirish talab qilinadi"],
    "MAC": ["MAC", "MAC"],
    "MAC address": ["MAC-адрес", "MAC manzil"],
    "MAC must look like bc:24:11:12:34:56 (Proxmox shows it on the guest's network device)": ["MAC должен выглядеть как bc:24:11:12:34:56 (Proxmox показывает его у сетевого устройства гостевой системы)", "MAC bc:24:11:12:34:56 koʻrinishida boʻlishi kerak (Proxmox uni mehmon tizimning tarmoq qurilmasida koʻrsatadi)"],
    "MS SQL": ["MS SQL", "MS SQL"],
    "Mail server": ["Почтовый сервер", "Pochta serveri"],
    "Max upload size": ["Макс. размер загрузки", "Maks. yuklash hajmi"],
    "Mock host": ["Mock-хост", "Mock xost"],
    "Mock mode (simulated host): admin / admin": ["Mock-режим (симуляция хоста): admin / admin", "Mock rejimi (simulyatsiya qilingan xost): admin / admin"],
    "Mock mode: v{0} was downloaded and checked; a real host would install it now.": ["Mock-режим: v{0} скачана и проверена; на реальном хосте сейчас началась бы установка.", "Mock rejimi: v{0} yuklab olindi va tekshirildi; haqiqiy xostda hozir oʻrnatilgan boʻlardi."],
    "Monitor": ["Мониторинг", "Monitoring"],
    "Moves {0} domain to the default group. Only how they are listed changes - nothing is re-applied.": ["Доменов будет перемещено в группу по умолчанию: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta domen standart guruhga koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} domain. Only how they are listed changes - nothing is re-applied.": ["Доменов будет перемещено: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta domen koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} domains to the default group. Only how they are listed changes - nothing is re-applied.": ["Доменов будет перемещено в группу по умолчанию: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta domen standart guruhga koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} domains. Only how they are listed changes - nothing is re-applied.": ["Доменов будет перемещено: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta domen koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} rule to the default group. Only how they are listed changes - nothing is re-applied.": ["Правил будет перемещено в группу по умолчанию: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta qoida standart guruhga koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} rule. Only how they are listed changes - nothing is re-applied.": ["Правил будет перемещено: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta qoida koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} rules to the default group. Only how they are listed changes - nothing is re-applied.": ["Правил будет перемещено в группу по умолчанию: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta qoida standart guruhga koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "Moves {0} rules. Only how they are listed changes - nothing is re-applied.": ["Правил будет перемещено: {0}. Меняется только отображение списка - ничего не применяется заново.", "{0} ta qoida koʻchiriladi. Faqat roʻyxatdagi koʻrinish oʻzgaradi - hech narsa qayta qoʻllanmaydi."],
    "NAT to guest networks": ["NAT в гостевые сети", "Mehmon tarmoqlarga NAT"],
    "Name": ["Имя", "Nomi"],
    "Name (bridge)": ["Имя (мост)", "Nomi (koʻprik)"],
    "Needs: apt install {0}": ["Требуется: apt install {0}", "Kerak: apt install {0}"],
    "Network": ["Сеть", "Tarmoq"],
    "Network: DHCP, IPAM & DNS": ["Сеть: DHCP, IPAM и DNS", "Tarmoq: DHCP, IPAM va DNS"],
    "Networks behind it": ["Сети за ним", "Uning ortidagi tarmoqlar"],
    "Networks clients can reach (besides the tunnel)": ["Сети, доступные клиентам (помимо туннеля)", "Mijozlar kira oladigan tarmoqlar (tunneldan tashqari)"],
    "Never ban (IPs / networks)": ["Никогда не банить (IP / сети)", "Hech qachon bloklanmasin (IP / tarmoqlar)"],
    "New IP reservation": ["Новое резервирование IP", "Yangi IP rezervatsiyasi"],
    "New VNet": ["Новый VNet", "Yangi VNet"],
    "New name for group \"{0}\" (empty = default)": ["Новое имя группы \"{0}\" (пусто = по умолчанию)", "\"{0}\" guruhining yangi nomi (boʻsh = standart)"],
    "New password (empty = switch back to Proxmox login):": ["Новый пароль (пусто = вернуться ко входу через Proxmox):", "Yangi parol (boʻsh = Proxmox orqali kirishga qaytish):"],
    "New subnet": ["Новая подсеть", "Yangi quyi tarmoq"],
    "New subnet on {0}": ["Новая подсеть в {0}", "{0} da yangi quyi tarmoq"],
    "New tunnel": ["Новый туннель", "Yangi tunnel"],
    "New zone": ["Новая зона", "Yangi zona"],
    "New zones are \"simple\" zones: isolated bridges on this host, with no VLAN setup needed. The Proxmox IPAM keeps track of the addresses.": ["Новые зоны создаются как \"simple\": изолированные мосты на этом хосте, настройка VLAN не нужна. Proxmox IPAM ведёт учёт адресов.", "Yangi zonalar \"simple\" zonalar boʻladi: bu xostdagi izolyatsiyalangan koʻpriklar, VLAN sozlash shart emas. Manzillarni Proxmox IPAM hisobga oladi."],
    "No VNet yet - click + VNet.": ["VNet пока нет - нажмите + VNet.", "Hozircha VNet yoʻq - + VNet tugmasini bosing."],
    "No backups yet.": ["Резервных копий пока нет.", "Hozircha zaxira nusxalar yoʻq."],
    "No banned IPs.": ["Заблокированных IP нет.", "Bloklangan IP yoʻq."],
    "No domains yet. Point a DNS A record at this host, then click": ["Доменов пока нет. Направьте DNS-запись A на этот хост, затем нажмите", "Hozircha domenlar yoʻq. DNS A yozuvini shu xostga yoʻnaltiring, soʻng bosing"],
    "No forwarding rules yet. Click": ["Правил проброса пока нет. Нажмите", "Hozircha yoʻnaltirish qoidalari yoʻq. Bosing"],
    "No health checks yet. Click": ["Проверок пока нет. Нажмите", "Hozircha tekshiruvlar yoʻq. Bosing"],
    "No peers yet - add a device (phone, laptop) or a site (another router).": ["Узлов пока нет - добавьте устройство (телефон, ноутбук) или площадку (другой роутер).", "Hozircha tugunlar yoʻq - qurilma (telefon, noutbuk) yoki obyekt (boshqa router) qoʻshing."],
    "No rules yet - add one or start from a template.": ["Правил пока нет - добавьте правило или начните с шаблона.", "Hozircha qoidalar yoʻq - qoida qoʻshing yoki shablondan boshlang."],
    "No tunnel yet - click + New tunnel (the defaults are fine for most setups).": ["Туннеля пока нет - нажмите + Новый туннель (значения по умолчанию подходят для большинства случаев).", "Hozircha tunnel yoʻq - + Yangi tunnel tugmasini bosing (standart qiymatlar koʻp hollarda mos keladi)."],
    "No wildcard certificate covers {0} - add one below the domains table first.": ["Ни один wildcard-сертификат не покрывает {0} - сначала добавьте его под таблицей доменов.", "{0} ni hech qaysi wildcard sertifikat qamramaydi - avval domenlar jadvali ostida uni qoʻshing."],
    "No zone yet - click + Zone, then add a VNet and a subnet with a DHCP range.": ["Зон пока нет - нажмите + Зона, затем добавьте VNet и подсеть с диапазоном DHCP.", "Hozircha zona yoʻq - + Zona tugmasini bosing, soʻng VNet va DHCP diapazoniga ega quyi tarmoq qoʻshing."],
    "None (HTTP only)": ["Нет (только HTTP)", "Yoʻq (faqat HTTP)"],
    "OK": ["OK", "OK"],
    "On": ["Вкл.", "Yoqilgan"],
    "One certificate for": ["Один сертификат для", "Bitta sertifikat:"],
    "One check is created for each domain and port rule that has none yet.": ["Для каждого домена и правила портов без проверки создаётся по одной проверке.", "Tekshiruvi hali boʻlmagan har bir domen va port qoidasi uchun bittadan tekshiruv yaratiladi."],
    "Only the listed IPs / networks and host names can open this page afterwards.": ["После этого открыть эту страницу смогут только указанные IP / сети и имена хостов.", "Shundan soʻng bu sahifani faqat koʻrsatilgan IP / tarmoqlar va xost nomlari ocha oladi."],
    "Only these source IPs / networks can open this page (port": ["Открывать эту страницу могут только эти IP / сети источника (порт", "Bu sahifani faqat shu manba IP / tarmoqlari ocha oladi (port"],
    "Only traffic addressed to this host is forwarded. Rules are kept in iptables chains": ["Пробрасывается только трафик, адресованный этому хосту. Правила хранятся в цепочках iptables", "Faqat shu xostga yoʻnaltirilgan trafik uzatiladi. Qoidalar iptables zanjirlarida saqlanadi:"],
    "Other Proxmox firewall rules": ["Другие правила файрвола Proxmox", "Proxmox fayrvolining boshqa qoidalari"],
    "PVE Gateway": ["PVE Gateway", "PVE Gateway"],
    "Password": ["Пароль", "Parol"],
    "Peer": ["Узел", "Tugun"],
    "Pending in Proxmox until you click Apply SDN changes.": ["Ожидает в Proxmox, пока вы не нажмёте «Применить изменения SDN».", "Apply SDN changes tugmasini bosmaguningizcha Proxmox da kutilmoqda."],
    "PersistentKeepalive = {0}": ["PersistentKeepalive = {0}", "PersistentKeepalive = {0}"],
    "Personal access token with Domains read/write": ["Персональный токен доступа с правами Domains read/write", "Domains read/write huquqli shaxsiy kirish tokeni"],
    "Personal access token with write scope": ["Персональный токен доступа с правом записи", "Yozish huquqli shaxsiy kirish tokeni"],
    "Ping": ["Ping", "Ping"],
    "Point DNS A records at": ["Направьте DNS-записи A на", "DNS A yozuvlarini quyidagiga yoʻnaltiring:"],
    "Point DNS A records at {0}.": ["Направьте DNS-записи A на {0}.", "DNS A yozuvlarini {0} ga yoʻnaltiring."],
    "Port": ["Порт", "Port"],
    "Port rules": ["Правила портов", "Port qoidalari"],
    "Port scanner": ["Сканер портов", "Port skaneri"],
    "Ports": ["Порты", "Portlar"],
    "Ports 80/443": ["Порты 80/443", "80/443 portlari"],
    "Pre-shared key (extra protection)": ["Pre-shared key (дополнительная защита)", "Pre-shared key (qoʻshimcha himoya)"],
    "PresharedKey = {0}": ["PresharedKey = {0}", "PresharedKey = {0}"],
    "PrivateKey = {0}": ["PrivateKey = {0}", "PrivateKey = {0}"],
    "Propagation wait (seconds)": ["Ожидание распространения (секунды)", "Tarqalishni kutish (soniya)"],
    "Proto": ["Прото", "Proto"],
    "Protocol": ["Протокол", "Protokol"],
    "Proxmox Backup": ["Proxmox Backup", "Proxmox Backup"],
    "Proxmox SDN": ["Proxmox SDN", "Proxmox SDN"],
    "Proxmox SDN (zones, VNets, subnets, IPAM, DNS plugins without keys)": ["Proxmox SDN (зоны, VNet, подсети, IPAM, DNS-плагины без ключей)", "Proxmox SDN (zonalar, VNet, quyi tarmoqlar, IPAM, kalitsiz DNS plaginlari)"],
    "Proxmox SDN isn't available here - it needs Proxmox VE 8.1 or newer (apt install libpve-network-perl on 8.0)": ["Proxmox SDN здесь недоступен - нужен Proxmox VE 8.1 или новее (на 8.0: apt install libpve-network-perl)", "Proxmox SDN bu yerda mavjud emas - Proxmox VE 8.1 yoki yangiroq kerak (8.0 da: apt install libpve-network-perl)"],
    "Proxmox SDN · PVE {0}": ["Proxmox SDN · PVE {0}", "Proxmox SDN · PVE {0}"],
    "Proxmox VE": ["Proxmox VE", "Proxmox VE"],
    "Proxmox enterprise repos are enabled ({0}) but there is no subscription, so apt update fails with 401 - switch to no-subscription: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos": ["Включены enterprise-репозитории Proxmox ({0}), но подписки нет, поэтому apt update завершается ошибкой 401 - переключитесь на no-subscription: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos", "Proxmox enterprise repozitoriylari yoqilgan ({0}), lekin obuna yoʻq, shuning uchun apt update 401 xatosi bilan tugaydi - no-subscription ga oʻting: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos"],
    "Proxmox firewall": ["Файрвол Proxmox", "Proxmox fayrvoli"],
    "Proxmox firewall (rules visible in the Proxmox UI)": ["Файрвол Proxmox (правила видны в интерфейсе Proxmox)", "Proxmox fayrvoli (qoidalar Proxmox interfeysida koʻrinadi)"],
    "Proxmox firewall port {0}": ["Порт {0} в файрволе Proxmox", "Proxmox fayrvolida {0} port"],
    "Proxmox reloads the SDN networks; guests on changed VNets may lose connectivity for a moment.": ["Proxmox перезагружает сети SDN; гостевые системы в изменённых VNet могут ненадолго потерять связь.", "Proxmox SDN tarmoqlarini qayta yuklaydi; oʻzgargan VNet lardagi mehmon tizimlarda aloqa qisqa vaqtga uzilishi mumkin."],
    "Proxmox reported: {0} (see Datacenter > SDN in the Proxmox UI or the task log)": ["Proxmox сообщил: {0} (см. Datacenter > SDN в интерфейсе Proxmox или журнал задач)", "Proxmox xabari: {0} (Proxmox interfeysida Datacenter > SDN yoki vazifalar jurnaliga qarang)"],
    "Proxmox spice / proxy": ["Proxmox spice / proxy", "Proxmox spice / proxy"],
    "Proxmox users allowed to sign in": ["Пользователи Proxmox, которым разрешён вход", "Kirishga ruxsat etilgan Proxmox foydalanuvchilari"],
    "Proxmox uses it for SDN DHCP - click Install dnsmasq (or run: apt install dnsmasq && systemctl disable --now dnsmasq).": ["Proxmox использует его для SDN DHCP - нажмите «Установить dnsmasq» (или выполните: apt install dnsmasq && systemctl disable --now dnsmasq).", "Proxmox undan SDN DHCP uchun foydalanadi - dnsmasq ni oʻrnatish tugmasini bosing (yoki bajaring: apt install dnsmasq && systemctl disable --now dnsmasq)."],
    "Proxmox web UI + console (8006, 3128, 5900-5999)": ["Веб-интерфейс Proxmox + консоль (8006, 3128, 5900-5999)", "Proxmox veb-interfeysi + konsol (8006, 3128, 5900-5999)"],
    "Proxmox web UI logins (port 8006)": ["Входы в веб-интерфейс Proxmox (порт 8006)", "Proxmox veb-interfeysiga kirishlar (8006 port)"],
    "Public endpoint for clients": ["Публичная точка подключения для клиентов", "Mijozlar uchun ochiq ulanish nuqtasi"],
    "PublicKey = {0}": ["PublicKey = {0}", "PublicKey = {0}"],
    "REJECT - block and tell the sender": ["REJECT - блокировать и сообщать отправителю", "REJECT - bloklash va joʻnatuvchiga xabar berish"],
    "RFC 2136 (BIND, PowerDNS, Knot...)": ["RFC 2136 (BIND, PowerDNS, Knot...)", "RFC 2136 (BIND, PowerDNS, Knot...)"],
    "Re-apply": ["Применить заново", "Qayta qoʻllash"],
    "Re-write iptables rules from saved config": ["Перезаписать правила iptables из сохранённой конфигурации", "iptables qoidalarini saqlangan konfiguratsiyadan qayta yozish"],
    "Received / sent": ["Получено / отправлено", "Qabul qilindi / yuborildi"],
    "Redirect HTTP to HTTPS": ["Перенаправлять HTTP на HTTPS", "HTTP ni HTTPS ga yoʻnaltirish"],
    "Refresh": ["Обновить", "Yangilash"],
    "Remove": ["Удалить", "Oʻchirish"],
    "Remove {0} from the IPAM?": ["Удалить {0} из IPAM?", "{0} IPAM dan oʻchirilsinmi?"],
    "Remove {0}?": ["Удалить {0}?", "{0} oʻchirilsinmi?"],
    "Rename": ["Переименовать", "Qayta nomlash"],
    "Rename VNet {0}?": ["Переименовать VNet {0}?", "VNet {0} qayta nomlansinmi?"],
    "Rename group \"{0}\" to \"{1}\"?": ["Переименовать группу \"{0}\" в \"{1}\"?", "\"{0}\" guruhi \"{1}\" deb qayta nomlansinmi?"],
    "Report copied to clipboard": ["Отчёт скопирован в буфер обмена", "Hisobot buferga nusxalandi"],
    "Request / renew certificate now": ["Запросить / обновить сертификат сейчас", "Sertifikatni hozir soʻrash / yangilash"],
    "Request / renew now": ["Запросить / обновить сейчас", "Hozir soʻrash / yangilash"],
    "Requesting *.{0} (DNS check takes ~30s)…": ["Запрашивается *.{0} (DNS-проверка занимает ~30 с)…", "*.{0} soʻralmoqda (DNS tekshiruvi ~30 soniya oladi)…"],
    "Requesting certificate for {0}…": ["Запрашивается сертификат для {0}…", "{0} uchun sertifikat soʻralmoqda…"],
    "Reserve {0} for this MAC?": ["Зарезервировать {0} для этого MAC?", "{0} shu MAC uchun rezerv qilinsinmi?"],
    "Reserve {0} for {1}?": ["Зарезервировать {0} для {1}?", "{0} {1} uchun rezerv qilinsinmi?"],
    "Response": ["Ответ", "Javob"],
    "Restore": ["Восстановить", "Tiklash"],
    "Restore backup": ["Восстановление из копии", "Nusxadan tiklash"],
    "Restore from this backup?": ["Восстановить из этой копии?", "Ushbu nusxadan tiklansinmi?"],
    "Restored. To undo, restore \"{0}\".": ["Восстановлено. Чтобы отменить, восстановите \"{0}\".", "Tiklandi. Bekor qilish uchun \"{0}\" ni tiklang."],
    "Reverse DNS plugin": ["Плагин обратного DNS", "Teskari DNS plagini"],
    "Revert now": ["Откатить сейчас", "Hozir orqaga qaytarish"],
    "Risk": ["Риск", "Xavf"],
    "Risky ports open right now → LAN only": ["Сейчас открыты рискованные порты → только LAN", "Hozir xavfli portlar ochiq → faqat LAN"],
    "Routes": ["Маршруты", "Marshrutlar"],
    "Rules re-applied": ["Правила применены заново", "Qoidalar qayta qoʻllandi"],
    "Run": ["Запустить", "Ishga tushirish"],
    "Run again": ["Запустить снова", "Qayta ishga tushirish"],
    "Running checks…": ["Выполняются проверки…", "Tekshiruvlar bajarilmoqda…"],
    "Runs: apt-get install dnsmasq (the default dnsmasq service is turned off; Proxmox runs one per zone).": ["Выполняет: apt-get install dnsmasq (стандартная служба dnsmasq отключается; Proxmox запускает отдельный экземпляр для каждой зоны).", "Bajaradi: apt-get install dnsmasq (standart dnsmasq xizmati oʻchiriladi; Proxmox har bir zona uchun alohida nusxa ishga tushiradi)."],
    "Runs: apt-get install fail2ban": ["Выполняет: apt-get install fail2ban", "Bajaradi: apt-get install fail2ban"],
    "Runs: apt-get install wireguard-tools": ["Выполняет: apt-get install wireguard-tools", "Bajaradi: apt-get install wireguard-tools"],
    "SDN DHCP server (zone {0})": ["DHCP-сервер SDN (зона {0})", "SDN DHCP serveri ({0} zona)"],
    "SDN DHCP: dnsmasq": ["SDN DHCP: dnsmasq", "SDN DHCP: dnsmasq"],
    "SDN VNet {0}": ["SDN VNet {0}", "SDN VNet {0}"],
    "SDN changes applied": ["Изменения SDN применены", "SDN oʻzgarishlari qoʻllandi"],
    "SDN configuration applied": ["Конфигурация SDN применена", "SDN konfiguratsiyasi qoʻllandi"],
    "SDN not available": ["SDN недоступен", "SDN mavjud emas"],
    "SDN: /etc/network/interfaces": ["SDN: /etc/network/interfaces", "SDN: /etc/network/interfaces"],
    "SMTP submission": ["SMTP submission", "SMTP submission"],
    "SNAT (internet through this host)": ["SNAT (интернет через этот хост)", "SNAT (internet shu xost orqali)"],
    "SSH logins": ["Входы по SSH", "SSH orqali kirishlar"],
    "Save": ["Сохранить", "Saqlash"],
    "Save & apply": ["Сохранить и применить", "Saqlash va qoʻllash"],
    "Save & issue": ["Сохранить и выпустить", "Saqlash va chiqarish"],
    "Save alert settings?": ["Сохранить настройки оповещений?", "Ogohlantirish sozlamalari saqlansinmi?"],
    "Save changes to": ["Сохранить изменения в", "Oʻzgarishlarni saqlash:"],
    "Save changes to rule": ["Сохранить изменения правила", "Qoida oʻzgarishlarini saqlash:"],
    "Save changes to rule \"{0}\"?": ["Сохранить изменения правила \"{0}\"?", "\"{0}\" qoidasidagi oʻzgarishlar saqlansinmi?"],
    "Save changes to {0}?": ["Сохранить изменения в {0}?", "{0} dagi oʻzgarishlar saqlansinmi?"],
    "Save check \"": ["Сохранить проверку \"", "Tekshiruvni saqlash: \""],
    "Save check \"{0}\"?": ["Сохранить проверку \"{0}\"?", "\"{0}\" tekshiruvi saqlansinmi?"],
    "Save device {0}?": ["Сохранить устройство {0}?", "{0} qurilmasi saqlansinmi?"],
    "Save site {0}?": ["Сохранить площадку {0}?", "{0} obyekti saqlansinmi?"],
    "Save subnet": ["Сохранить подсеть", "Quyi tarmoqni saqlash"],
    "Save subnet {0} on {1}?": ["Сохранить подсеть {0} в {1}?", "{1} dagi {0} quyi tarmoq saqlansinmi?"],
    "Save tunnel": ["Сохранить туннель", "Tunnelni saqlash"],
    "Save tunnel {0}?": ["Сохранить туннель {0}?", "{0} tunneli saqlansinmi?"],
    "Save web UI access settings?": ["Сохранить настройки доступа к веб-интерфейсу?", "Veb-interfeysga kirish sozlamalari saqlansinmi?"],
    "Save wildcard *.": ["Сохранить wildcard *.", "Wildcard ni saqlash: *."],
    "Save wildcard *.{0}?": ["Сохранить wildcard *.{0}?", "Wildcard *.{0} saqlansinmi?"],
    "Save zone": ["Сохранить зону", "Zonani saqlash"],
    "Save zone {0}?": ["Сохранить зону {0}?", "{0} zonasi saqlansinmi?"],
    "Saved": ["Сохранено", "Saqlandi"],
    "Saved - requesting certificate in the background…": ["Сохранено - сертификат запрашивается в фоне…", "Saqlandi - sertifikat fonda soʻralmoqda…"],
    "Saved - requesting wildcard certificate (DNS check takes ~30s)…": ["Сохранено - запрашивается wildcard-сертификат (DNS-проверка занимает ~30 с)…", "Saqlandi - wildcard sertifikat soʻralmoqda (DNS tekshiruvi ~30 soniya oladi)…"],
    "Saved and applied": ["Сохранено и применено", "Saqlandi va qoʻllandi"],
    "Saved in the Proxmox IPAM right away.": ["Сразу сохраняется в Proxmox IPAM.", "Darhol Proxmox IPAM ga saqlanadi."],
    "Saved, nginx reloaded": ["Сохранено, nginx перезагружен", "Saqlandi, nginx qayta yuklandi"],
    "Scan": ["Сканировать", "Skanerlash"],
    "Scanning {0}… {1} / {2}": ["Сканирование {0}… {1} / {2}", "{0} skanerlanmoqda… {1} / {2}"],
    "Security": ["Безопасность", "Xavfsizlik"],
    "Security headers (nosniff, same-origin framing, referrer policy)": ["Заголовки безопасности (nosniff, фреймы только с того же источника, referrer policy)", "Xavfsizlik sarlavhalari (nosniff, faqat bir xil manbadan freym, referrer policy)"],
    "Send alerts for this check": ["Отправлять оповещения по этой проверке", "Bu tekshiruv boʻyicha ogohlantirish yuborish"],
    "Send test alert": ["Отправить тестовое оповещение", "Test ogohlantirishini yuborish"],
    "Sent when a check goes down (after the configured number of failures), comes back up, or a certificate is about to expire.": ["Отправляется, когда проверка переходит в состояние «недоступен» (после заданного числа сбоев), снова начинает работать или когда скоро истекает сертификат.", "Tekshiruv ishlamay qolganda (belgilangan nosozliklar sonidan keyin), qayta ishlay boshlaganda yoki sertifikat muddati tugashiga oz qolganda yuboriladi."],
    "Server public key:": ["Публичный ключ сервера:", "Server ochiq kaliti:"],
    "Service": ["Служба", "Xizmat"],
    "Service log": ["Журнал службы", "Xizmat jurnali"],
    "Settings": ["Настройки", "Sozlamalar"],
    "Showing 300 of {0} - use the filter.": ["Показано 300 из {0} - используйте фильтр.", "{0} tadan 300 tasi koʻrsatilgan - filtrdan foydalaning."],
    "Sign in": ["Войти", "Kirish"],
    "Sign in with the local pve-gateway account": ["Войти с локальной учётной записью pve-gateway", "Mahalliy pve-gateway hisobi bilan kirish"],
    "Sign in with your Proxmox account": ["Войти с учётной записью Proxmox", "Proxmox hisobingiz bilan kirish"],
    "Sign out": ["Выйти", "Chiqish"],
    "Since": ["С", "Boshlab"],
    "Site / router - it has its own key": ["Площадка / роутер - со своим ключом", "Obyekt / router - oʻz kalitiga ega"],
    "Size": ["Размер", "Hajmi"],
    "Slack / Discord / any URL (JSON POST)": ["Slack / Discord / любой URL (JSON POST)", "Slack / Discord / istalgan URL (JSON POST)"],
    "Source": ["Источник", "Manba"],
    "Status": ["Статус", "Holat"],
    "Subnet": ["Подсеть", "Quyi tarmoq"],
    "TCP": ["TCP", "TCP"],
    "TCP + UDP": ["TCP + UDP", "TCP + UDP"],
    "TCP connect {0}:{1} from host": ["TCP-подключение {0}:{1} с хоста", "Xostdan {0}:{1} ga TCP ulanish"],
    "TCP port": ["TCP-порт", "TCP port"],
    "TCP scan from this host. It shows what this host can reach - the view from the internet can differ (provider firewall, rules that only match outside traffic). Only this host, private networks and your guests can be scanned.": ["TCP-сканирование с этого хоста. Показывает, что доступно с этого хоста - вид из интернета может отличаться (файрвол провайдера, правила только для внешнего трафика). Сканировать можно только этот хост, частные сети и ваши гостевые системы.", "Shu xostdan TCP skanerlash. Shu xostdan nimaga ulanish mumkinligini koʻrsatadi - internetdan koʻrinish farq qilishi mumkin (provayder fayrvoli, faqat tashqi trafikka mos keladigan qoidalar). Faqat shu xost, xususiy tarmoqlar va mehmon tizimlaringizni skanerlash mumkin."],
    "TCP+UDP {0} → {1} (disabled). Group: default.": ["TCP+UDP {0} → {1} (выключено). Группа: по умолчанию.", "TCP+UDP {0} → {1} (oʻchirilgan). Guruh: standart."],
    "TCP+UDP {0} → {1} (disabled). Group: {2}.": ["TCP+UDP {0} → {1} (выключено). Группа: {2}.", "TCP+UDP {0} → {1} (oʻchirilgan). Guruh: {2}."],
    "TCP+UDP {0} → {1}. iptables is updated right away. Group: default.": ["TCP+UDP {0} → {1}. iptables обновляется сразу. Группа: по умолчанию.", "TCP+UDP {0} → {1}. iptables darhol yangilanadi. Guruh: standart."],
    "TCP+UDP {0} → {1}. iptables is updated right away. Group: {2}.": ["TCP+UDP {0} → {1}. iptables обновляется сразу. Группа: {2}.", "TCP+UDP {0} → {1}. iptables darhol yangilanadi. Guruh: {2}."],
    "TCP+UDP {0} → {1}:{2} (disabled). Group: default.": ["TCP+UDP {0} → {1}:{2} (выключено). Группа: по умолчанию.", "TCP+UDP {0} → {1}:{2} (oʻchirilgan). Guruh: standart."],
    "TCP+UDP {0} → {1}:{2} (disabled). Group: {3}.": ["TCP+UDP {0} → {1}:{2} (выключено). Группа: {3}.", "TCP+UDP {0} → {1}:{2} (oʻchirilgan). Guruh: {3}."],
    "TCP+UDP {0} → {1}:{2}. iptables is updated right away. Group: default.": ["TCP+UDP {0} → {1}:{2}. iptables обновляется сразу. Группа: по умолчанию.", "TCP+UDP {0} → {1}:{2}. iptables darhol yangilanadi. Guruh: standart."],
    "TCP+UDP {0} → {1}:{2}. iptables is updated right away. Group: {3}.": ["TCP+UDP {0} → {1}:{2}. iptables обновляется сразу. Группа: {3}.", "TCP+UDP {0} → {1}:{2}. iptables darhol yangilanadi. Guruh: {3}."],
    "TLS": ["TLS", "TLS"],
    "TSIG key name": ["Имя ключа TSIG", "TSIG kaliti nomi"],
    "TSIG secret": ["Секрет TSIG", "TSIG maxfiy kaliti"],
    "Target": ["Цель", "Maqsad"],
    "Telegram bot token": ["Токен Telegram-бота", "Telegram bot tokeni"],
    "Telegram bot token looks wrong (format 123456:ABC...)": ["Токен Telegram-бота выглядит неверно (формат 123456:ABC...)", "Telegram bot tokeni notoʻgʻri koʻrinadi (format 123456:ABC...)"],
    "Telegram chat id": ["ID чата Telegram", "Telegram chat ID"],
    "Test": ["Проверить", "Tekshirish"],
    "Test alert sent - check your e-mail / chat (and the Debug log if nothing arrives)": ["Тестовое оповещение отправлено - проверьте e-mail / чат (и журнал на вкладке «Отладка», если ничего не пришло)", "Test ogohlantirishi yuborildi - e-mail / chatni tekshiring (hech narsa kelmasa, Diagnostika jurnalini ham)"],
    "Test: {0}  ({1}/{2} → {3}:{4})": ["Проверка: {0}  ({1}/{2} → {3}:{4})", "Tekshiruv: {0}  ({1}/{2} → {3}:{4})"],
    "Test: {0} → {1}:{2}": ["Проверка: {0} → {1}:{2}", "Tekshiruv: {0} → {1}:{2}"],
    "Tests run on the Proxmox host itself. They show whether the host and guest side work, not whether your router, ISP or DNS sends outside traffic here. Watch the port hit counters for that.": ["Проверки выполняются на самом хосте Proxmox. Они показывают, работает ли сторона хоста и гостевой системы, но не то, направляют ли ваш роутер, провайдер или DNS внешний трафик сюда. Для этого следите за счётчиками обращений к портам.", "Tekshiruvlar Proxmox xostining oʻzida bajariladi. Ular xost va mehmon tizim tomoni ishlashini koʻrsatadi, lekin routeringiz, provayderingiz yoki DNS tashqi trafikni bu yerga yuborayotganini emas. Buning uchun port murojaatlari hisoblagichlarini kuzating."],
    "The Proxmox firewall is enabled too - pve-gateway's rules run first.": ["Файрвол Proxmox тоже включён - правила pve-gateway выполняются первыми.", "Proxmox fayrvoli ham yoqilgan - pve-gateway qoidalari birinchi bajariladi."],
    "The change is applied right away.": ["Изменение применяется сразу.", "Oʻzgarish darhol qoʻllanadi."],
    "The guest always gets this address from DHCP. A running guest picks it up when it renews its lease (or after a restart).": ["Гостевая система всегда получает этот адрес по DHCP. Работающая гостевая система получит его при продлении аренды (или после перезапуска).", "Mehmon tizim bu manzilni har doim DHCP orqali oladi. Ishlab turgan mehmon tizim uni ijara yangilanganda (yoki qayta ishga tushirilgandan keyin) oladi."],
    "The new firewall is active.": ["Новый файрвол активен.", "Yangi fayrvol faol."],
    "The tunnel is updated in place.": ["Туннель обновляется на месте.", "Tunnel joyida yangilanadi."],
    "The update did not finish within 3 minutes - on the host run: journalctl -u pve-gateway-update": ["Обновление не завершилось за 3 минуты - выполните на хосте: journalctl -u pve-gateway-update", "Yangilanish 3 daqiqada tugamadi - xostda bajaring: journalctl -u pve-gateway-update"],
    "They take effect now. Confirm within 60 s that you can still reach this page, or the previous firewall comes back.": ["Они уже действуют. Подтвердите в течение 60 с, что эта страница всё ещё доступна, иначе вернётся прежний файрвол.", "Ular hozir kuchga kirdi. 60 soniya ichida bu sahifa hali ochilishini tasdiqlang, aks holda oldingi fayrvol qaytariladi."],
    "This backup has no secrets: DNS credentials and WireGuard keys already on this host are kept, missing ones must be entered again.": ["В этой копии нет секретов: учётные данные DNS и ключи WireGuard, уже имеющиеся на этом хосте, сохраняются, недостающие нужно ввести заново.", "Bu nusxada maxfiy maʼlumotlar yoʻq: ushbu xostda bor DNS kirish maʼlumotlari va WireGuard kalitlari saqlanadi, yetishmaganlarini qayta kiritish kerak."],
    "This host is behind NAT ({0} is private): forward the ports on your router to {1} and point DNS at the router's public IP.": ["Этот хост находится за NAT ({0} - частный адрес): пробросьте порты на роутере на {1} и направьте DNS на публичный IP роутера.", "Bu xost NAT ortida ({0} xususiy manzil): routeringizda portlarni {1} ga yoʻnaltiring va DNS ni routerning ochiq IP siga yoʻnaltiring."],
    "This host is behind NAT ({0} is private): forward the ports on your router to {1}.": ["Этот хост находится за NAT ({0} - частный адрес): пробросьте порты на роутере на {1}.", "Bu xost NAT ortida ({0} xususiy manzil): routeringizda portlarni {1} ga yoʻnaltiring."],
    "This host runs an older version. Zones and VNets work; DHCP ranges do not.": ["На этом хосте старая версия. Зоны и VNet работают, диапазоны DHCP - нет.", "Bu xostda eski versiya. Zonalar va VNet ishlaydi, DHCP diapazonlari ishlamaydi."],
    "This host runs {0}. Zones and VNets work; DHCP ranges do not.": ["На этом хосте {0}. Зоны и VNet работают, диапазоны DHCP - нет.", "Bu xostda {0}. Zonalar va VNet ishlaydi, DHCP diapazonlari ishlamaydi."],
    "Timeout (seconds)": ["Тайм-аут (секунды)", "Kutish vaqti (soniya)"],
    "Total banned": ["Всего заблокировано", "Jami bloklangan"],
    "Total failed": ["Всего неудачных", "Jami muvaffaqiyatsiz"],
    "Tracked connections to forwarded guests": ["Отслеживаемые соединения к гостевым системам с пробросом", "Yoʻnaltirilgan mehmon tizimlarga kuzatilayotgan ulanishlar"],
    "Traffic no rule matches": ["Трафик, не подпадающий ни под одно правило", "Hech qaysi qoidaga mos kelmagan trafik"],
    "Tunnel address (this host)": ["Адрес в туннеле (этот хост)", "Tunnel manzili (shu xost)"],
    "Two-factor code": ["Код двухфакторной аутентификации", "Ikki bosqichli autentifikatsiya kodi"],
    "Type": ["Тип", "Turi"],
    "UDP": ["UDP", "UDP"],
    "UDP can't be verified with a connect test - check the service on the guest": ["UDP нельзя проверить тестом подключения - проверьте службу на гостевой системе", "UDP ni ulanish testi bilan tekshirib boʻlmaydi - mehmon tizimdagi xizmatni tekshiring"],
    "UDP port": ["UDP-порт", "UDP port"],
    "UI open to all IPs": ["Интерфейс открыт для всех IP", "Interfeys barcha IP lar uchun ochiq"],
    "Unban": ["Разбанить", "Blokdan chiqarish"],
    "Unban all": ["Разбанить всех", "Barchasini blokdan chiqarish"],
    "Unban every banned IP?": ["Разбанить все заблокированные IP?", "Barcha bloklangan IP lar blokdan chiqarilsinmi?"],
    "Unban {0}?": ["Разбанить {0}?", "{0} blokdan chiqarilsinmi?"],
    "Ungroup": ["Разгруппировать", "Guruhdan chiqarish"],
    "Ungroup \"{0}\"?": ["Разгруппировать \"{0}\"?", "\"{0}\" guruhdan chiqarilsinmi?"],
    "Unlock": ["Открепить", "Qulfdan chiqarish"],
    "Unlock {0}?": ["Открепить {0}?", "{0} qulfdan chiqarilsinmi?"],
    "Unlocked": ["Откреплено", "Qulfdan chiqarilgan"],
    "Update": ["Обновить", "Yangilash"],
    "Update settings": ["Настройки обновлений", "Yangilanish sozlamalari"],
    "Update to v{0}": ["Обновить до v{0}", "v{0} ga yangilash"],
    "Updates": ["Обновления", "Yangilanishlar"],
    "Upload backup…": ["Загрузить копию…", "Nusxani yuklash…"],
    "Uploaded as {0}": ["Загружена как {0}", "{0} sifatida yuklandi"],
    "Uploading {0}…": ["Загрузка {0}…", "{0} yuklanmoqda…"],
    "Upstream": ["Бэкенд (upstream)", "Upstream (backend)"],
    "Upstream IP": ["IP бэкенда", "Upstream IP"],
    "Upstream port": ["Порт бэкенда", "Upstream porti"],
    "Upstream uses HTTPS (self-signed certificates are accepted)": ["Бэкенд использует HTTPS (самоподписанные сертификаты допускаются)", "Upstream HTTPS dan foydalanadi (oʻz-oʻzidan imzolangan sertifikatlar qabul qilinadi)"],
    "Uptime": ["Время работы", "Ishlash vaqti"],
    "Used by": ["Используется в", "Foydalanadi"],
    "User": ["Пользователь", "Foydalanuvchi"],
    "Uses Proxmox SDN (Datacenter > SDN), so everything also shows up in the Proxmox UI. A VNet is a bridge: set a guest's network device to it (Hardware > Network Device > Bridge). With DHCP on, guests get an address from the subnet's range and Proxmox records it in the IPAM. With SNAT on, they reach the internet through this host, and you forward ports to them on the Ports tab. DNS names need a DNS plugin (PowerDNS), set up in the Proxmox UI under Datacenter > SDN > Options.": ["Использует Proxmox SDN (Datacenter > SDN), поэтому всё отображается и в интерфейсе Proxmox. VNet - это мост: назначьте его сетевому устройству гостевой системы (Hardware > Network Device > Bridge). При включённом DHCP гостевые системы получают адрес из диапазона подсети, а Proxmox записывает его в IPAM. При включённом SNAT они выходят в интернет через этот хост, а порты к ним пробрасываются на вкладке «Порты». Для DNS-имён нужен DNS-плагин (PowerDNS), который настраивается в интерфейсе Proxmox в Datacenter > SDN > Options.", "Proxmox SDN (Datacenter > SDN) dan foydalanadi, shuning uchun hammasi Proxmox interfeysida ham koʻrinadi. VNet - bu koʻprik: uni mehmon tizimning tarmoq qurilmasiga belgilang (Hardware > Network Device > Bridge). DHCP yoqilganda mehmon tizimlar quyi tarmoq diapazonidan manzil oladi va Proxmox uni IPAM ga yozadi. SNAT yoqilganda ular internetga shu xost orqali chiqadi, portlarni esa ularga Portlar boʻlimida yoʻnaltirasiz. DNS nomlari uchun DNS plagini (PowerDNS) kerak, u Proxmox interfeysida Datacenter > SDN > Options boʻlimida sozlanadi."],
    "Uses the wildcard certificate *.{0}.": ["Используется wildcard-сертификат *.{0}.", "*.{0} wildcard sertifikatidan foydalaniladi."],
    "VM / CT ID": ["ID ВМ / CT", "VM / CT ID"],
    "VM ID must be a number": ["ID ВМ должен быть числом", "VM ID son boʻlishi kerak"],
    "VM is stopped": ["ВМ остановлена", "VM toʻxtatilgan"],
    "VNet": ["VNet", "VNet"],
    "VNet / subnet": ["VNet / подсеть", "VNet / quyi tarmoq"],
    "VNet name: 2-8 lowercase letters/digits, starting with a letter (it becomes the bridge name)": ["Имя VNet: 2-8 строчных букв/цифр, начиная с буквы (оно становится именем моста)", "VNet nomi: 2-8 ta kichik harf/raqam, harf bilan boshlanadi (u koʻprik nomiga aylanadi)"],
    "VNet not found": ["VNet не найден", "VNet topilmadi"],
    "VNet {0} already exists": ["VNet {0} уже существует", "VNet {0} allaqachon mavjud"],
    "VPN": ["VPN", "VPN"],
    "VPN address": ["VPN-адрес", "VPN manzili"],
    "Verbose logging (every iptables command + request)": ["Подробный журнал (каждая команда iptables + запрос)", "Batafsil jurnal (har bir iptables buyrugʻi + soʻrov)"],
    "Verify the TLS certificate (and warn before it expires)": ["Проверять TLS-сертификат (и предупреждать до истечения срока)", "TLS sertifikatini tekshirish (va muddati tugashidan oldin ogohlantirish)"],
    "Version": ["Версия", "Versiya"],
    "Warn when a certificate expires within (days)": ["Предупреждать, если сертификат истекает в течение (дней)", "Sertifikat muddati quyidagi ichida tugasa ogohlantirish (kun)"],
    "Web UI access": ["Доступ к веб-интерфейсу", "Veb-interfeysga kirish"],
    "Web UI access and login": ["Доступ к веб-интерфейсу и вход", "Veb interfeysga kirish va login"],
    "Web server (HTTP/HTTPS)": ["Веб-сервер (HTTP/HTTPS)", "Veb-server (HTTP/HTTPS)"],
    "Webhook URL": ["URL вебхука", "Webhook URL"],
    "Wildcard": ["Wildcard", "Wildcard"],
    "Wildcard certificate (DNS)": ["Wildcard-сертификат (DNS)", "Wildcard sertifikat (DNS)"],
    "Wildcard certificates": ["Wildcard-сертификаты", "Wildcard sertifikatlar"],
    "WireGuard VPN": ["WireGuard VPN", "WireGuard VPN"],
    "WireGuard gives you secure access to this host and its guests from anywhere.": ["WireGuard даёт безопасный доступ к этому хосту и его гостевым системам откуда угодно.", "WireGuard istalgan joydan shu xost va uning mehmon tizimlariga xavfsiz kirish imkonini beradi."],
    "WireGuard {0}": ["WireGuard {0}", "WireGuard {0}"],
    "WireGuard {0}: {1}": ["WireGuard {0}: {1}", "WireGuard {0}: {1}"],
    "Without secrets: after a restore, enter DNS credentials again; WireGuard tunnels need their keys from this host.": ["Без секретов: после восстановления введите учётные данные DNS заново; туннелям WireGuard нужны их ключи с этого хоста.", "Maxfiy maʼlumotlarsiz: tiklashdan keyin DNS kirish maʼlumotlarini qayta kiriting; WireGuard tunnellariga ushbu xostdagi kalitlari kerak."],
    "Writes": ["Записи", "Yozuvlar"],
    "Your IP:": ["Ваш IP:", "Sizning IP:"],
    "Zabbix agent": ["Агент Zabbix", "Zabbix agenti"],
    "Zone": ["Зона", "Zona"],
    "Zone ID": ["ID зоны", "Zona ID"],
    "Zone {0}": ["Зона {0}", "Zona {0}"],
    "a host service listens here, but incoming traffic now goes to {0} (rule '{1}')": ["здесь слушает служба хоста, но входящий трафик теперь идёт на {0} (правило '{1}')", "bu yerda xost xizmati tinglaydi, lekin kiruvchi trafik endi {0} ga boradi ('{1}' qoidasi)"],
    "a new pve-gateway version is available - update in Settings": ["доступна новая версия pve-gateway - обновите в настройках", "pve-gateway ning yangi versiyasi mavjud - Sozlamalarda yangilang"],
    "a rule from another tool would forward it to {0}, but pve-gateway's rule runs first and keeps it for nginx here; remove the old rule when you can: iptables -t nat -D {1}": ["правило другого инструмента пробросило бы его на {0}, но правило pve-gateway выполняется первым и оставляет его для nginx здесь; удалите старое правило, когда сможете: iptables -t nat -D {1}", "boshqa vosita qoidasi uni {0} ga yoʻnaltirgan boʻlardi, lekin pve-gateway qoidasi birinchi bajariladi va uni shu yerdagi nginx uchun saqlaydi; imkon boʻlganda eski qoidani oʻchiring: iptables -t nat -D {1}"],
    "a tunnel named {0} already exists": ["туннель с именем {0} уже существует", "{0} nomli tunnel allaqachon mavjud"],
    "a wildcard for {0} already exists": ["wildcard для {0} уже существует", "{0} uchun wildcard allaqachon mavjud"],
    "a {0} rule for everyone on port {1} would lock you out - give a source network": ["правило {0} для всех на порту {1} заблокирует вам доступ - укажите сеть источника", "{1} portda hamma uchun {0} qoidasi sizni bloklab qoʻyadi - manba tarmogʻini koʻrsating"],
    "action must be ACCEPT, DROP or REJECT": ["action должно быть ACCEPT, DROP или REJECT", "action ACCEPT, DROP yoki REJECT boʻlishi kerak"],
    "active": ["активно", "faol"],
    "add 'source /etc/network/interfaces.d/*' at the end, then Apply on the Network tab": ["добавьте 'source /etc/network/interfaces.d/*' в конец, затем нажмите «Применить» на вкладке «Сеть»", "oxiriga 'source /etc/network/interfaces.d/*' qoʻshing, soʻng Tarmoq boʻlimida Qoʻllash tugmasini bosing"],
    "add a {0} to this group": ["добавить {0} в эту группу", "bu guruhga {0} qoʻshish"],
    "added WireGuard peer {0} to {1}": ["добавлен узел WireGuard {0} в {1}", "WireGuard tuguni {0} {1} ga qoʻshildi"],
    "added subnet {0} to VNet {1}": ["добавлена подсеть {0} в VNet {1}", "{0} quyi tarmogʻi VNet {1} ga qoʻshildi"],
    "address must be an IP in {0}": ["адрес должен быть IP из {0}", "manzil {0} dagi IP boʻlishi kerak"],
    "addresses Proxmox has handed out or reserved": ["адреса, выданные или зарезервированные Proxmox", "Proxmox bergan yoki rezerv qilgan manzillar"],
    "admin access - restrict who can reach it": ["доступ администратора - ограничьте, кто может к нему подключаться", "administrator kirishi - unga kim ulana olishini cheklang"],
    "alias {0}": ["псевдоним {0}", "taxallus {0}"],
    "all applied": ["всё применено", "hammasi qoʻllandi"],
    "all interfaces": ["все интерфейсы", "barcha interfeyslar"],
    "allow (only DROP/REJECT rules block)": ["разрешать (блокируют только правила DROP/REJECT)", "ruxsat berish (faqat DROP/REJECT qoidalari bloklaydi)"],
    "also defined in {0}": ["также определён в {0}", "{0} da ham belgilangan"],
    "also defined in {0} - nginx uses whichever it loads first; remove the name there": ["также определён в {0} - nginx использует тот, что загрузит первым; удалите имя оттуда", "{0} da ham belgilangan - nginx qaysi birini birinchi yuklasa, shundan foydalanadi; nomni u yerdan oʻchiring"],
    "an iptables rule drops/rejects port {0} for everyone: {1}": ["правило iptables отбрасывает/отклоняет порт {0} для всех: {1}", "iptables qoidasi {0} portni hamma uchun tashlaydi/rad etadi: {1}"],
    "an iptables rule outside pve-gateway forwards it to {0}, so requests never reach nginx on this host ({1}) - remove it: iptables -t nat -D {2}": ["правило iptables вне pve-gateway пробрасывает его на {0}, поэтому запросы не доходят до nginx на этом хосте ({1}) - удалите его: iptables -t nat -D {2}", "pve-gateway dan tashqari iptables qoidasi uni {0} ga yoʻnaltiradi, shuning uchun soʻrovlar shu xostdagi nginx ga yetib bormaydi ({1}) - uni oʻchiring: iptables -t nat -D {2}"],
    "an older version": ["более старая версия", "eskiroq versiya"],
    "an update is already running": ["обновление уже выполняется", "yangilanish allaqachon bajarilmoqda"],
    "and a certificate is requested if needed.": ["и при необходимости запрашивается сертификат.", "va kerak boʻlsa sertifikat soʻraladi."],
    "and point DNS at the router's public IP.": ["и направьте DNS на публичный IP роутера.", "va DNS ni routerning ommaviy IP manziliga yoʻnaltiring."],
    "and restored automatically when the service starts.": ["и автоматически восстанавливаются при запуске службы.", "va xizmat ishga tushganda avtomatik tiklanadi."],
    "another address": ["другой адрес", "boshqa manzil"],
    "another login is being checked - try again in a moment": ["другой вход сейчас проверяется - повторите попытку чуть позже", "boshqa kirish tekshirilmoqda - birozdan soʻng qayta urinib koʻring"],
    "another nginx site binds this address explicitly - pve-gateway's domains listen there too, so nginx still picks them by name": ["другой сайт nginx явно привязан к этому адресу - домены pve-gateway тоже слушают его, поэтому nginx всё равно выбирает их по имени", "boshqa nginx sayti bu manzilga aniq bogʻlangan - pve-gateway domenlari ham shu yerda tinglaydi, shuning uchun nginx ularni baribir nom boʻyicha tanlaydi"],
    "any": ["любой", "istalgan"],
    "any (or 203.0.113.0/24)": ["любой (или 203.0.113.0/24)", "istalgan (yoki 203.0.113.0/24)"],
    "anyone": ["все", "hamma"],
    "anyone (or 203.0.113.0/24 …)": ["все (или 203.0.113.0/24 …)", "hamma (yoki 203.0.113.0/24 …)"],
    "anyone (or 203.0.113.0/24)": ["все (или 203.0.113.0/24)", "hamma (yoki 203.0.113.0/24)"],
    "anyone can reach this login page - restrict it in Settings": ["эта страница входа доступна всем - ограничьте доступ в настройках", "bu kirish sahifasiga hamma kira oladi - Sozlamalarda cheklang"],
    "applying SDN configuration ...": ["применение конфигурации SDN ...", "SDN konfiguratsiyasi qoʻllanmoqda ..."],
    "apt install": ["apt install", "apt install"],
    "apt install certbot": ["apt install certbot", "apt install certbot"],
    "apt install nginx": ["apt install nginx", "apt install nginx"],
    "apt install {0}": ["apt install {0}", "apt install {0}"],
    "apt repositories": ["репозитории apt", "apt repozitoriylari"],
    "apt-get install failed: {0}": ["ошибка apt-get install: {0}", "apt-get install bajarilmadi: {0}"],
    "apt-get install failed: {0} - if apt reports 401 from enterprise.proxmox.com, run: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos": ["ошибка apt-get install: {0} - если apt сообщает 401 от enterprise.proxmox.com, выполните: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos", "apt-get install bajarilmadi: {0} - agar apt enterprise.proxmox.com dan 401 xatosini qaytarsa, bajaring: curl -fsSL {1}/master/install.sh | sh -s -- fix-repos"],
    "as the domain's HTTPS option.": ["в качестве HTTPS-опции домена.", "domenning HTTPS parametri sifatida."],
    "at most 15 ports/ranges per rule": ["не более 15 портов/диапазонов в правиле", "har bir qoidada koʻpi bilan 15 ta port/diapazon"],
    "at most 200 checks": ["не более 200 проверок", "koʻpi bilan 200 ta tekshiruv"],
    "at most {0} ports per scan": ["максимум портов за сканирование: {0}", "bir skanerlashda koʻpi bilan {0} ta port"],
    "automatic updates": ["автоматические обновления", "avtomatik yangilanishlar"],
    "backend must be custom or pve": ["backend должен быть custom или pve", "backend custom yoki pve boʻlishi kerak"],
    "backup is missing manifest.json or config.json": ["в копии нет manifest.json или config.json", "nusxada manifest.json yoki config.json yoʻq"],
    "backup too large (max {0} MB)": ["копия слишком большая (макс. {0} МБ)", "nusxa juda katta (maks. {0} MB)"],
    "backup too large when unpacked": ["копия слишком большая после распаковки", "ochilganda nusxa juda katta"],
    "backups": ["резервные копии", "zaxira nusxalar"],
    "bc:24:11:12:34:56": ["bc:24:11:12:34:56", "bc:24:11:12:34:56"],
    "before restore": ["перед восстановлением", "tiklashdan oldin"],
    "both": ["оба", "ikkalasi"],
    "bots probing nginx for missing pages (Let's Encrypt challenges are never counted)": ["боты, ищущие в nginx несуществующие страницы (проверки Let's Encrypt никогда не учитываются)", "nginx da mavjud boʻlmagan sahifalarni qidiruvchi botlar (Let's Encrypt tekshiruvlari hech qachon hisoblanmaydi)"],
    "bridge has no address - Apply on the Network tab, or run: ifreload -a": ["у моста нет адреса - нажмите «Применить» на вкладке «Сеть» или выполните: ifreload -a", "koʻprikda manzil yoʻq - Tarmoq yorligʻida Qoʻllash tugmasini bosing yoki bajaring: ifreload -a"],
    "bridge up, gateway {0}": ["мост работает, шлюз {0}", "koʻprik ishlayapti, shlyuz {0}"],
    "but this host has no public IPv6": ["но у этого хоста нет публичного IPv6", "lekin bu xostda ommaviy IPv6 yoʻq"],
    "but this host's IPv6 is": ["но IPv6 этого хоста —", "lekin bu xostning IPv6 manzili"],
    "but this host's IPv6 is {0}": ["но IPv6 этого хоста — {0}", "lekin bu xostning IPv6 manzili {0}"],
    "cannot create Proxmox firewall rule ({0}): {1}": ["не удалось создать правило файрвола Proxmox ({0}): {1}", "Proxmox fayrvol qoidasini yaratib boʻlmadi ({0}): {1}"],
    "cannot delete Proxmox firewall rule {0}: {1}": ["не удалось удалить правило файрвола Proxmox {0}: {1}", "Proxmox fayrvol qoidasi {0} ni oʻchirib boʻlmadi: {1}"],
    "cannot derive the WireGuard public key": ["не удалось получить публичный ключ WireGuard", "WireGuard ochiq kalitini olib boʻlmadi"],
    "cannot enable ip_forward: {0}": ["не удалось включить ip_forward: {0}", "ip_forward ni yoqib boʻlmadi: {0}"],
    "cannot generate a WireGuard key (is wireguard-tools installed?)": ["не удалось сгенерировать ключ WireGuard (установлен ли wireguard-tools?)", "WireGuard kalitini yaratib boʻlmadi (wireguard-tools oʻrnatilganmi?)"],
    "cannot hook INPUT: {0}": ["не удалось подключиться к INPUT: {0}", "INPUT ga ulab boʻlmadi: {0}"],
    "cannot hook {0}/{1}: {2}": ["не удалось подключить {0}/{1}: {2}", "{0}/{1} ni ulab boʻlmadi: {2}"],
    "cannot reach GitHub: {0}": ["нет связи с GitHub: {0}", "GitHub bilan bogʻlanib boʻlmadi: {0}"],
    "cannot read the Proxmox firewall rules: {0}": ["не удалось прочитать правила файрвола Proxmox: {0}", "Proxmox fayrvol qoidalarini oʻqib boʻlmadi: {0}"],
    "cannot set Proxmox firewall options: {0}": ["не удалось задать параметры файрвола Proxmox: {0}", "Proxmox fayrvol parametrlarini oʻrnatib boʻlmadi: {0}"],
    "cannot write the challenge file in {0}: {1}": ["не удалось записать файл проверки в {0}: {1}", "{0} ichiga tekshiruv faylini yozib boʻlmadi: {1}"],
    "cannot write {0}: {1}": ["не удалось записать {0}: {1}", "{0} ni yozib boʻlmadi: {1}"],
    "cert error": ["ошибка сертификата", "sertifikat xatosi"],
    "certbot certificates": ["certbot certificates", "certbot certificates"],
    "certbot installed": ["certbot установлен", "certbot oʻrnatilgan"],
    "certbot is not installed - run: apt install certbot": ["certbot не установлен - выполните: apt install certbot", "certbot oʻrnatilmagan - bajaring: apt install certbot"],
    "certbot plugin {0} is missing - run: apt install {1}": ["отсутствует плагин certbot {0} - выполните: apt install {1}", "certbot plagini {0} yoʻq - bajaring: apt install {1}"],
    "certificate": ["сертификат", "sertifikat"],
    "certificate expires in {0} days": ["сертификат истекает через {0} дн.", "sertifikat muddati {0} kundan soʻng tugaydi"],
    "certificate expires in {0} days (auto-renewed)": ["сертификат истекает через {0} дн. (продлевается автоматически)", "sertifikat muddati {0} kundan soʻng tugaydi (avtomatik yangilanadi)"],
    "certificate installed": ["сертификат установлен", "sertifikat oʻrnatildi"],
    "certificate is valid, not due for renewal yet": ["сертификат действителен, продлевать пока рано", "sertifikat amal qiladi, yangilash muddati hali kelmagan"],
    "certificate {0}": ["сертификат {0}", "sertifikat {0}"],
    "certificates": ["сертификаты", "sertifikatlar"],
    "certificates already on this host were kept: {0}": ["сертификаты, уже имеющиеся на этом хосте, сохранены: {0}", "ushbu xostda bor sertifikatlar saqlab qolindi: {0}"],
    "challenge file served for {0} via {1}:80": ["файл проверки отдаётся для {0} через {1}:80", "tekshiruv fayli {0} uchun {1}:80 orqali berilmoqda"],
    "changed": ["изменено", "oʻzgartirildi"],
    "changed SDN VNet {0}": ["изменена SDN VNet {0}", "SDN VNet {0} oʻzgartirildi"],
    "changed SDN zone {0}": ["изменена зона SDN {0}", "SDN zonasi {0} oʻzgartirildi"],
    "changed WireGuard peer {0}": ["изменён узел WireGuard {0}", "WireGuard tuguni {0} oʻzgartirildi"],
    "changed WireGuard tunnel {0}": ["изменён туннель WireGuard {0}", "WireGuard tunneli {0} oʻzgartirildi"],
    "changed subnet {0}": ["изменена подсеть {0}", "quyi tarmoq {0} oʻzgartirildi"],
    "changes on GitHub": ["изменения на GitHub", "GitHub dagi oʻzgarishlar"],
    "check crashed: {0}": ["сбой проверки: {0}", "tekshiruv ishdan chiqdi: {0}"],
    "check must be an object": ["проверка должна быть объектом", "tekshiruv obyekt boʻlishi kerak"],
    "check not found": ["проверка не найдена", "tekshiruv topilmadi"],
    "choose what to restore": ["выберите, что восстановить", "nimani tiklashni tanlang"],
    "cloud.example.com": ["cloud.example.com", "cloud.example.com"],
    "comment: max 50 chars, letters/digits/space and _.:/@+(),- only": ["комментарий: до 50 символов, только буквы/цифры/пробел и _.:/@+(),-", "izoh: koʻpi bilan 50 belgi, faqat harflar/raqamlar/boʻsh joy va _.:/@+(),-"],
    "connected": ["подключено", "ulandi"],
    "connected in {0}ms": ["подключено за {0} мс", "{0} ms da ulandi"],
    "connected in {0}ms - service is listening": ["подключено за {0} мс - служба слушает", "{0} ms da ulandi - xizmat tinglayapti"],
    "connection refused - guest is up but nothing listens on port {0} (or its firewall rejects)": ["соединение отклонено - гость работает, но на порту {0} ничего не слушает (или его файрвол отклоняет)", "ulanish rad etildi - mehmon ishlayapti, lekin {0}-portda hech narsa tinglamayapti (yoki uning fayrvoli rad etmoqda)"],
    "container uses DHCP and is not running": ["контейнер использует DHCP и не запущен", "konteyner DHCP dan foydalanadi va ishga tushirilmagan"],
    "copy": ["копировать", "nusxalash"],
    "could not start the update: {0}": ["не удалось запустить обновление: {0}", "yangilanishni boshlab boʻlmadi: {0}"],
    "covers {0}{1}": ["покрывает {0}{1}", "{0}{1} ni qamraydi"],
    "created SDN VNet {0}": ["создана SDN VNet {0}", "SDN VNet {0} yaratildi"],
    "created SDN zone {0}": ["создана зона SDN {0}", "SDN zonasi {0} yaratildi"],
    "created WireGuard tunnel {0}": ["создан туннель WireGuard {0}", "WireGuard tunneli {0} yaratildi"],
    "credentials *.{0}": ["учётные данные *.{0}", "kirish maʼlumotlari *.{0}"],
    "custom…": ["своё…", "boshqa…"],
    "daily": ["ежедневная", "kunlik"],
    "daily automatic backups": ["ежедневные автоматические копии", "kunlik avtomatik nusxalar"],
    "default": ["по умолчанию", "standart"],
    "default-src 'self'; frame-ancestors 'none'": ["default-src 'self'; frame-ancestors 'none'", "default-src 'self'; frame-ancestors 'none'"],
    "default: {0} (with --mock: ./.dev)": ["по умолчанию: {0} (с --mock: ./.dev)", "standart: {0} (--mock bilan: ./.dev)"],
    "delete the subnets of {0} first": ["сначала удалите подсети {0}", "avval {0} ning quyi tarmoqlarini oʻchiring"],
    "deleted": ["удалено", "oʻchirildi"],
    "deleted SDN VNet {0}": ["удалена SDN VNet {0}", "SDN VNet {0} oʻchirildi"],
    "deleted SDN zone {0}": ["удалена зона SDN {0}", "SDN zonasi {0} oʻchirildi"],
    "deleted WireGuard tunnel {0}": ["удалён туннель WireGuard {0}", "WireGuard tunneli {0} oʻchirildi"],
    "deleted subnet {0}": ["удалена подсеть {0}", "quyi tarmoq {0} oʻchirildi"],
    "description: up to 40 chars, letters/digits/space/_.:/@+- only": ["описание: до 40 символов, только буквы/цифры/пробел/_.:/@+-", "tavsif: koʻpi bilan 40 belgi, faqat harflar/raqamlar/boʻsh joy/_.:/@+-"],
    "destination IP is not usable": ["IP назначения нельзя использовать", "manzil IP si yaroqsiz"],
    "destination must be an IPv4 address": ["назначение должно быть адресом IPv4", "manzil IPv4 manzili boʻlishi kerak"],
    "destination port must be a single port (leave empty to keep the same ports)": ["порт назначения должен быть одним портом (оставьте пустым, чтобы сохранить те же порты)", "manzil porti bitta port boʻlishi kerak (xuddi shu portlarni saqlash uchun boʻsh qoldiring)"],
    "details.sec pre": ["details.sec pre", "details.sec pre"],
    "device": ["устройство", "qurilma"],
    "disabled": ["выключено", "oʻchirilgan"],
    "disabled, HTTP only, or no wildcard covers it": ["выключено, только HTTP, или его не покрывает ни один wildcard", "oʻchirilgan, faqat HTTP yoki uni hech bir wildcard qamramaydi"],
    "dnsmasq installed": ["dnsmasq установлен", "dnsmasq oʻrnatilgan"],
    "dnsmasq is not installed": ["dnsmasq не установлен", "dnsmasq oʻrnatilmagan"],
    "dnsmasq@{0} {1}": ["dnsmasq@{0} {1}", "dnsmasq@{0} {1}"],
    "documentation range": ["диапазон для документации", "hujjatlar uchun diapazon"],
    "does not resolve - create an A record pointing to {0}": ["не разрешается - создайте A-запись, указывающую на {0}", "aniqlanmaydi - {0} ga yoʻnaltirilgan A yozuvini yarating"],
    "domain enabled": ["домен включён", "domen yoqilgan"],
    "domain is disabled, HTTP only, or no wildcard covers it": ["домен выключен, работает только по HTTP или его не покрывает ни один wildcard", "domen oʻchirilgan, faqat HTTP yoki uni hech bir wildcard qamramaydi"],
    "domain must be an object": ["домен должен быть объектом", "domen obyekt boʻlishi kerak"],
    "domain not found": ["домен не найден", "domen topilmadi"],
    "domain {0}": ["домен {0}", "domen {0}"],
    "down": ["недоступен", "ishlamayapti"],
    "down - try: wg-quick up {0}; journalctl -u wg-quick@{1}": ["недоступен - попробуйте: wg-quick up {0}; journalctl -u wg-quick@{1}", "ishlamayapti - sinab koʻring: wg-quick up {0}; journalctl -u wg-quick@{1}"],
    "download failed: {0}": ["ошибка загрузки: {0}", "yuklab olish bajarilmadi: {0}"],
    "downloaded files look wrong - not installing": ["загруженные файлы выглядят неверно - установка отменена", "yuklab olingan fayllar notoʻgʻri koʻrinadi - oʻrnatilmaydi"],
    "downloaded pve-gateway.py does not compile ({0}) - not installing": ["загруженный pve-gateway.py не компилируется ({0}) - установка отменена", "yuklab olingan pve-gateway.py kompilyatsiya qilinmaydi ({0}) - oʻrnatilmaydi"],
    "drop (only allowed ports are open)": ["drop (открыты только разрешённые порты)", "drop (faqat ruxsat etilgan portlar ochiq)"],
    "dry-run mode": ["режим dry-run", "dry-run rejimi"],
    "e-mail failed ({0})": ["ошибка отправки e-mail ({0})", "e-mail yuborilmadi ({0})"],
    "e.g. 192.168.77.0/24 (optional)": ["например, 192.168.77.0/24 (необязательно)", "masalan, 192.168.77.0/24 (ixtiyoriy)"],
    "e.g. lab": ["например, lab", "masalan, lab"],
    "e.g. labnet": ["например, labnet", "masalan, labnet"],
    "e.g. laptop": ["например, ноутбук", "masalan, noutbuk"],
    "e.g. web server": ["например, веб-сервер", "masalan, veb-server"],
    "e.g. website": ["например, сайт", "masalan, veb-sayt"],
    "enabled": ["включено", "yoqilgan"],
    "endpoint must be host:port, e.g. office.example.com:51820": ["endpoint должен быть в формате host:port, например office.example.com:51820", "endpoint host:port koʻrinishida boʻlishi kerak, masalan office.example.com:51820"],
    "endpoint: this host's public hostname or IP that clients connect to": ["endpoint: публичное имя или IP этого хоста, к которому подключаются клиенты", "endpoint: mijozlar ulanadigan ushbu xostning ommaviy nomi yoki IP manzili"],
    "example.com": ["example.com", "example.com"],
    "example.com and *.example.com": ["example.com и *.example.com", "example.com va *.example.com"],
    "expected status: e.g. 200 or 200-399": ["ожидаемый статус: например, 200 или 200-399", "kutilgan holat: masalan, 200 yoki 200-399"],
    "expires in {0} days": ["истекает через {0} дн.", "muddati {0} kundan soʻng tugaydi"],
    "expiry notices (optional)": ["уведомления об истечении (необязательно)", "muddat tugashi haqida xabarnomalar (ixtiyoriy)"],
    "exposed {0}/{1}": ["открыт {0}/{1}", "{0}/{1} ochiq"],
    "external port {0} overlaps protected host port {1}": ["внешний порт {0} пересекается с защищённым портом хоста {1}", "tashqi port {0} himoyalangan xost porti {1} bilan kesishadi"],
    "fail": ["ошибка", "xato"],
    "fail2ban bans IPs that keep failing to log in (SSH, Proxmox, pve-gateway) or probe for files.": ["fail2ban блокирует IP, с которых постоянно не удаётся войти (SSH, Proxmox, pve-gateway) или которые ищут файлы.", "fail2ban doimiy ravishda kira olmayotgan (SSH, Proxmox, pve-gateway) yoki fayllarni qidirayotgan IP manzillarni bloklaydi."],
    "fail2ban installed": ["fail2ban установлен", "fail2ban oʻrnatilgan"],
    "fail2ban is not installed - click Install or run: apt install fail2ban": ["fail2ban не установлен - нажмите «Установить» или выполните: apt install fail2ban", "fail2ban oʻrnatilmagan - Oʻrnatish tugmasini bosing yoki bajaring: apt install fail2ban"],
    "fail2ban is reloaded with the new jails and limits.": ["fail2ban перезагружается с новыми jail и лимитами.", "fail2ban yangi jail va cheklovlar bilan qayta yuklanadi."],
    "fail2ban rejected the configuration (previous files restored): {0}": ["fail2ban отклонил конфигурацию (прежние файлы восстановлены): {0}", "fail2ban konfiguratsiyani rad etdi (oldingi fayllar tiklandi): {0}"],
    "fail2ban reload failed: {0}": ["ошибка перезагрузки fail2ban: {0}", "fail2ban ni qayta yuklab boʻlmadi: {0}"],
    "fail2ban {0}": ["fail2ban {0}", "fail2ban {0}"],
    "fail2ban-client: {0}": ["fail2ban-client: {0}", "fail2ban-client: {0}"],
    "failed": ["сбой", "muvaffaqiyatsiz"],
    "failing": ["сбои", "nosoz"],
    "filter by IP or jail": ["фильтр по IP или jail", "IP yoki jail boʻyicha filtr"],
    "filters; unticking removes it.": ["фильтры; если снять отметку, он удаляется.", "filtrlar; belgini olib tashlash uni oʻchiradi."],
    "findtime can't be -1": ["findtime не может быть -1", "findtime -1 boʻlishi mumkin emas"],
    "firewall is on; can't verify port {0} (security groups or unreadable config) - make sure HTTP/HTTPS are accepted": ["файрвол включён; не удаётся проверить порт {0} (security groups или нечитаемая конфигурация) - убедитесь, что HTTP/HTTPS разрешены", "fayrvol yoqilgan; {0}-portni tekshirib boʻlmaydi (security groups yoki oʻqib boʻlmaydigan konfiguratsiya) - HTTP/HTTPS ruxsat etilganiga ishonch hosil qiling"],
    "firewall not restored: {0}": ["файрвол не восстановлен: {0}", "fayrvol tiklanmadi: {0}"],
    "firewall port {0}": ["порт файрвола {0}", "fayrvol porti {0}"],
    "first address": ["первый адрес", "birinchi manzil"],
    "for a port range leave the destination port empty (ports are kept as-is)": ["для диапазона портов оставьте порт назначения пустым (порты сохраняются как есть)", "port diapazoni uchun manzil portini boʻsh qoldiring (portlar oʻzgarishsiz qoladi)"],
    "forwarded away": ["перенаправлено в другое место", "boshqa joyga yoʻnaltirilgan"],
    "forwarded ports vs pve-firewall": ["проброшенные порты и pve-firewall", "yoʻnaltirilgan portlar va pve-firewall"],
    "forwarded traffic is accepted before pve-firewall, so guest firewall rules don't filter it - limit access with each rule's Allowed source": ["проброшенный трафик принимается до pve-firewall, поэтому правила файрвола гостей его не фильтруют - ограничьте доступ полем «Разрешённый источник» в каждом правиле", "yoʻnaltirilgan trafik pve-firewall dan oldin qabul qilinadi, shuning uchun mehmon fayrvol qoidalari uni filtrlamaydi - kirishni har bir qoidaning Ruxsat etilgan manba maydoni bilan cheklang"],
    "gateway": ["шлюз", "shlyuz"],
    "give a jail and an IP address": ["укажите jail и IP-адрес", "jail va IP manzilni kiriting"],
    "give the port(s)": ["укажите порт(ы)", "port(lar)ni kiriting"],
    "give the port(s) for a {0} rule, e.g. 80,443 or 8000-8100": ["укажите порт(ы) для правила {0}, например 80,443 или 8000-8100", "{0} qoidasi uchun port(lar)ni kiriting, masalan 80,443 yoki 8000-8100"],
    "group {0} not found": ["группа {0} не найдена", "{0} guruhi topilmadi"],
    "group: up to 30 chars, letters/digits/space/_.:/@+- only": ["группа: до 30 символов, только буквы/цифры/пробел/_.:/@+-", "guruh: koʻpi bilan 30 belgi, faqat harflar/raqamlar/boʻsh joy/_.:/@+-"],
    "guest": ["гость", "mehmon"],
    "guest agent not responding - is qemu-guest-agent running inside the VM?": ["гостевой агент не отвечает - запущен ли qemu-guest-agent внутри ВМ?", "mehmon agenti javob bermayapti - VM ichida qemu-guest-agent ishlayaptimi?"],
    "guest is behind a gateway - Masquerade is on, so replies come back through this host": ["гость находится за шлюзом - Masquerade включён, поэтому ответы возвращаются через этот хост", "mehmon shlyuz ortida - Masquerade yoqilgan, shuning uchun javoblar shu xost orqali qaytadi"],
    "handled by nginx on this host → proxied to guests": ["обрабатывается nginx на этом хосте → проксируется на гостей", "bu xostdagi nginx tomonidan qayta ishlanadi → mehmonlarga proksilanadi"],
    "health checks": ["проверки", "tekshiruvlar"],
    "hook {0}/{1} -> {2}": ["подключение {0}/{1} -> {2}", "ulanish {0}/{1} -> {2}"],
    "host port {0}/{1}": ["порт хоста {0}/{1}", "xost porti {0}/{1}"],
    "http only": ["только http", "faqat http"],
    "https · {0}d": ["https · {0} д", "https · {0} kun"],
    "icmp -m icmp --icmp-type echo-request": ["icmp -m icmp --icmp-type echo-request", "icmp -m icmp --icmp-type echo-request"],
    "ignoreregex = .*/\\.well-known/acme-challenge/.*": ["ignoreregex = .*/\\.well-known/acme-challenge/.*", "ignoreregex = .*/\\.well-known/acme-challenge/.*"],
    "in nginx config": ["в конфигурации nginx", "nginx konfiguratsiyasida"],
    "inactive": ["неактивно", "faol emas"],
    "info": ["инфо", "maʼlumot"],
    "install qemu-guest-agent in the VM and enable Options > QEMU Guest Agent (or type the IP)": ["установите qemu-guest-agent в ВМ и включите Options > QEMU Guest Agent (или введите IP)", "VM ga qemu-guest-agent oʻrnating va Options > QEMU Guest Agent ni yoqing (yoki IP ni kiriting)"],
    "installed": ["установлено", "oʻrnatilgan"],
    "installed but not running - systemctl start fail2ban": ["установлен, но не запущен - systemctl start fail2ban", "oʻrnatilgan, lekin ishlamayapti - systemctl start fail2ban"],
    "installed, not running": ["установлен, не запущен", "oʻrnatilgan, ishlamayapti"],
    "installing dnsmasq ...": ["установка dnsmasq ...", "dnsmasq oʻrnatilmoqda ..."],
    "installing fail2ban ...": ["установка fail2ban ...", "fail2ban oʻrnatilmoqda ..."],
    "installing wireguard-tools ...": ["установка wireguard-tools ...", "wireguard-tools oʻrnatilmoqda ..."],
    "interface name: lowercase letters/digits, e.g. wg0": ["имя интерфейса: строчные буквы/цифры, например wg0", "interfeys nomi: kichik harflar/raqamlar, masalan wg0"],
    "internal error": ["внутренняя ошибка", "ichki xato"],
    "interval and timeout must be numbers (seconds)": ["интервал и тайм-аут должны быть числами (секунды)", "interval va taymaut sonlar boʻlishi kerak (soniyalar)"],
    "interval: 30-86400 s, timeout: 1-30 s": ["интервал: 30-86400 с, тайм-аут: 1-30 с", "interval: 30-86400 s, taymaut: 1-30 s"],
    "invalid Content-Length": ["неверный Content-Length", "notoʻgʻri Content-Length"],
    "invalid IP address or network '{0}' (e.g. 203.0.113.7 or 10.20.0.0/24)": ["неверный IP-адрес или сеть '{0}' (например, 203.0.113.7 или 10.20.0.0/24)", "notoʻgʻri IP manzil yoki tarmoq '{0}' (masalan, 203.0.113.7 yoki 10.20.0.0/24)"],
    "invalid JSON": ["неверный JSON", "notoʻgʻri JSON"],
    "invalid Let's Encrypt email": ["неверный e-mail для Let's Encrypt", "Let's Encrypt uchun notoʻgʻri e-mail"],
    "invalid Proxmox user '{0}' (format: name@realm, e.g. admin@pve)": ["неверный пользователь Proxmox '{0}' (формат: name@realm, например admin@pve)", "notoʻgʻri Proxmox foydalanuvchisi '{0}' (format: name@realm, masalan admin@pve)"],
    "invalid alert e-mail address": ["неверный e-mail для оповещений", "ogohlantirishlar uchun notoʻgʻri e-mail"],
    "invalid alias '{0}'": ["неверный псевдоним '{0}'", "notoʻgʻri taxallus '{0}'"],
    "invalid credentials or user not allowed": ["неверные учётные данные или пользователю запрещён доступ", "kirish maʼlumotlari notoʻgʻri yoki foydalanuvchiga ruxsat berilmagan"],
    "invalid domain name '{0}' (e.g. cloud.example.com)": ["неверное доменное имя '{0}' (например, cloud.example.com)", "notoʻgʻri domen nomi '{0}' (masalan, cloud.example.com)"],
    "invalid hostname '{0}'": ["неверное имя хоста '{0}'", "notoʻgʻri xost nomi '{0}'"],
    "invalid id": ["неверный id", "notoʻgʻri id"],
    "invalid interface name": ["неверное имя интерфейса", "notoʻgʻri interfeys nomi"],
    "invalid port '{0}' (use 8080 or 8000-8010)": ["неверный порт '{0}' (используйте 8080 или 8000-8010)", "notoʻgʻri port '{0}' (8080 yoki 8000-8010 dan foydalaning)"],
    "invalid source '{0}' (IP or CIDR)": ["неверный источник '{0}' (IP или CIDR)", "notoʻgʻri manba '{0}' (IP yoki CIDR)"],
    "invalid zone '{0}' (e.g. example.com - the certificate covers it and *.example.com)": ["неверная зона '{0}' (например, example.com - сертификат покрывает её и *.example.com)", "notoʻgʻri zona '{0}' (masalan, example.com - sertifikat uni va *.example.com ni qamraydi)"],
    "invalid {0}": ["некорректно: {0}", "notoʻgʻri {0}"],
    "ip_forward off": ["ip_forward выключен", "ip_forward oʻchirilgan"],
    "ip_forward on": ["ip_forward включён", "ip_forward yoqilgan"],
    "iptables -t nat POSTROUTING": ["iptables -t nat POSTROUTING", "iptables -t nat POSTROUTING"],
    "iptables -t nat PREROUTING": ["iptables -t nat PREROUTING", "iptables -t nat PREROUTING"],
    "iptables FORWARD": ["iptables FORWARD", "iptables FORWARD"],
    "iptables available": ["iptables доступен", "iptables mavjud"],
    "iptables changes are only logged, nothing is changed": ["изменения iptables только записываются в журнал, ничего не меняется", "iptables oʻzgarishlari faqat jurnalga yoziladi, hech narsa oʻzgartirilmaydi"],
    "iptables commands are only printed": ["команды iptables только выводятся", "iptables buyruqlari faqat chiqariladi"],
    "iptables-restore failed:": ["ошибка iptables-restore:", "iptables-restore bajarilmadi:"],
    "iptables-restore failed: {0}": ["ошибка iptables-restore: {0}", "iptables-restore bajarilmadi: {0}"],
    "ipv6-icmp -m icmp6 --icmpv6-type echo-request": ["ipv6-icmp -m icmp6 --icmpv6-type echo-request", "ipv6-icmp -m icmp6 --icmpv6-type echo-request"],
    "just now": ["только что", "hozirgina"],
    "keepalive must be seconds": ["keepalive должен быть в секундах", "keepalive soniyalarda boʻlishi kerak"],
    "keepalive: 0-3600 seconds": ["keepalive: 0-3600 секунд", "keepalive: 0-3600 soniya"],
    "kernel rules match config": ["правила в ядре соответствуют конфигурации", "yadrodagi qoidalar konfiguratsiyaga mos"],
    "kind must be rules or domains": ["kind должен быть rules или domains", "kind rules yoki domains boʻlishi kerak"],
    "last apply": ["последнее применение", "oxirgi qoʻllash"],
    "last checks, oldest left": ["последние проверки, старые слева", "oxirgi tekshiruvlar, eskilari chapda"],
    "loaded in iptables": ["загружено в iptables", "iptables ga yuklangan"],
    "locked": ["закреплено", "qulflangan"],
    "locked - unlock to change": ["закреплено - открепите, чтобы изменить", "qulflangan - oʻzgartirish uchun qulfdan chiqaring"],
    "locked - unlock to request a certificate (automatic renewals still run)": ["закреплено - открепите, чтобы запросить сертификат (автоматическое продление продолжает работать)", "qulflangan - sertifikat soʻrash uchun qulfdan chiqaring (avtomatik yangilash ishlayveradi)"],
    "locked: {0} - unlock them first": ["закреплены: {0} - сначала открепите их", "qulflangan: {0} - avval ularni qulfdan chiqaring"],
    "log every iptables command and HTTP request": ["записывать в журнал каждую команду iptables и HTTP-запрос", "har bir iptables buyrugʻi va HTTP soʻrovini jurnalga yozish"],
    "log iptables changes instead of running them": ["записывать изменения iptables в журнал вместо выполнения", "iptables oʻzgarishlarini bajarish oʻrniga jurnalga yozish"],
    "login required": ["требуется вход", "kirish talab qilinadi"],
    "managed": ["управляется", "boshqariladi"],
    "manual": ["вручную", "qoʻlda"],
    "masquerade on": ["masquerade включён", "masquerade yoqilgan"],
    "max 20 aliases": ["не более 20 псевдонимов", "koʻpi bilan 20 ta taxallus"],
    "max upload size: number with optional k/m/g, 0 = unlimited (e.g. 100m)": ["макс. размер загрузки: число с необязательным k/m/g, 0 = без ограничений (например, 100m)", "maksimal yuklash hajmi: ixtiyoriy k/m/g bilan son, 0 = cheklovsiz (masalan, 100m)"],
    "maxretry must be a number": ["maxretry должен быть числом", "maxretry son boʻlishi kerak"],
    "maxretry: 1-100": ["maxretry: 1-100", "maxretry: 1-100"],
    "method not allowed": ["метод не разрешён", "metodga ruxsat yoʻq"],
    "missing - click Re-apply": ["отсутствует - нажмите «Применить заново»", "yoʻq - Qayta qoʻllash tugmasini bosing"],
    "missing X-PVEGW header": ["отсутствует заголовок X-PVEGW", "X-PVEGW sarlavhasi yoʻq"],
    "mock mode": ["режим mock", "mock rejimi"],
    "move down": ["переместить вниз", "pastga surish"],
    "move these {0}s to the default group": ["переместить их ({0}) в группу по умолчанию", "ularni ({0}) standart guruhga koʻchirish"],
    "move up": ["переместить вверх", "yuqoriga surish"],
    "must run as root (needs iptables); use --dry-run to preview or --mock to simulate": ["требуется запуск от root (нужен iptables); используйте --dry-run для предпросмотра или --mock для симуляции", "root sifatida ishga tushirish kerak (iptables kerak); oldindan koʻrish uchun --dry-run yoki simulyatsiya uchun --mock dan foydalaning"],
    "name conflict {0}": ["конфликт имён {0}", "nomlar toʻqnashuvi {0}"],
    "name: 1-40 chars, letters/digits/space/_.:/@+- only": ["имя: 1-40 символов, только буквы/цифры/пробел/_.:/@+-", "nom: 1-40 belgi, faqat harflar/raqamlar/boʻsh joy/_.:/@+-"],
    "name: max 40 chars, letters/digits/space/_.:/@+- only": ["имя: до 40 символов, только буквы/цифры/пробел/_.:/@+-", "nom: koʻpi bilan 40 belgi, faqat harflar/raqamlar/boʻsh joy/_.:/@+-"],
    "never": ["никогда", "hech qachon"],
    "new": ["новое", "yangi"],
    "new connections · bytes": ["новые соединения · байты", "yangi ulanishlar · baytlar"],
    "next free": ["следующий свободный", "keyingi boʻsh"],
    "nftables table {0} forwards it to {1}, so requests never reach nginx on this host: {2}": ["таблица nftables {0} перенаправляет его на {1}, поэтому запросы не доходят до nginx на этом хосте: {2}", "nftables jadvali {0} uni {1} ga yoʻnaltiradi, shuning uchun soʻrovlar bu xostdagi nginx ga yetib bormaydi: {2}"],
    "nginx -t": ["nginx -t", "nginx -t"],
    "nginx config": ["конфигурация nginx", "nginx konfiguratsiyasi"],
    "nginx config test failed (previous config restored):": ["проверка конфигурации nginx не пройдена (прежняя конфигурация восстановлена):", "nginx konfiguratsiyasi tekshiruvdan oʻtmadi (oldingi konfiguratsiya tiklandi):"],
    "nginx config test failed (previous config restored): {0}": ["проверка конфигурации nginx не пройдена (прежняя конфигурация восстановлена): {0}", "nginx konfiguratsiyasi tekshiruvdan oʻtmadi (oldingi konfiguratsiya tiklandi): {0}"],
    "nginx config {0}": ["конфигурация nginx {0}", "nginx konfiguratsiyasi {0}"],
    "nginx doesn't serve HTTPS for {0}: {1}": ["nginx не отдаёт HTTPS для {0}: {1}", "nginx {0} uchun HTTPS bermayapti: {1}"],
    "nginx installed": ["nginx установлен", "nginx oʻrnatilgan"],
    "nginx is not installed - run: apt install nginx": ["nginx не установлен - выполните: apt install nginx", "nginx oʻrnatilmagan - bajaring: apt install nginx"],
    "nginx is not installed - run: apt install nginx{0}": ["nginx не установлен - выполните: apt install nginx{0}", "nginx oʻrnatilmagan - bajaring: apt install nginx{0}"],
    "nginx last apply": ["последнее применение nginx", "nginx: oxirgi qoʻllash"],
    "nginx loads pve-gateway": ["nginx загружает pve-gateway", "nginx pve-gateway ni yuklaydi"],
    "nginx loads pve-gateway.conf": ["nginx загружает pve-gateway.conf", "nginx pve-gateway.conf ni yuklaydi"],
    "nginx on this host answers on ports 80/443 and proxies each domain to a guest (": ["nginx на этом хосте отвечает на портах 80/443 и проксирует каждый домен на гостя (", "bu xostdagi nginx 80/443 portlarida javob beradi va har bir domenni mehmonga proksilaydi ("],
    "nginx reload failed:": ["ошибка перезагрузки nginx:", "nginx ni qayta yuklab boʻlmadi:"],
    "nginx reload failed: {0}": ["ошибка перезагрузки nginx: {0}", "nginx ni qayta yuklab boʻlmadi: {0}"],
    "nginx running": ["nginx работает", "nginx ishlayapti"],
    "nginx stops serving it. Its certificate is kept.": ["nginx перестаёт его обслуживать. Сертификат сохраняется.", "nginx unga xizmat koʻrsatishni toʻxtatadi. Sertifikati saqlanadi."],
    "no": ["нет", "yoʻq"],
    "no - nginx.conf must include /etc/nginx/conf.d/*.conf": ["нет - nginx.conf должен включать /etc/nginx/conf.d/*.conf", "yoʻq - nginx.conf /etc/nginx/conf.d/*.conf ni oʻz ichiga olishi kerak"],
    "no DHCP": ["без DHCP", "DHCP yoʻq"],
    "no DNS credentials for *.{0} in the backup - enter them in its Edit dialog": ["в копии нет учётных данных DNS для *.{0} - введите их в его окне «Изменить»", "nusxada *.{0} uchun DNS kirish maʼlumotlari yoʻq - ularni uning Tahrirlash oynasida kiriting"],
    "no IPAM entry for {0} on {1}": ["нет записи IPAM для {0} в {1}", "{1} da {0} uchun IPAM yozuvi yoʻq"],
    "no VERSION found in {0}/pve-gateway.py": ["в {0}/pve-gateway.py не найден VERSION", "{0}/pve-gateway.py da VERSION topilmadi"],
    "no action taken": ["действий не выполнено", "hech qanday amal bajarilmadi"],
    "no backup yet - Settings > Backups > Create backup (daily backups start within a few minutes)": ["копий пока нет - Настройки > Резервные копии > Создать копию (ежедневные копии начнутся через несколько минут)", "hozircha nusxa yoʻq - Sozlamalar > Zaxira nusxalar > Nusxa yaratish (kunlik nusxalar bir necha daqiqada boshlanadi)"],
    "no certificate": ["нет сертификата", "sertifikat yoʻq"],
    "no certificate served": ["сертификат не отдаётся", "sertifikat berilmayapti"],
    "no certificate yet for {0} - click Cert on the Domains tab": ["пока нет сертификата для {0} - нажмите «Сертификат» на вкладке «Домены»", "{0} uchun hali sertifikat yoʻq - Domenlar boʻlimida Sertifikat tugmasini bosing"],
    "no enabled wildcard certificate covers": ["ни один включённый wildcard-сертификат не покрывает", "hech bir yoqilgan wildcard sertifikat qamramaydi"],
    "no enabled wildcard certificate covers this domain": ["ни один включённый wildcard-сертификат не покрывает этот домен", "bu domenni hech bir yoqilgan wildcard sertifikat qamramaydi"],
    "no enabled wildcard certificate covers {0}": ["ни один включённый wildcard-сертификат не покрывает {0}", "{0} ni hech bir yoqilgan wildcard sertifikat qamramaydi"],
    "no guest agent": ["нет гостевого агента", "mehmon agenti yoʻq"],
    "no guest on this VNet - type the MAC": ["в этой VNet нет гостей - введите MAC", "bu VNet da mehmon yoʻq - MAC ni kiriting"],
    "no guest uses it yet": ["пока не используется гостями", "hali hech bir mehmon foydalanmaydi"],
    "no jails": ["нет jail", "jail yoʻq"],
    "no ports given": ["порты не указаны", "portlar koʻrsatilmagan"],
    "no range (static only)": ["без диапазона (только статические)", "diapazon yoʻq (faqat statik)"],
    "no reply": ["нет ответа", "javob yoʻq"],
    "no reply (guest down, wrong IP, or ICMP blocked)": ["нет ответа (гость выключен, неверный IP или ICMP заблокирован)", "javob yoʻq (mehmon ishlamayapti, IP notoʻgʻri yoki ICMP bloklangan)"],
    "no risky services listen on all interfaces right now": ["сейчас никакие рискованные службы не слушают на всех интерфейсах", "hozir hech qanday xavfli xizmat barcha interfeyslarda tinglamayapti"],
    "no traffic has hit this rule yet - if tests from outside fail, check that your router / ISP / cloud firewall sends port {0} to this host": ["это правило ещё не получало трафика - если проверки извне не проходят, убедитесь, что роутер / провайдер / облачный файрвол направляет порт {0} на этот хост", "bu qoidaga hali trafik kelmagan - tashqaridan tekshiruvlar muvaffaqiyatsiz boʻlsa, router / provayder / bulut fayrvoli {0}-portni shu xostga yoʻnaltirishini tekshiring"],
    "no wildcard": ["нет wildcard", "wildcard yoʻq"],
    "no wildcard certificate covers {0} - add one for its parent zone (a wildcard covers one level: *.example.com matches a.example.com, not a.b.example.com)": ["{0} не покрывает ни один wildcard-сертификат - добавьте его для родительской зоны (wildcard покрывает один уровень: *.example.com подходит для a.example.com, но не для a.b.example.com)", "{0} ni hech bir wildcard sertifikat qamramaydi - uning ota zonasi uchun qoʻshing (wildcard bitta darajani qamraydi: *.example.com a.example.com ga mos keladi, a.b.example.com ga emas)"],
    "none": ["нет", "yoʻq"],
    "none (no DNS plugin in Proxmox)": ["нет (в Proxmox нет DNS-плагина)", "yoʻq (Proxmox da DNS plagini yoʻq)"],
    "none yet": ["пока нет", "hali yoʻq"],
    "not a pve-gateway backup": ["это не резервная копия pve-gateway", "bu pve-gateway nusxasi emas"],
    "not a pve-gateway backup (expected a .tar.gz made by pve-gateway)": ["это не резервная копия pve-gateway (ожидается .tar.gz, созданный pve-gateway)", "bu pve-gateway nusxasi emas (pve-gateway yaratgan .tar.gz kutilgan)"],
    "not applied yet - click Apply SDN changes": ["ещё не применено - нажмите «Применить изменения SDN»", "hali qoʻllanmagan - SDN oʻzgarishlarini qoʻllash tugmasini bosing"],
    "not asking Let's Encrypt, its check would fail:": ["запрос к Let's Encrypt не отправлен, его проверка не прошла бы:", "Let's Encrypt ga soʻrov yuborilmadi, uning tekshiruvi muvaffaqiyatsiz boʻlardi:"],
    "not asking Let's Encrypt, its check would fail: {0}": ["запрос к Let's Encrypt не отправлен, его проверка не прошла бы: {0}", "Let's Encrypt ga soʻrov yuborilmadi, uning tekshiruvi muvaffaqiyatsiz boʻlardi: {0}"],
    "not asking Let's Encrypt, its check would fail: {0}{1}": ["запрос к Let's Encrypt не отправлен, его проверка не прошла бы: {0}{1}", "Let's Encrypt ga soʻrov yuborilmadi, uning tekshiruvi muvaffaqiyatsiz boʻlardi: {0}{1}"],
    "not found": ["не найдено", "topilmadi"],
    "not installed": ["не установлено", "oʻrnatilmagan"],
    "not issued": ["не выпущен", "berilmagan"],
    "not issued yet - click Cert": ["ещё не выпущен - нажмите Cert", "hali berilmagan - Cert tugmasini bosing"],
    "not managed": ["не управляется", "boshqarilmaydi"],
    "not managed by pve-gateway, evaluated after its rules": ["не управляется pve-gateway, применяется после его правил", "pve-gateway tomonidan boshqarilmaydi, uning qoidalaridan keyin baholanadi"],
    "not running - journalctl -u dnsmasq@{0}": ["не запущен - journalctl -u dnsmasq@{0}", "ishlamayapti - journalctl -u dnsmasq@{0}"],
    "not used yet - nginx listens on 443 once a domain has a certificate": ["пока не используется - nginx начнёт слушать 443, когда у домена появится сертификат", "hali ishlatilmagan - domen sertifikatga ega boʻlgach, nginx 443-portni tinglaydi"],
    "nothing listens on port {0} - is nginx running? (systemctl status nginx)": ["на порту {0} ничего не слушает - запущен ли nginx? (systemctl status nginx)", "{0}-portda hech narsa tinglamayapti - nginx ishlayaptimi? (systemctl status nginx)"],
    "nothing matched": ["ничего не найдено", "hech narsa topilmadi"],
    "nothing matched{0}": ["ничего не найдено{0}", "hech narsa topilmadi{0}"],
    "off": ["выкл", "oʻchiq"],
    "office router": ["роутер офиса", "ofis routeri"],
    "offline": ["не в сети", "oflayn"],
    "ok": ["ок", "ok"],
    "on": ["вкл", "yoqiq"],
    "on the host resets it.": ["на хосте сбрасывает его.", "xostda uni qayta tiklaydi."],
    "on · Proxmox firewall · policy {0}": ["вкл · файрвол Proxmox · политика {0}", "yoqiq · Proxmox fayrvoli · siyosat {0}"],
    "on · pve-gateway · policy {0}": ["вкл · pve-gateway · политика {0}", "yoqiq · pve-gateway · siyosat {0}"],
    "online": ["в сети", "onlayn"],
    "only AAAA records ({0}) - add an A record for IPv4 visitors": ["только записи AAAA ({0}) - добавьте A-запись для посетителей IPv4", "faqat AAAA yozuvlari ({0}) - IPv4 tashrifchilari uchun A yozuvini qoʻshing"],
    "only available with --mock": ["доступно только с --mock", "faqat --mock bilan mavjud"],
    "only from": ["только с", "faqat"],
    "only from {0}": ["только с {0}", "faqat {0} dan"],
    "only from {0} (and localhost)": ["только с {0} (и localhost)", "faqat {0} dan (va localhost)"],
    "only this host's addresses, private networks and known guests can be scanned": ["сканировать можно только адреса этого хоста, частные сети и известных гостей", "faqat bu xost manzillari, xususiy tarmoqlar va maʼlum mehmonlarni skanerlash mumkin"],
    "optional": ["необязательно", "ixtiyoriy"],
    "optional, e.g. 1.1.1.1": ["необязательно, например 1.1.1.1", "ixtiyoriy, masalan 1.1.1.1"],
    "optional, e.g. 10.10.10.1": ["необязательно, например 10.10.10.1", "ixtiyoriy, masalan 10.10.10.1"],
    "optional, e.g. lab.example.com": ["необязательно, например lab.example.com", "ixtiyoriy, masalan lab.example.com"],
    "optional: host:port": ["необязательно: host:port", "ixtiyoriy: host:port"],
    "other site claims {0}": ["другой сайт претендует на {0}", "boshqa sayt {0} ni egallagan"],
    "other site on {0}:{1}": ["другой сайт на {0}:{1}", "{0}:{1} da boshqa sayt"],
    "override listen port": ["переопределить порт прослушивания", "tinglash portini qayta belgilash"],
    "passwords do not match": ["пароли не совпадают", "parollar mos kelmaydi"],
    "paste the site's WireGuard public key (44 characters ending in =)": ["вставьте публичный ключ WireGuard площадки (44 символа, оканчивается на =)", "obyektning WireGuard ochiq kalitini joylashtiring (44 belgi, = bilan tugaydi)"],
    "peer not found": ["узел не найден", "tugun topilmadi"],
    "pending": ["ожидает", "kutilmoqda"],
    "pending changes - Network tab > Apply SDN changes": ["есть неприменённые изменения - вкладка Сеть > Применить изменения SDN", "qoʻllanmagan oʻzgarishlar bor - Tarmoq yorligʻi > SDN oʻzgarishlarini qoʻllash"],
    "pick the zone this VNet belongs to": ["выберите зону, к которой относится этот VNet", "ushbu VNet tegishli boʻlgan zonani tanlang"],
    "ping guest": ["ping гостя", "mehmonni ping qilish"],
    "plugin default": ["по умолчанию плагина", "plagin standarti"],
    "plugin dns-{0}": ["плагин dns-{0}", "dns-{0} plagini"],
    "policy must be accept or drop": ["политика должна быть accept или drop", "siyosat accept yoki drop boʻlishi kerak"],
    "port 80": ["порт 80", "port 80"],
    "port 80/443 forwarded away (nftables)": ["порт 80/443 перенаправлен в другое место (nftables)", "port 80/443 boshqa joyga yoʻnaltirilgan (nftables)"],
    "port must be a number": ["порт должен быть числом", "port raqam boʻlishi kerak"],
    "port out of range": ["порт вне допустимого диапазона", "port ruxsat etilgan oraliqdan tashqarida"],
    "port out of range: {0}": ["порт вне допустимого диапазона: {0}", "port ruxsat etilgan oraliqdan tashqarida: {0}"],
    "port rule '{0}' ({1}) forwards port {2} away from nginx - disable it first": ["правило портов '{0}' ({1}) перенаправляет порт {2} мимо nginx - сначала выключите его", "'{0}' port qoidasi ({1}) {2}-portni nginx dan boshqa joyga yoʻnaltiradi - avval uni oʻchirib qoʻying"],
    "port {0}": ["порт {0}", "port {0}"],
    "port {0} conflicts with rule '{1}' ({2})": ["порт {0} конфликтует с правилом '{1}' ({2})", "port {0} '{1}' qoidasi ({2}) bilan ziddiyatda"],
    "port {0} forwarded away": ["порт {0} перенаправлен в другое место", "port {0} boshqa joyga yoʻnaltirilgan"],
    "port {0} is open to every IP - restrict it in Settings or run: pve-gateway ui-allow <your-ip>": ["порт {0} открыт для всех IP - ограничьте доступ в Настройках или выполните: pve-gateway ui-allow <your-ip>", "port {0} barcha IP uchun ochiq - Sozlamalarda cheklang yoki ishga tushiring: pve-gateway ui-allow <your-ip>"],
    "port {0} is used by nginx for your domains - add a domain instead of a port rule": ["порт {0} используется nginx для ваших доменов - добавьте домен вместо правила портов", "port {0} domenlaringiz uchun nginx tomonidan ishlatiladi - port qoidasi oʻrniga domen qoʻshing"],
    "port {0} is used by tunnel {1}": ["порт {0} используется туннелем {1}", "port {0} {1} tunneli tomonidan ishlatiladi"],
    "port {0} kept on this host": ["порт {0} остаётся на этом хосте", "port {0} shu xostda qoladi"],
    "port {0} listener": ["слушатель порта {0}", "port {0} tinglovchisi"],
    "private network": ["частная сеть", "xususiy tarmoq"],
    "propagation wait must be a number of seconds": ["ожидание распространения должно быть числом секунд", "tarqalishni kutish vaqti soniyalarda raqam boʻlishi kerak"],
    "propagation wait: 0-900 seconds (0 = plugin default)": ["ожидание распространения: 0-900 секунд (0 = по умолчанию плагина)", "tarqalishni kutish: 0-900 soniya (0 = plagin standarti)"],
    "protocol must be tcp, udp or both": ["протокол должен быть tcp, udp или both", "protokol tcp, udp yoki both boʻlishi kerak"],
    "protocol must be tcp, udp, icmp or any": ["протокол должен быть tcp, udp, icmp или any", "protokol tcp, udp, icmp yoki any boʻlishi kerak"],
    "proxied by Cloudflare ({0}) - Cloudflare's origin record must point to {1}": ["проксируется Cloudflare ({0}) - исходная запись в Cloudflare должна указывать на {1}", "Cloudflare orqali proksilanadi ({0}) - Cloudflare dagi asl yozuv {1} ga yoʻnaltirilishi kerak"],
    "public": ["публичный", "ommaviy"],
    "pve-gateway (iptables + ip6tables)": ["pve-gateway (iptables + ip6tables)", "pve-gateway (iptables + ip6tables)"],
    "pve-gateway logins": ["входы в pve-gateway", "pve-gateway ga kirishlar"],
    "pve-gateway restarts for a few seconds; port rules and domains keep working.": ["pve-gateway перезапустится на несколько секунд; правила портов и домены продолжат работать.", "pve-gateway bir necha soniyaga qayta ishga tushadi; port qoidalari va domenlar ishlashda davom etadi."],
    "pve-gateway version": ["версия pve-gateway", "pve-gateway versiyasi"],
    "pve-gateway {0} debug report | host {1} | {2}{3}": ["отладочный отчёт pve-gateway {0} | хост {1} | {2}{3}", "pve-gateway {0} diagnostika hisoboti | xost {1} | {2}{3}"],
    "pve-gateway: port forwarding and domains for Proxmox VE guests": ["pve-gateway: проброс портов и домены для гостевых систем Proxmox VE", "pve-gateway: Proxmox VE mehmon tizimlari uchun port yoʻnaltirish va domenlar"],
    "pve.example.com": ["pve.example.com", "pve.example.com"],
    "pvesh failed": ["ошибка pvesh", "pvesh xatosi"],
    "reachable like Let's Encrypt": ["доступен так же, как для Let's Encrypt", "Let's Encrypt kabi ulanish mumkin"],
    "refused": ["отказано", "rad etildi"],
    "refusing to ban your own address or localhost": ["нельзя забанить свой собственный адрес или localhost", "oʻz manzilingizni yoki localhost ni bloklab boʻlmaydi"],
    "removed IPAM entry {0} on {1}": ["удалена запись IPAM {0} на {1}", "{1} dagi IPAM yozuvi {0} oʻchirildi"],
    "removed WireGuard peer {0}": ["удалён узел WireGuard {0}", "WireGuard tuguni {0} oʻchirildi"],
    "repeat offenders: banned again within a day -> banned for a week": ["повторные нарушители: забанен снова в течение суток -> бан на неделю", "takroriy buzuvchilar: bir kun ichida yana bloklangan -> bir haftaga bloklanadi"],
    "reply": ["ответ", "javob"],
    "reply received": ["ответ получен", "javob olindi"],
    "report failed: {0}": ["ошибка отчёта: {0}", "hisobot xatosi: {0}"],
    "request too large": ["слишком большой запрос", "soʻrov juda katta"],
    "request via nginx ({0})": ["запрос через nginx ({0})", "nginx orqali soʻrov ({0})"],
    "requesting certificate for {0} ...": ["запрос сертификата для {0} ...", "{0} uchun sertifikat soʻralmoqda ..."],
    "reserved": ["зарезервирован", "rezervlangan"],
    "reserved {0} for {1} on {2}": ["зарезервирован {0} для {1} на {2}", "{2} da {1} uchun {0} rezervlandi"],
    "reset, unhook, ip-forward-off, forward-drop, pvefw-first, foreign-dnat, traffic": ["reset, unhook, ip-forward-off, forward-drop, pvefw-first, foreign-dnat, traffic", "reset, unhook, ip-forward-off, forward-drop, pvefw-first, foreign-dnat, traffic"],
    "resolves to Cloudflare ({0}, orange cloud): enable 'Behind Cloudflare' for real visitor IPs, or set the record to DNS only": ["указывает на Cloudflare ({0}, оранжевое облако): включите 'Behind Cloudflare' для реальных IP посетителей или переведите запись в режим DNS only", "Cloudflare ga yoʻnaltirilgan ({0}, toʻq sariq bulut): haqiqiy tashrif buyuruvchi IP lari uchun 'Behind Cloudflare' ni yoqing yoki yozuvni DNS only rejimiga oʻtkazing"],
    "resolves to {0} (this host)": ["указывает на {0} (этот хост)", "{0} ga yoʻnaltirilgan (shu xost)"],
    "resolves to {0} - this host has no public IPv4, so that must be your router forwarding ports 80/443 here": ["указывает на {0} - у этого хоста нет публичного IPv4, значит это должен быть ваш роутер, перенаправляющий сюда порты 80/443", "{0} ga yoʻnaltirilgan - bu xostda ommaviy IPv4 yoʻq, demak bu 80/443 portlarini shu yerga yoʻnaltiruvchi routeringiz boʻlishi kerak"],
    "resolves to {0}, but this host's public IP is {1} - fix the A record, unless a router or proxy in front forwards 80/443 here": ["указывает на {0}, но публичный IP этого хоста - {1} - исправьте A-запись, если только роутер или прокси перед ним не перенаправляет сюда 80/443", "{0} ga yoʻnaltirilgan, lekin bu xostning ommaviy IP manzili {1} - A yozuvini tuzating, agar oldidagi router yoki proksi 80/443 ni shu yerga yoʻnaltirmasa"],
    "restore failed, nothing was changed: {0}": ["восстановление не удалось, ничего не изменено: {0}", "tiklash amalga oshmadi, hech narsa oʻzgarmadi: {0}"],
    "risky ports: LAN": ["опасные порты: LAN", "xavfli portlar: LAN"],
    "risky ports: not from internet": ["опасные порты: не из интернета", "xavfli portlar: internetdan emas"],
    "root@pam\nadmin@pve": ["root@pam\nadmin@pve", "root@pam\nadmin@pve"],
    "route to guest": ["маршрут до гостя", "mehmonga marshrut"],
    "routing between interfaces": ["маршрутизация между интерфейсами", "interfeyslar orasida marshrutlash"],
    "rule \"{0}\"": ["правило \"{0}\"", "\"{0}\" qoidasi"],
    "rule #1": ["правило #1", "qoida #1"],
    "rule #{0}: the {1} rule(s) above it are evaluated first": ["правило #{0}: правила выше него (количество: {1}) проверяются первыми", "qoida #{0}: undan yuqoridagi {1} ta qoida birinchi tekshiriladi"],
    "rule enabled": ["правило включено", "qoida yoqilgan"],
    "rule is disabled - nothing is forwarded": ["правило выключено - ничего не пробрасывается", "qoida oʻchirilgan - hech narsa yoʻnaltirilmaydi"],
    "rule must be an object": ["правило должно быть объектом", "qoida obyekt boʻlishi kerak"],
    "rule not found": ["правило не найдено", "qoida topilmadi"],
    "rule {0}": ["правило {0}", "qoida {0}"],
    "rules active": ["правила активны", "qoidalar faol"],
    "rules must be a list (max 200)": ["rules должен быть списком (не более 200)", "rules roʻyxat boʻlishi kerak (koʻpi bilan 200)"],
    "rules not loaded": ["правила не загружены", "qoidalar yuklanmagan"],
    "running as root": ["запущен от root", "root sifatida ishlayapti"],
    "running · {0}": ["работает · {0}", "ishlayapti · {0}"],
    "s unless you keep it.": ["с, если вы их не сохраните.", "s ichida, agar ularni saqlab qolmasangiz."],
    "safety: DHCP on {0}": ["безопасность: DHCP на {0}", "xavfsizlik: {0} da DHCP"],
    "safety: Proxmox UI": ["безопасность: Proxmox UI", "xavfsizlik: Proxmox UI"],
    "safety: SSH": ["безопасность: SSH", "xavfsizlik: SSH"],
    "safety: WireGuard {0}": ["безопасность: WireGuard {0}", "xavfsizlik: WireGuard {0}"],
    "safety: cluster (corosync)": ["безопасность: кластер (corosync)", "xavfsizlik: klaster (corosync)"],
    "safety: domains (nginx)": ["безопасность: домены (nginx)", "xavfsizlik: domenlar (nginx)"],
    "safety: pve-gateway UI": ["безопасность: pve-gateway UI", "xavfsizlik: pve-gateway UI"],
    "same as host port": ["как порт хоста", "xost porti bilan bir xil"],
    "same certificate as IPv4": ["тот же сертификат, что и для IPv4", "IPv4 bilan bir xil sertifikat"],
    "saved - leave empty to keep": ["сохранено - оставьте пустым, чтобы не менять", "saqlangan - oʻzgartirmaslik uchun boʻsh qoldiring"],
    "scan not found": ["сканирование не найдено", "skanerlash topilmadi"],
    "secrets": ["секреты", "maxfiy maʼlumotlar"],
    "served certificate": ["выдаваемый сертификат", "taqdim etilayotgan sertifikat"],
    "served certificate (IPv6)": ["выдаваемый сертификат (IPv6)", "taqdim etilayotgan sertifikat (IPv6)"],
    "server {": ["server {", "server {"],
    "set the DNS zone (domain) the guests' names are registered in": ["укажите DNS-зону (домен), в которой регистрируются имена гостевых систем", "mehmon tizimlar nomlari roʻyxatdan oʻtadigan DNS zonani (domenni) belgilang"],
    "set to wildcard TLS, but no enabled wildcard covers it": ["выбран wildcard TLS, но ни один включённый wildcard его не покрывает", "wildcard TLS tanlangan, lekin uni hech bir yoqilgan wildcard qamrab olmaydi"],
    "should not be reachable from the internet": ["не должен быть доступен из интернета", "internetdan ochiq boʻlmasligi kerak"],
    "show {0} banned": ["показать заблокированные ({0})", "bloklanganlarni koʻrsatish ({0})"],
    "simple": ["простой", "oddiy"],
    "simulate a Proxmox host (for local development, uses dev/mock.py)": ["симулировать хост Proxmox (для локальной разработки, использует dev/mock.py)", "Proxmox xostini simulyatsiya qilish (mahalliy ishlab chiqish uchun, dev/mock.py dan foydalanadi)"],
    "simulated Proxmox host - nothing real is touched": ["симулированный хост Proxmox - ничего реального не затрагивается", "simulyatsiya qilingan Proxmox xosti - hech qanday haqiqiy narsaga tegilmaydi"],
    "simulated host - nothing real is touched (state: {0})": ["симулированный хост - ничего реального не затрагивается (состояние: {0})", "simulyatsiya qilingan xost - hech qanday haqiqiy narsaga tegilmaydi (holat: {0})"],
    "site": ["площадка", "obyekt"],
    "site / router": ["площадка / роутер", "obyekt / router"],
    "source must be an IP address or network": ["источник должен быть IP-адресом или сетью", "manba IP manzil yoki tarmoq boʻlishi kerak"],
    "source must be an IPv4 address or CIDR, e.g. 203.0.113.0/24": ["источник должен быть IPv4-адресом или CIDR, например 203.0.113.0/24", "manba IPv4 manzil yoki CIDR boʻlishi kerak, masalan 203.0.113.0/24"],
    "ssl http2": ["ssl http2", "ssl http2"],
    "still used by {0} - move those network devices to another bridge first": ["всё ещё используется {0} - сначала переместите эти сетевые устройства на другой мост", "hali ham {0} tomonidan ishlatiladi - avval bu tarmoq qurilmalarini boshqa koʻprikka koʻchiring"],
    "still used by {0} - switch those domains to another HTTPS option first": ["всё ещё используется {0} - сначала переключите эти домены на другой вариант HTTPS", "hali ham {0} tomonidan ishlatiladi - avval bu domenlarni boshqa HTTPS variantiga oʻtkazing"],
    "subnet must be like 10.20.30.0/24": ["подсеть должна быть вида 10.20.30.0/24", "quyi tarmoq 10.20.30.0/24 koʻrinishida boʻlishi kerak"],
    "subnet not found": ["подсеть не найдена", "quyi tarmoq topilmadi"],
    "subnet size: /8 to /29": ["размер подсети: от /8 до /29", "quyi tarmoq hajmi: /8 dan /29 gacha"],
    "systemctl reload nginx": ["systemctl reload nginx", "systemctl reload nginx"],
    "target IP is not usable": ["целевой IP непригоден для использования", "maqsadli IP yaroqsiz"],
    "target must be a URL like https://cloud.example.com/health": ["цель должна быть URL вида https://cloud.example.com/health", "maqsad https://cloud.example.com/health kabi URL boʻlishi kerak"],
    "target must be an IP address or hostname": ["цель должна быть IP-адресом или именем хоста", "maqsad IP manzil yoki xost nomi boʻlishi kerak"],
    "target must be an IPv4 address": ["цель должна быть IPv4-адресом", "maqsad IPv4 manzil boʻlishi kerak"],
    "target must be host:port, e.g. 10.10.10.11:5432": ["цель должна быть вида host:port, например 10.10.10.11:5432", "maqsad host:port koʻrinishida boʻlishi kerak, masalan 10.10.10.11:5432"],
    "target port must be a number": ["целевой порт должен быть числом", "maqsadli port raqam boʻlishi kerak"],
    "target port out of range": ["целевой порт вне допустимого диапазона", "maqsadli port ruxsat etilgan oraliqdan tashqarida"],
    "test alert": ["тестовое оповещение", "sinov ogohlantirishi"],
    "test failed": ["проверка не пройдена", "tekshiruv muvaffaqiyatsiz"],
    "that is the subnet's gateway - change the subnet instead": ["это шлюз подсети - измените саму подсеть", "bu quyi tarmoq shlyuzi - buning oʻrniga quyi tarmoqni oʻzgartiring"],
    "the 'mock' command needs --mock": ["команде 'mock' нужен --mock", "'mock' buyrugʻi uchun --mock kerak"],
    "the Proxmox firewall is also enabled; pve-gateway's rules run first (INPUT #1)": ["файрвол Proxmox тоже включён; правила pve-gateway выполняются первыми (INPUT #1)", "Proxmox fayrvoli ham yoqilgan; pve-gateway qoidalari birinchi ishlaydi (INPUT #1)"],
    "the Proxmox firewall is on and has no rule accepting port {0} - add Datacenter > Firewall > Add: direction in, action ACCEPT, macro {1}": ["файрвол Proxmox включён, и в нём нет правила, разрешающего порт {0} - добавьте Datacenter > Firewall > Add: direction in, action ACCEPT, macro {1}", "Proxmox fayrvoli yoqilgan va unda {0}-portga ruxsat beruvchi qoida yoʻq - qoʻshing: Datacenter > Firewall > Add: direction in, action ACCEPT, macro {1}"],
    "the backup has WireGuard tunnels but wireguard-tools is not installed - install it on the VPN tab first, or restore without \"WireGuard VPN\"": ["в копии есть туннели WireGuard, но wireguard-tools не установлен - сначала установите его на вкладке VPN или восстановите без \"WireGuard VPN\"", "nusxada WireGuard tunnellari bor, lekin wireguard-tools oʻrnatilmagan - avval uni VPN boʻlimida oʻrnating yoki \"WireGuard VPN\" siz tiklang"],
    "the backup has no private key for tunnel {0} (made without secrets) - restore it without \"WireGuard VPN\", or use a backup that includes secrets": ["в копии нет закрытого ключа туннеля {0} (создана без секретов) - восстановите без \"WireGuard VPN\" или используйте копию с секретами", "nusxada {0} tunnelining shaxsiy kaliti yoʻq (maxfiy maʼlumotlarsiz yaratilgan) - \"WireGuard VPN\" siz tiklang yoki maxfiy maʼlumotli nusxadan foydalaning"],
    "the backup manages fail2ban but it is not installed - install it on the Security tab first, or restore without \"Fail2ban\"": ["копия управляет fail2ban, но он не установлен - сначала установите его на вкладке «Безопасность» или восстановите без \"Fail2ban\"", "nusxa fail2ban ni boshqaradi, lekin u oʻrnatilmagan - avval uni Xavfsizlik boʻlimida oʻrnating yoki \"Fail2ban\" siz tiklang"],
    "the certificate nginx serves ({0}) doesn't cover {1} - browsers will warn": ["сертификат, который выдаёт nginx ({0}), не покрывает {1} - браузеры покажут предупреждение", "nginx taqdim etayotgan sertifikat ({0}) {1} ni qamrab olmaydi - brauzerlar ogohlantiradi"],
    "the certificate of {0} expires in {1} days": ["сертификат {0} истекает через {1} дн.", "{0} sertifikati {1} kundan keyin tugaydi"],
    "the gateway": ["шлюз", "shlyuz"],
    "the tunnel subnet is full": ["подсеть туннеля заполнена", "tunnel quyi tarmogʻi toʻlgan"],
    "the zone can't be changed - add a new wildcard instead": ["зону нельзя изменить - добавьте новый wildcard", "zonani oʻzgartirib boʻlmaydi - yangi wildcard qoʻshing"],
    "this IP": ["этот IP", "bu IP"],
    "this MAC": ["этот MAC", "bu MAC"],
    "this device's private key isn't stored (it was created elsewhere) - nothing to download": ["закрытый ключ этого устройства не хранится (оно создано в другом месте) - скачивать нечего", "bu qurilmaning yopiq kaliti saqlanmagan (u boshqa joyda yaratilgan) - yuklab olish uchun hech narsa yoʻq"],
    "this guest": ["эта гостевая система", "bu mehmon tizim"],
    "this host": ["этот хост", "shu xost"],
    "this host's public IP or name": ["публичный IP или имя этого хоста", "shu xostning ommaviy IP manzili yoki nomi"],
    "this public key is already used by peer {0}": ["этот публичный ключ уже используется узлом {0}", "bu ochiq kalit allaqachon {0} tuguni tomonidan ishlatilmoqda"],
    "this would lock you out: keep {0} in the allowed users": ["так вы потеряете доступ: оставьте {0} в списке разрешённых пользователей", "bu sizni tizimdan chetlatadi: {0} ni ruxsat etilgan foydalanuvchilarda qoldiring"],
    "this would lock you out: you opened the UI as {0}, keep it in allowed hostnames": ["так вы потеряете доступ: вы открыли UI как {0}, оставьте его в разрешённых именах хостов", "bu sizni tizimdan chetlatadi: siz UI ni {0} orqali ochdingiz, uni ruxsat etilgan xost nomlarida qoldiring"],
    "this would lock you out: your IP {0} is not in the allowed list": ["так вы потеряете доступ: ваш IP {0} не в списке разрешённых", "bu sizni tizimdan chetlatadi: IP manzilingiz {0} ruxsat etilganlar roʻyxatida yoʻq"],
    "timeout": ["тайм-аут", "vaqt tugadi"],
    "timeout - guest down, wrong IP, or the guest's firewall drops port {0}": ["тайм-аут - гость недоступен, неверный IP или файрвол гостя отбрасывает порт {0}", "vaqt tugadi - mehmon ishlamayapti, IP notoʻgʻri yoki mehmon fayrvoli {0}-portni bloklaydi"],
    "tls must be 'none', 'letsencrypt' or 'wildcard'": ["tls должен быть 'none', 'letsencrypt' или 'wildcard'", "tls 'none', 'letsencrypt' yoki 'wildcard' boʻlishi kerak"],
    "to start with one check per domain and port rule.": ["чтобы начать с одной проверки на каждый домен и правило портов.", "— har bir domen va port qoidasi uchun bittadan tekshiruv bilan boshlash uchun."],
    "to the default group": ["в группу по умолчанию", "standart guruhga"],
    "too many failed attempts - try again in {0} minutes": ["слишком много неудачных попыток - попробуйте снова через {0} мин", "muvaffaqiyatsiz urinishlar juda koʻp - {0} daqiqadan keyin qayta urinib koʻring"],
    "traffic counter": ["счётчик трафика", "trafik hisoblagichi"],
    "tunnel address must be like 10.99.0.1/24": ["адрес туннеля должен быть вида 10.99.0.1/24", "tunnel manzili 10.99.0.1/24 koʻrinishida boʻlishi kerak"],
    "tunnel address: a host address in a /30 or bigger network, e.g. 10.99.0.1/24": ["адрес туннеля: адрес хоста в сети /30 или больше, например 10.99.0.1/24", "tunnel manzili: /30 yoki kattaroq tarmoqdagi xost manzili, masalan 10.99.0.1/24"],
    "tunnel not found": ["туннель не найден", "tunnel topilmadi"],
    "two firewalls": ["два файрвола", "ikkita fayrvol"],
    "two scans are already running - wait for them to finish": ["уже выполняются два сканирования - дождитесь их завершения", "allaqachon ikkita skanerlash bajarilmoqda - ular tugashini kuting"],
    "type it or pick a guest": ["введите его или выберите гостя", "uni kiriting yoki mehmonni tanlang"],
    "type must be http, tcp or ping": ["тип должен быть http, tcp или ping", "tur http, tcp yoki ping boʻlishi kerak"],
    "type the MAC yourself": ["введите MAC вручную", "MAC ni oʻzingiz kiriting"],
    "uid {0}": ["uid {0}", "uid {0}"],
    "unexpected answer from pvesh": ["неожиданный ответ от pvesh", "pvesh dan kutilmagan javob"],
    "unexpected answer from pvesh get {0}": ["неожиданный ответ от pvesh get {0}", "pvesh get {0} dan kutilmagan javob"],
    "unexpected entry in backup: {0}": ["неожиданная запись в копии: {0}", "nusxada kutilmagan yozuv: {0}"],
    "unexpected file in backup: {0}": ["неожиданный файл в копии: {0}", "nusxada kutilmagan fayl: {0}"],
    "unexpected link in backup: {0}": ["неожиданная ссылка в копии: {0}", "nusxada kutilmagan havola: {0}"],
    "unknown": ["неизвестно", "nomaʼlum"],
    "unknown DNS plugin {0} - add it in Proxmox: Datacenter > SDN > Options > DNS": ["неизвестный DNS-плагин {0} - добавьте его в Proxmox: Datacenter > SDN > Options > DNS", "nomaʼlum DNS plagini {0} - uni Proxmox da qoʻshing: Datacenter > SDN > Options > DNS"],
    "unknown DNS provider '{0}'": ["неизвестный DNS-провайдер '{0}'", "nomaʼlum DNS provayder '{0}'"],
    "unknown template": ["неизвестный шаблон", "nomaʼlum shablon"],
    "unreadable": ["не читается", "oʻqib boʻlmaydi"],
    "unsaved changes": ["несохранённые изменения", "saqlanmagan oʻzgarishlar"],
    "up": ["работает", "ishlayapti"],
    "up, {0}/{1} peers online, UDP {2}": ["работает, узлов в сети: {0}/{1}, UDP {2}", "ishlayapti, {0}/{1} ta tugun onlayn, UDP {2}"],
    "upload too large (max {0} MB)": ["файл слишком большой (макс. {0} МБ)", "fayl juda katta (maks. {0} MB)"],
    "uploaded": ["загружена", "yuklangan"],
    "upstream {0}:{1}": ["бэкенд {0}:{1}", "upstream {0}:{1}"],
    "use a private range (10.x, 172.16-31.x, 192.168.x) - guests get it via DHCP/NAT": ["используйте частный диапазон (10.x, 172.16-31.x, 192.168.x) - гостевые системы получают его через DHCP/NAT", "xususiy diapazondan foydalaning (10.x, 172.16-31.x, 192.168.x) - mehmon tizimlar uni DHCP/NAT orqali oladi"],
    "use strict": ["use strict", "use strict"],
    "used by another program, not nginx:": ["используется другой программой, не nginx:", "nginx emas, boshqa dastur tomonidan ishlatiladi:"],
    "used by another program, not nginx: {0}": ["используется другой программой, не nginx: {0}", "nginx emas, boshqa dastur tomonidan ishlatiladi: {0}"],
    "valid": ["действителен", "amal qiladi"],
    "valid · {0}d": ["действителен · {0} д", "amal qiladi · {0} kun"],
    "v{0} available": ["доступна v{0}", "v{0} mavjud"],
    "warn": ["внимание", "diqqat"],
    "web UI access": ["доступ к веб-интерфейсу", "veb-interfeysga kirish"],
    "web app": ["веб-приложение", "veb-ilova"],
    "webhook must be an http(s) URL": ["webhook должен быть URL http(s)", "webhook http(s) URL boʻlishi kerak"],
    "wg show (keys hidden)": ["wg show (ключи скрыты)", "wg show (kalitlar yashirilgan)"],
    "wg0": ["wg0", "wg0"],
    "wildcard *.{0}": ["wildcard *.{0}", "wildcard *.{0}"],
    "wildcard must be an object": ["wildcard должен быть объектом", "wildcard obyekt boʻlishi kerak"],
    "wildcard not found": ["wildcard не найден", "wildcard topilmadi"],
    "wildcard not found or disabled": ["wildcard не найден или выключен", "wildcard topilmadi yoki oʻchirilgan"],
    "wildcard: none covers it": ["wildcard: ни один не покрывает", "wildcard: hech biri qamrab olmaydi"],
    "wireguard-tools installed": ["wireguard-tools установлен", "wireguard-tools oʻrnatilgan"],
    "wireguard-tools is not installed - click Install first": ["wireguard-tools не установлен - сначала нажмите Установить", "wireguard-tools oʻrnatilmagan - avval Oʻrnatish tugmasini bosing"],
    "wireguard-tools is not installed - click Install or run: apt install wireguard-tools": ["wireguard-tools не установлен - нажмите Установить или выполните: apt install wireguard-tools", "wireguard-tools oʻrnatilmagan - Oʻrnatish tugmasini bosing yoki ishga tushiring: apt install wireguard-tools"],
    "www.example.com (optional, space separated)": ["www.example.com (необязательно, через пробел)", "www.example.com (ixtiyoriy, boʻsh joy bilan ajratilgan)"],
    "yes": ["да", "ha"],
    "you would be locked out: the backup allows the web UI only from {0}, not from your IP {1}{2}": ["вы потеряете доступ: копия разрешает веб-интерфейс только с {0}, а не с вашего IP {1}{2}", "kirish yopilib qoladi: nusxa veb interfeysga faqat {0} dan ruxsat beradi, sizning IP {1} dan emas{2}"],
    "you would be locked out: you opened the UI as {0}, which the backup's allowed hostnames don't include{1}": ["вы потеряете доступ: вы открыли интерфейс как {0}, а этого имени нет среди разрешённых в копии{1}", "kirish yopilib qoladi: interfeysni {0} sifatida ochdingiz, nusxadagi ruxsat etilgan nomlarda u yoʻq{1}"],
    "you would be locked out: {0} is not among the backup's allowed users{1}": ["вы потеряете доступ: {0} нет среди разрешённых пользователей копии{1}", "kirish yopilib qoladi: {0} nusxadagi ruxsat etilgan foydalanuvchilar orasida yoʻq{1}"],
    "you@example.com (uses this host's mail system)": ["you@example.com (использует почтовую систему этого хоста)", "you@example.com (shu xostning pochta tizimidan foydalanadi)"],
    "your public IP": ["ваш публичный IP", "ommaviy IP manzilingiz"],
    "zone id: 2-8 lowercase letters/digits, starting with a letter (e.g. lab)": ["id зоны: 2-8 строчных букв/цифр, начинается с буквы (например lab)", "zona id: 2-8 ta kichik harf/raqam, harf bilan boshlanadi (masalan lab)"],
    "zone not found": ["зона не найдена", "zona topilmadi"],
    "zone {0} already exists": ["зона {0} уже существует", "{0} zonasi allaqachon mavjud"],
    "zone {0} has DHCP off - turn it on in the zone first": ["в зоне {0} выключен DHCP - сначала включите его в зоне", "{0} zonasida DHCP oʻchirilgan - avval uni zonada yoqing"],
    "zone {0} is a {1} zone - create its VNets in the Proxmox UI (they need a VLAN tag etc.)": ["зона {0} имеет тип {1} - создавайте её VNet в Proxmox UI (им нужен VLAN-тег и т. п.)", "{0} zonasi {1} turida - uning VNet larini Proxmox UI da yarating (ularga VLAN tegi va h.k. kerak)"],
    "zone {0} still has VNets ({1}) - delete them first": ["в зоне {0} ещё есть VNet ({1}) - сначала удалите их", "{0} zonasida hali VNet lar bor ({1}) - avval ularni oʻchiring"],
    "zone(s) {0} hand out DHCP but dnsmasq is missing - Network tab > Install dnsmasq (or: apt install dnsmasq && systemctl disable --now dnsmasq)": ["зоны {0} раздают DHCP, но dnsmasq отсутствует - вкладка Сеть > Установить dnsmasq (или: apt install dnsmasq && systemctl disable --now dnsmasq)", "{0} zona(lar)i DHCP tarqatadi, lekin dnsmasq yoʻq - Tarmoq yorligʻi > dnsmasq ni oʻrnatish (yoki: apt install dnsmasq && systemctl disable --now dnsmasq)"],
    "{0}\n\nClick to run the test and see why": ["{0}\n\nНажмите, чтобы запустить проверку и узнать причину", "{0}\n\nTekshiruvni ishga tushirish va sababini bilish uchun bosing"],
    "{0}  (CT, {1})": ["{0}  (CT, {1})", "{0}  (CT, {1})"],
    "{0}  (VM, {1})": ["{0}  (VM, {1})", "{0}  (VM, {1})"],
    "{0} (CT) — {1}": ["{0} (CT) — {1}", "{0} (CT) — {1}"],
    "{0} (CT) — {1} · SDN IPAM": ["{0} (CT) — {1} · SDN IPAM", "{0} (CT) — {1} · SDN IPAM"],
    "{0} (CT) — {1} · config": ["{0} (CT) — {1} · конфиг", "{0} (CT) — {1} · konfiguratsiya"],
    "{0} (CT, stopped) — IP unknown, type it": ["{0} (CT, остановлен) — IP неизвестен, введите его", "{0} (CT, toʻxtatilgan) — IP nomaʼlum, uni kiriting"],
    "{0} (CT, stopped) — IP unknown, type it ({1})": ["{0} (CT, остановлен) — IP неизвестен, введите его ({1})", "{0} (CT, toʻxtatilgan) — IP nomaʼlum, uni kiriting ({1})"],
    "{0} (VM) — IP unknown, type it ({1})": ["{0} (VM) — IP неизвестен, введите его ({1})", "{0} (VM) — IP nomaʼlum, uni kiriting ({1})"],
    "{0} (VM) — {1}": ["{0} (VM) — {1}", "{0} (VM) — {1}"],
    "{0} (VM) — {1} · SDN IPAM": ["{0} (VM) — {1} · SDN IPAM", "{0} (VM) — {1} · SDN IPAM"],
    "{0} (VM) — {1} · cloud-init": ["{0} (VM) — {1} · cloud-init", "{0} (VM) — {1} · cloud-init"],
    "{0} (VM) — {1} · from ARP": ["{0} (VM) — {1} · из ARP", "{0} (VM) — {1} · ARP dan"],
    "{0} (VM, stopped) — IP unknown, type it": ["{0} (VM, остановлена) — IP неизвестен, введите его", "{0} (VM, toʻxtatilgan) — IP nomaʼlum, uni kiriting"],
    "{0} (VM, stopped) — IP unknown, type it ({1})": ["{0} (VM, остановлена) — IP неизвестен, введите его ({1})", "{0} (VM, toʻxtatilgan) — IP nomaʼlum, uni kiriting ({1})"],
    "{0} (this host)": ["{0} (этот хост)", "{0} (shu xost)"],
    "{0} ({1}) listens on {2} - reachable from the internet unless the Proxmox firewall blocks it; bind it to localhost or block the port": ["{0} ({1}) слушает {2} - доступен из интернета, если файрвол Proxmox его не блокирует; привяжите его к localhost или заблокируйте порт", "{0} ({1}) {2} ni tinglaydi - Proxmox fayrvoli bloklamasa, internetdan ochiq; uni localhost ga bogʻlang yoki portni bloklang"],
    "{0} - enter your password again": ["{0} - введите пароль ещё раз", "{0} - parolni qayta kiriting"],
    "{0} - forward_accept must stay enabled": ["{0} - forward_accept должен оставаться включённым", "{0} - forward_accept yoqilgan qolishi kerak"],
    "{0} - nginx can't reach the upstream": ["{0} - nginx не может подключиться к бэкенду", "{0} - nginx upstream bilan bogʻlana olmayapti"],
    "{0} - nothing listens on that port": ["{0} - на этом порту никто не слушает", "{0} - bu portni hech narsa tinglamayapti"],
    "{0} -p {1} -m multiport --dports {2} {3} {4}": ["{0} -p {1} -m multiport --dports {2} {3} {4}", "{0} -p {1} -m multiport --dports {2} {3} {4}"],
    "{0} address(es) banned on ports 80/443 - Let's Encrypt's validation servers get 'Connection refused' if they are among them (they are banned after failed challenges = 404s). Unban: fail2ban-client unban --all, and exclude /.well-known/acme-challenge/ from that jail": ["адресов на портах 80/443 заблокировано: {0} - серверы проверки Let's Encrypt получат 'Connection refused', если они среди них (их блокируют после неудачных проверок = 404). Разбанить: fail2ban-client unban --all, и исключите /.well-known/acme-challenge/ из этого jail", "80/443 portlarida {0} ta manzil bloklangan - agar Let's Encrypt tekshiruv serverlari ular orasida boʻlsa, 'Connection refused' oladi (ular muvaffaqiyatsiz tekshiruvlardan = 404 lardan keyin bloklanadi). Blokdan chiqarish: fail2ban-client unban --all, va /.well-known/acme-challenge/ ni shu jail dan istisno qiling"],
    "{0} ago": ["{0} назад", "{0} oldin"],
    "{0} already has {1} - delete that entry first": ["у {0} уже есть {1} - сначала удалите эту запись", "{0} da allaqachon {1} bor - avval bu yozuvni oʻchiring"],
    "{0} and *.{1}": ["{0} и *.{1}", "{0} va *.{1}"],
    "{0} backend, policy {1}, {2} rule(s){3}": ["бэкенд {0}, политика {1}, правил: {2}{3}", "{0} backend, siyosat {1}, {2} ta qoida{3}"],
    "{0} checks, all up or pending": ["проверок: {0}, все работают или ожидают", "{0} ta tekshiruv, hammasi ishlayapti yoki kutilmoqda"],
    "{0} connection(s), {1} bytes matched since rules were loaded": ["соединений: {0}, байт: {1} совпало с момента загрузки правил", "qoidalar yuklanganidan beri {0} ta ulanish, {1} bayt mos keldi"],
    "{0} d": ["{0} д", "{0} kun"],
    "{0} days": ["{0} дн.", "{0} kun"],
    "{0} domain": ["доменов: {0}", "{0} ta domen"],
    "{0} domain · {1} off": ["доменов: {0} · выключено: {1}", "{0} ta domen · {1} ta oʻchirilgan"],
    "{0} domains": ["доменов: {0}", "{0} ta domen"],
    "{0} domains · {1} off": ["доменов: {0} · выключено: {1}", "{0} ta domen · {1} ta oʻchirilgan"],
    "{0} expected, {1} loaded": ["ожидалось {0}, загружено {1}", "{0} kutilgan, {1} yuklangan"],
    "{0} expected, {1} loaded; missing/incomplete: {2}": ["ожидалось {0}, загружено {1}; отсутствуют/неполные: {2}", "{0} kutilgan, {1} yuklangan; yoʻq/toʻliq emas: {2}"],
    "{0} expected, {1} loaded; missing/incomplete: {2}; stale ids: {3}": ["ожидалось {0}, загружено {1}; отсутствуют/неполные: {2}; устаревшие id: {3}", "{0} kutilgan, {1} yuklangan; yoʻq/toʻliq emas: {2}; eskirgan id: {3}"],
    "{0} expected, {1} loaded; stale ids: {2}": ["ожидалось {0}, загружено {1}; устаревшие id: {2}", "{0} kutilgan, {1} yuklangan; eskirgan id: {2}"],
    "{0} expires in {1} days (certbot renews automatically)": ["{0} истекает через {1} дн. (certbot продлевает автоматически)", "{0} {1} kundan keyin tugaydi (certbot avtomatik yangilaydi)"],
    "{0} failed ({1})": ["{0}: ошибка ({1})", "{0} muvaffaqiyatsiz ({1})"],
    "{0} failed {1} times in a row: {2}": ["{0}: ошибка {1} раз подряд: {2}", "{0} ketma-ket {1} marta muvaffaqiyatsiz: {2}"],
    "{0} failed: {1}": ["{0}: ошибка: {1}", "{0} muvaffaqiyatsiz: {1}"],
    "{0} h": ["{0} ч", "{0} soat"],
    "{0} h ago": ["{0} ч назад", "{0} soat oldin"],
    "{0} installed, {1} available - update in Settings or run: pve-gateway update": ["установлена {0}, доступна {1} - обновите в Настройках или выполните: pve-gateway update", "{0} oʻrnatilgan, {1} mavjud - Sozlamalarda yangilang yoki ishga tushiring: pve-gateway update"],
    "{0} is already an interface on this host - pick another name": ["{0} уже является интерфейсом на этом хосте - выберите другое имя", "{0} allaqachon shu xostdagi interfeys - boshqa nom tanlang"],
    "{0} is already used by domain {1}": ["{0} уже используется доменом {1}", "{0} allaqachon {1} domeni tomonidan ishlatilmoqda"],
    "{0} is already used by {1}": ["{0} уже используется {1}", "{0} allaqachon {1} tomonidan ishlatilmoqda"],
    "{0} is locked - unlock it first": ["{0} закреплено - сначала открепите", "{0} qulflangan - avval qulfdan chiqaring"],
    "{0} is not a free address in {1}": ["{0} не является свободным адресом в {1}", "{0} {1} da boʻsh manzil emas"],
    "{0} is not in a subnet of {1} ({2})": ["{0} не входит ни в одну подсеть {1} ({2})", "{0} {1} ning hech bir quyi tarmogʻiga kirmaydi ({2})"],
    "{0} is reachable again ({1}, {2} ms)": ["{0} снова доступен ({1}, {2} мс)", "{0} yana ishlayapti ({1}, {2} ms)"],
    "{0} is the gateway": ["{0} - это шлюз", "{0} - bu shlyuz"],
    "{0} listens on port {1}, not (only) nginx - stop it or move it": ["{0} слушает порт {1}, а не (только) nginx - остановите его или перенесите", "{1}-portni nginx emas (yoki nafaqat nginx), {0} tinglaydi - uni toʻxtating yoki koʻchiring"],
    "{0} local backup(s), newest {1} ago ({2})": ["локальных копий: {0}, последняя {1} назад ({2})", "{0} ta mahalliy nusxa, eng yangisi {1} oldin ({2})"],
    "{0} local backup(s), newest {1} ago ({2}) - daily backups are off (Settings > Backups)": ["локальных копий: {0}, последняя {1} назад ({2}) - ежедневные копии выключены (Настройки > Резервные копии)", "{0} ta mahalliy nusxa, eng yangisi {1} oldin ({2}) - kunlik nusxalar oʻchirilgan (Sozlamalar > Zaxira nusxalar)"],
    "{0} min": ["{0} мин", "{0} daq"],
    "{0} min ago": ["{0} мин назад", "{0} daq oldin"],
    "{0} must be a number": ["{0} должно быть числом", "{0} raqam boʻlishi kerak"],
    "{0} must be an IPv4 address in {1}": ["{0} должен быть IPv4-адресом в {1}", "{0} {1} dagi IPv4 manzil boʻlishi kerak"],
    "{0} not found": ["{0} не найден", "{0} topilmadi"],
    "{0} overlaps WireGuard tunnel {1}": ["{0} пересекается с туннелем WireGuard {1}", "{0} WireGuard tunneli {1} bilan kesishadi"],
    "{0} overlaps subnet {1} on VNet {2}": ["{0} пересекается с подсетью {1} на VNet {2}", "{0} {2} VNet dagi {1} quyi tarmogʻi bilan kesishadi"],
    "{0} overlaps the host network on {1} - pick another subnet": ["{0} пересекается с сетью хоста на {1} - выберите другую подсеть", "{0} {1} dagi xost tarmogʻi bilan kesishadi - boshqa quyi tarmoq tanlang"],
    "{0} overlaps the host network {1} on {2}": ["{0} пересекается с сетью хоста {1} на {2}", "{0} {2} dagi {1} xost tarmogʻi bilan kesishadi"],
    "{0} overlaps tunnel {1}": ["{0} пересекается с туннелем {1}", "{0} {1} tunneli bilan kesishadi"],
    "{0} public · WAN": ["{0} публичный · WAN", "{0} ommaviy · WAN"],
    "{0} rule": ["правил: {0}", "{0} ta qoida"],
    "{0} rule · {1} off": ["правил: {0} · выключено: {1}", "{0} ta qoida · {1} ta oʻchirilgan"],
    "{0} rules": ["правил: {0}", "{0} ta qoida"],
    "{0} rules · {1} off": ["правил: {0} · выключено: {1}", "{0} ta qoida · {1} ta oʻchirilgan"],
    "{0} rules, {1} domains, {2} tunnels": ["правил: {0}, доменов: {1}, туннелей: {2}", "{0} ta qoida, {1} ta domen, {2} ta tunnel"],
    "{0} via {1}": ["{0} через {1}", "{0} {1} orqali"],
    "{0} via {1}:80 answered {2} instead of the challenge": ["{0} через {1}:80 ответил {2} вместо challenge", "{0} {1}:80 orqali challenge oʻrniga {2} javob berdi"],
    "{0} {1} (CT, {2})": ["{0} {1} (CT, {2})", "{0} {1} (CT, {2})"],
    "{0} {1} (VM, {2})": ["{0} {1} (VM, {2})", "{0} {1} (VM, {2})"],
    "{0} {1} every {2} s.": ["{0} {1} каждые {2} с.", "{0} {1} har {2} s."],
    "{0} {1} is not a usable address in {2}": ["{0} {1} не является пригодным адресом в {2}", "{0} {1} {2} da yaroqli manzil emas"],
    "{0} {1} · {2} off": ["{0} {1} · выключено: {2}", "{0} {1} · {2} ta oʻchirilgan"],
    "{0} {1} → {2} (disabled). Group: default.": ["{0} {1} → {2} (выключено). Группа: по умолчанию.", "{0} {1} → {2} (oʻchirilgan). Guruh: standart."],
    "{0} {1} → {2} (disabled). Group: {3}.": ["{0} {1} → {2} (выключено). Группа: {3}.", "{0} {1} → {2} (oʻchirilgan). Guruh: {3}."],
    "{0} {1} → {2}. iptables is updated right away. Group: default.": ["{0} {1} → {2}. iptables обновляется сразу. Группа: по умолчанию.", "{0} {1} → {2}. iptables darhol yangilanadi. Guruh: standart."],
    "{0} {1} → {2}. iptables is updated right away. Group: {3}.": ["{0} {1} → {2}. iptables обновляется сразу. Группа: {3}.", "{0} {1} → {2}. iptables darhol yangilanadi. Guruh: {3}."],
    "{0} {1} → {2}:{3} (disabled). Group: default.": ["{0} {1} → {2}:{3} (выключено). Группа: по умолчанию.", "{0} {1} → {2}:{3} (oʻchirilgan). Guruh: standart."],
    "{0} {1} → {2}:{3} (disabled). Group: {4}.": ["{0} {1} → {2}:{3} (выключено). Группа: {4}.", "{0} {1} → {2}:{3} (oʻchirilgan). Guruh: {4}."],
    "{0} {1} → {2}:{3}. iptables is updated right away. Group: default.": ["{0} {1} → {2}:{3}. iptables обновляется сразу. Группа: по умолчанию.", "{0} {1} → {2}:{3}. iptables darhol yangilanadi. Guruh: standart."],
    "{0} {1} → {2}:{3}. iptables is updated right away. Group: {4}.": ["{0} {1} → {2}:{3}. iptables обновляется сразу. Группа: {4}.", "{0} {1} → {2}:{3}. iptables darhol yangilanadi. Guruh: {4}."],
    "{0} {1}s · {2} off": ["{0} {1} · выключено: {2}", "{0} ta {1} · {2} ta oʻchirilgan"],
    "{0} · UDP {1}": ["{0} · UDP {1}", "{0} · UDP {1}"],
    "{0} · UDP {1} · NAT": ["{0} · UDP {1} · NAT", "{0} · UDP {1} · NAT"],
    "{0} · WAN": ["{0} · WAN", "{0} · WAN"],
    "{0} · cert {1}d": ["{0} · сертификат {1} д", "{0} · sertifikat {1} kun"],
    "{0} · every {1}s": ["{0} · каждые {1} с", "{0} · har {1} s"],
    "{0} · failed": ["{0} · ошибка", "{0} · xato"],
    "{0} · {1} banned from it": ["{0} · заблокировано: {1}", "{0} · undan {1} ta bloklangan"],
    "{0} · {1} failed, {2} warnings": ["{0} · ошибок: {1}, предупреждений: {2}", "{0} · {1} ta xato, {2} ta ogohlantirish"],
    "{0} · {1} ms": ["{0} · {1} мс", "{0} · {1} ms"],
    "{0} — IP unknown, type it": ["{0} — IP неизвестен, введите его", "{0} — IP nomaʼlum, uni kiriting"],
    "{0} — IP unknown, type it (no guest agent)": ["{0} — IP неизвестен, введите его (нет гостевого агента)", "{0} — IP nomaʼlum, uni kiriting (guest agent yoʻq)"],
    "{0} — IP unknown, type it ({1})": ["{0} — IP неизвестен, введите его ({1})", "{0} — IP nomaʼlum, uni kiriting ({1})"],
    "{0} → http://{1}:{2}. nginx is reloaded and a certificate is requested if needed.": ["{0} → http://{1}:{2}. nginx перезагружается, при необходимости запрашивается сертификат.", "{0} → http://{1}:{2}. nginx qayta yuklanadi va kerak boʻlsa sertifikat soʻraladi."],
    "{0} → http://{1}:{2}. nginx is reloaded.": ["{0} → http://{1}:{2}. nginx перезагружается.", "{0} → http://{1}:{2}. nginx qayta yuklanadi."],
    "{0} → https://{1}:{2}. nginx is reloaded and a certificate is requested if needed.": ["{0} → https://{1}:{2}. nginx перезагружается, при необходимости запрашивается сертификат.", "{0} → https://{1}:{2}. nginx qayta yuklanadi va kerak boʻlsa sertifikat soʻraladi."],
    "{0} → https://{1}:{2}. nginx is reloaded.": ["{0} → https://{1}:{2}. nginx перезагружается.", "{0} → https://{1}:{2}. nginx qayta yuklanadi."],
    "{0}, UDP {1} (disabled).": ["{0}, UDP {1} (выключено).", "{0}, UDP {1} (oʻchirilgan)."],
    "{0}, UDP {1}. Only an address change restarts the tunnel; other changes are applied while it runs.": ["{0}, UDP {1}. Туннель перезапускается только при смене адреса; остальные изменения применяются на работающем туннеле.", "{0}, UDP {1}. Tunnel faqat manzil oʻzgarganda qayta ishga tushadi; boshqa oʻzgarishlar ishlab turgan tunnelda qoʻllanadi."],
    "{0}. Needs: apt install {1}": ["{0}. Требуется: apt install {1}", "{0}. Kerak: apt install {1}"],
    "{0}. The current state is saved first, so you can undo it.": ["{0}. Сначала сохраняется текущее состояние, поэтому это можно отменить.", "{0}. Avval joriy holat saqlanadi, shuning uchun buni bekor qilish mumkin."],
    "{0}: a duration like 10m, 1h, 1d (or -1 = forever for the ban time)": ["{0}: длительность вида 10m, 1h, 1d (или -1 = навсегда для времени бана)", "{0}: 10m, 1h, 1d kabi davomiylik (yoki bloklash vaqti uchun -1 = abadiy)"],
    "{0}: expires in {1} days": ["{0}: истекает через {1} дн.", "{0}: {1} kundan keyin tugaydi"],
    "{0}: invalid value": ["{0}: недопустимое значение", "{0}: notoʻgʻri qiymat"],
    "{0}: no certificate yet": ["{0}: сертификата пока нет", "{0}: hali sertifikat yoʻq"],
    "{0}: {1} is required": ["{0}: требуется {1}", "{0}: {1} talab qilinadi"],
    "{0}: {1} open of {2} scanned": ["{0}: открыто {1} из {2} просканированных", "{0}: {2} ta skanerlangandan {1} tasi ochiq"],
    "{0}=; Path=/; Max-Age=0{1}": ["{0}=; Path=/; Max-Age=0{1}", "{0}=; Path=/; Max-Age=0{1}"],
    "{0}={1}; Path=/; HttpOnly; SameSite=Strict{2}": ["{0}={1}; Path=/; HttpOnly; SameSite=Strict{2}", "{0}={1}; Path=/; HttpOnly; SameSite=Strict{2}"],
    "~90 common ports": ["~90 распространённых портов", "~90 ta keng tarqalgan port"],
    "· NAT": ["· NAT", "· NAT"],
    "· PVE {0}": ["· PVE {0}", "· PVE {0}"],
    "· SDN IPAM": ["· SDN IPAM", "· SDN IPAM"],
    "· WAN": ["· WAN", "· WAN"],
    "· cert {0}d": ["· сертификат {0} д", "· sertifikat {0} kun"],
    "· checked {0}": ["· проверено {0}", "· tekshirildi {0}"],
    "· cloud-init": ["· cloud-init", "· cloud-init"],
    "· config": ["· конфиг", "· konfiguratsiya"],
    "· from ARP": ["· из ARP", "· ARP dan"],
    "· latest v{0} ({1})": ["· последняя v{0} ({1})", "· oxirgi v{0} ({1})"],
    "· not checked yet": ["· ещё не проверено", "· hali tekshirilmagan"],
    "· up to date": ["· актуальная версия", "· eng soʻnggi versiya"],
    "· {0} banned from it": ["· заблокировано: {0}", "· undan {0} ta bloklangan"],
    "· {0} off": ["· выключено: {0}", "· {0} ta oʻchirilgan"],
    "— no guests found —": ["— гостевые системы не найдены —", "— mehmon tizimlar topilmadi —"],
    "— pick a guest to fill its IP —": ["— выберите гостя, чтобы подставить его IP —", "— IP manzilini toʻldirish uchun mehmonni tanlang —"],
    "▸ default": ["▸ по умолчанию", "▸ standart"],
    "▾ default": ["▾ по умолчанию", "▾ standart"],
    "Client IP": ["IP клиента", "Mijoz IP manzili"],
    "- how the guest learns the visitor's IP address.": ["- как гостевая система узнаёт IP-адрес посетителя.", "- mehmon tizim tashrifchining IP manzilini qanday bilishi."],
    "append the client IP (standard)": ["добавить IP клиента (стандартно)", "mijoz IP manzilini qoʻshish (standart)"],
    "only the client IP (can't be faked)": ["только IP клиента (нельзя подделать)", "faqat mijoz IP manzili (soxtalashtirib boʻlmaydi)"],
    "don't send": ["не отправлять", "yubormaslik"],
    "Send X-Real-IP": ["Отправлять X-Real-IP", "X-Real-IP yuborish"],
    "Also send the client IP as": ["Также отправлять IP клиента в заголовке", "Mijoz IP manzilini quyidagi sarlavhada ham yuborish"],
    "optional, e.g. True-Client-IP": ["необязательно, например True-Client-IP", "ixtiyoriy, masalan True-Client-IP"],
    "Trusted proxies in front of this host": ["Доверенные прокси перед этим хостом", "Ushbu xost oldidagi ishonchli proksilar"],
    "optional, e.g. 10.20.0.2 192.0.2.0/24": ["необязательно, например 10.20.0.2 192.0.2.0/24", "ixtiyoriy, masalan 10.20.0.2 192.0.2.0/24"],
    "Their header with the client IP": ["Их заголовок с IP клиента", "Ulardagi mijoz IP sarlavhasi"],
    "Requests from these proxies are taken to come from the IP in that header - for the guest, the logs and \"Allowed sources\". Only list proxies you control: anyone else could fake their IP.": ["Запросы от этих прокси считаются пришедшими с IP из этого заголовка - для гостевой системы, журналов и \"Разрешённых источников\". Указывайте только свои прокси: любой другой сможет подделать свой IP.", "Ushbu proksilardan kelgan soʻrovlar shu sarlavhadagi IP dan kelgan deb hisoblanadi - mehmon tizim, jurnallar va \"Ruxsat etilgan manbalar\" uchun. Faqat oʻzingiz boshqaradigan proksilarni kiriting: boshqa har kim oʻz IP manzilini soxtalashtirishi mumkin."],
    "behind proxy": ["за прокси", "proksi ortida"],
    "client IP from {0} of {1}": ["IP клиента из {0} от {1}", "{1} ning {0} sarlavhasidan mijoz IP"],
    "X-Forwarded-For must be append, replace or off": ["X-Forwarded-For: append, replace или off", "X-Forwarded-For: append, replace yoki off boʻlishi kerak"],
    "extra client IP header: a header name like True-Client-IP or CF-Connecting-IP (not Host, X-Real-IP, X-Forwarded-For ...)": ["дополнительный заголовок с IP клиента: имя заголовка, например True-Client-IP или CF-Connecting-IP (не Host, X-Real-IP, X-Forwarded-For ...)", "qoʻshimcha mijoz IP sarlavhasi: True-Client-IP yoki CF-Connecting-IP kabi sarlavha nomi (Host, X-Real-IP, X-Forwarded-For ... emas)"],
    "invalid trusted proxy '{0}' (IP or CIDR)": ["неверный доверенный прокси '{0}' (IP или CIDR)", "notoʻgʻri ishonchli proksi '{0}' (IP yoki CIDR)"],
    "trusting every address would let anyone fake their IP - list only your proxies' IPs": ["доверие всем адресам позволит любому подделать свой IP - укажите только IP своих прокси", "barcha manzillarga ishonish har kimga IP manzilini soxtalashtirish imkonini beradi - faqat proksilaringiz IP manzillarini kiriting"],
    "header of the trusted proxies: a header name like X-Forwarded-For or X-Real-IP": ["заголовок доверенных прокси: имя заголовка, например X-Forwarded-For или X-Real-IP", "ishonchli proksilar sarlavhasi: X-Forwarded-For yoki X-Real-IP kabi sarlavha nomi"],
    "with 'Behind Cloudflare' the client IP comes from CF-Connecting-IP - set the trusted proxies' header to CF-Connecting-IP, or turn one of them off": ["с опцией 'За Cloudflare' IP клиента берётся из CF-Connecting-IP - укажите для доверенных прокси заголовок CF-Connecting-IP или выключите одно из двух", "'Cloudflare ortida' yoqilganda mijoz IP CF-Connecting-IP dan olinadi - ishonchli proksilar sarlavhasini CF-Connecting-IP qiling yoki ulardan birini oʻchiring"],
    "client IP": ["IP клиента", "mijoz IP manzili"],
    "sent to the guest as {0}": ["передаётся гостевой системе как {0}", "mehmon tizimga {0} sifatida yuboriladi"],
    "sent to the guest as {0} (X-Forwarded-For holds only the client IP)": ["передаётся гостевой системе как {0} (в X-Forwarded-For только IP клиента)", "mehmon tizimga {0} sifatida yuboriladi (X-Forwarded-For da faqat mijoz IP)"],
    "sent to the guest as {0}; taken from {1} when the request comes from {2}": ["передаётся гостевой системе как {0}; берётся из {1}, если запрос приходит от {2}", "mehmon tizimga {0} sifatida yuboriladi; soʻrov {2} dan kelsa, {1} dan olinadi"],
    "sent to the guest as {0} (X-Forwarded-For holds only the client IP); taken from {1} when the request comes from {2}": ["передаётся гостевой системе как {0} (в X-Forwarded-For только IP клиента); берётся из {1}, если запрос приходит от {2}", "mehmon tizimga {0} sifatida yuboriladi (X-Forwarded-For da faqat mijoz IP); soʻrov {2} dan kelsa, {1} dan olinadi"],
    "not sent to the guest": ["не передаётся гостевой системе", "mehmon tizimga yuborilmaydi"],
    "not sent to the guest; taken from {0} when the request comes from {1}": ["не передаётся гостевой системе; берётся из {0}, если запрос приходит от {1}", "mehmon tizimga yuborilmaydi; soʻrov {1} dan kelsa, {0} dan olinadi"],
    # port rules: client IP modes, PROXY protocol
    "{0} entries in {1}: {2}": ["Записей {0} в {1}: {2}", "{1} dagi {0} yozuvlari: {2}"],
    "client IP mode must be one of: {0}": ["режим IP клиента должен быть одним из: {0}", "mijoz IP rejimi quyidagilardan biri boʻlishi kerak: {0}"],
    "PROXY protocol works with TCP only - set the protocol to TCP": ["PROXY protocol работает только с TCP - выберите протокол TCP", "PROXY protocol faqat TCP bilan ishlaydi - protokolni TCP qilib belgilang"],
    "PROXY protocol rules can't be limited to an interface - leave the interface empty (use the source filter or the firewall)": ["Правила с PROXY protocol нельзя ограничить интерфейсом - оставьте интерфейс пустым (используйте фильтр источника или фаервол)", "PROXY protocol qoidalarini interfeys bilan cheklab boʻlmaydi - interfeysni boʻsh qoldiring (manba filtri yoki fayrvoldan foydalaning)"],
    "safety: PROXY protocol port {0}": ["безопасность: порт PROXY protocol {0}", "xavfsizlik: PROXY protocol porti {0}"],
    "nginx loads the stream config": ["nginx загружает конфигурацию stream", "nginx stream konfiguratsiyasini yuklaydi"],
    "no - nginx.conf must include /etc/nginx/modules-enabled/*.conf in the main context": ["нет - nginx.conf должен включать /etc/nginx/modules-enabled/*.conf в основном контексте", "yoʻq - nginx.conf asosiy kontekstda /etc/nginx/modules-enabled/*.conf ni oʻz ichiga olishi kerak"],
    "nginx listens on {0}": ["nginx слушает порт {0}", "nginx {0} portini tinglaydi"],
    "PROXY protocol to {0}": ["PROXY protocol к {0}", "{0} ga PROXY protocol"],
    "nginx stream module is not installed (needed for PROXY protocol) - click Install stream module or run: apt install libnginx-mod-stream": ["модуль stream для nginx не установлен (нужен для PROXY protocol) - нажмите «Установить модуль stream» или выполните: apt install libnginx-mod-stream", "nginx stream moduli oʻrnatilmagan (PROXY protocol uchun kerak) - Stream modulini oʻrnatish tugmasini bosing yoki bajaring: apt install libnginx-mod-stream"],
    "nginx stream module": ["модуль stream для nginx", "nginx stream moduli"],
    "built into nginx": ["встроен в nginx", "nginx ichiga oʻrnatilgan"],
    "loaded from modules-enabled": ["загружается из modules-enabled", "modules-enabled dan yuklanadi"],
    "loaded by {0}": ["загружается из {0}", "{0} orqali yuklanadi"],
    "apt-get install libnginx-mod-stream failed: {0}": ["apt-get install libnginx-mod-stream завершился с ошибкой: {0}", "apt-get install libnginx-mod-stream bajarilmadi: {0}"],
    "Show the nginx version in error pages and the Server header": ["Показывать версию nginx на страницах ошибок и в заголовке Server", "nginx versiyasini xato sahifalarida va Server sarlavhasida koʻrsatish"],
    "Off by default: scanners look for hosts that run a known-vulnerable version.": ["По умолчанию выключено: сканеры ищут хосты с версией, у которой есть известные уязвимости.", "Standart holatda oʻchirilgan: skanerlar maʼlum zaifliklari bor versiyadagi xostlarni qidiradi."],
    "TLS session tickets": ["TLS session tickets", "TLS session tickets"],
    "Off by default (CVE-2026-97629: session forgery with tickets). Returning visitors still resume their TLS session through the session cache.": ["По умолчанию выключено (CVE-2026-97629: подделка сессии через tickets). Повторные посетители всё равно возобновляют TLS-сессию через кэш сессий.", "Standart holatda oʻchirilgan (CVE-2026-97629: tickets orqali sessiyani soxtalashtirish). Qayta kelgan tashrifchilar TLS sessiyasini baribir sessiya keshi orqali davom ettiradi."],
    "the nginx version in responses": ["версию nginx в ответах", "javoblarda nginx versiyasini"],
    "nginx security updates": ["обновления безопасности nginx", "nginx xavfsizlik yangilanishlari"],
    "updates available for {0} - run: apt update && apt install --only-upgrade {1}": ["доступны обновления для {0} - выполните: apt update && apt install --only-upgrade {1}", "{0} uchun yangilanishlar bor - bajaring: apt update && apt install --only-upgrade {1}"],
    "none pending (as of the last apt update)": ["ожидающих нет (по данным последнего apt update)", "kutilayotganlari yoʻq (oxirgi apt update boʻyicha)"],
    "nginx advisories": ["бюллетени безопасности nginx", "nginx xavfsizlik bildirishnomalari"],
    "nginx {0}: no known nginx.org advisory for the features pve-gateway uses": ["nginx {0}: нет известных бюллетеней nginx.org для функций, которые использует pve-gateway", "nginx {0}: pve-gateway ishlatadigan funksiyalar uchun nginx.org da maʼlum bildirishnoma yoʻq"],
    "{0} - nginx {1} is in the affected range; {2}": ["{0} - nginx {1} входит в уязвимый диапазон; {2}", "{0} - nginx {1} zaif diapazonga kiradi; {2}"],
    "{0} - nginx {1} is in the affected range; {2} (your distribution may have backported the fix: package {3} - see nginx security updates)": ["{0} - nginx {1} входит в уязвимый диапазон; {2} (ваш дистрибутив мог перенести исправление: пакет {3} - см. обновления безопасности nginx)", "{0} - nginx {1} zaif diapazonga kiradi; {2} (distributivingiz tuzatishni koʻchirgan boʻlishi mumkin: {3} paketi - nginx xavfsizlik yangilanishlariga qarang)"],
    "memory corruption in HTTP/2 flow control (major)": ["повреждение памяти в управлении потоком HTTP/2 (серьёзная)", "HTTP/2 oqim boshqaruvida xotira buzilishi (jiddiy)"],
    "use-after-free in HTTP/2": ["use-after-free в HTTP/2", "HTTP/2 da use-after-free"],
    "infinite loop reading a request body over TLS 1.3 (major)": ["бесконечный цикл при чтении тела запроса по TLS 1.3 (серьёзная)", "TLS 1.3 orqali soʻrov tanasini oʻqishda cheksiz sikl (jiddiy)"],
    "session forgery with TLS session tickets": ["подделка сессии через TLS session tickets", "TLS session tickets orqali sessiyani soxtalashtirish"],
    "SSL upstream injection": ["инъекция в SSL upstream", "SSL upstream ga inyeksiya"],
    "update nginx, or turn HTTP/2 off in Settings > Domains (nginx)": ["обновите nginx или выключите HTTP/2 в Настройки > Домены (nginx)", "nginx ni yangilang yoki Sozlamalar > Domenlar (nginx) da HTTP/2 ni oʻchiring"],
    "update nginx (no configuration workaround)": ["обновите nginx (обойти настройками нельзя)", "nginx ni yangilang (sozlamalar bilan chetlab oʻtib boʻlmaydi)"],
    "update nginx, or turn TLS session tickets off in Settings > Domains (nginx)": ["обновите nginx или выключите TLS session tickets в Настройки > Домены (nginx)", "nginx ni yangilang yoki Sozlamalar > Domenlar (nginx) da TLS session tickets ni oʻchiring"],
    "update nginx (affects domains with an HTTPS upstream)": ["обновите nginx (затрагивает домены с HTTPS-бэкендом)", "nginx ni yangilang (HTTPS upstream boʻlgan domenlarga taʼsir qiladi)"],
    # DNS server
    "DNS server": ["DNS-сервер", "DNS server"],
    "A caching DNS server for guests (pvegw-dns), on the addresses of the bridges you choose. It also answers local names: the records below and the hostnames of native DHCP reservations.": ["Кэширующий DNS-сервер для гостей (pvegw-dns) на адресах выбранных мостов. Он также отвечает на локальные имена: записи ниже и имена хостов из резерваций собственного DHCP.", "Mehmonlar uchun keshlovchi DNS server (pvegw-dns), tanlangan koʻpriklar manzillarida. U mahalliy nomlarga ham javob beradi: quyidagi yozuvlar va oʻz DHCP serveri rezervlaridagi xost nomlari."],
    "Run the DNS server": ["Запустить DNS-сервер", "DNS serverni ishga tushirish"],
    "Listen on": ["Слушать на", "Tinglash joyi"],
    "Upstream DNS servers": ["Вышестоящие DNS-серверы", "Yuqori DNS serverlar"],
    "Cache size (entries)": ["Размер кэша (записей)", "Kesh hajmi (yozuvlar)"],
    "Local domain": ["Локальный домен", "Mahalliy domen"],
    "Answer the hostnames of native DHCP reservations": ["Отвечать на имена хостов из резерваций собственного DHCP", "Oʻz DHCP serveri rezervlaridagi xost nomlariga javob berish"],
    "Conditional forwarding (one per line: domain = server, server)": ["Условная переадресация (по одной в строке: домен = сервер, сервер)", "Shartli yoʻnaltirish (har qatorda bittadan: domen = server, server)"],
    "Local records (one per line: name address)": ["Локальные записи (по одной в строке: имя адрес)", "Mahalliy yozuvlar (har qatorda bittadan: nom manzil)"],
    "Redirect guests' DNS to this server on": ["Перенаправлять DNS гостей на этот сервер на", "Mehmonlarning DNS soʻrovlarini shu serverga yoʻnaltirish:"],
    "Guests on these bridges that ask another DNS server (8.8.8.8, the provider's) get the answer from this one instead.": ["Гости на этих мостах, которые обращаются к другому DNS-серверу (8.8.8.8, серверу провайдера), получат ответ от этого.", "Bu koʻpriklardagi boshqa DNS serverga (8.8.8.8, provayderniki) murojaat qilgan mehmonlar javobni shu serverdan oladi."],
    "Log every query (for troubleshooting, in Debug)": ["Записывать каждый запрос в журнал (для диагностики, в Отладке)", "Har bir soʻrovni jurnalga yozish (nosozliklarni aniqlash uchun, Debug’da)"],
    "Allow on the WAN interface (only behind a firewall: an open resolver is abused for attacks)": ["Разрешить на WAN-интерфейсе (только за файрволом: открытый резолвер используют для атак)", "WAN interfeysida ruxsat berish (faqat fayrvol ortida: ochiq resolver hujumlar uchun ishlatiladi)"],
    "name to look up, e.g. web.lan": ["имя для проверки, например web.lan", "tekshiriladigan nom, masalan web.lan"],
    "Look up": ["Проверить", "Tekshirish"],
    "use this host's DNS server": ["использовать DNS-сервер этого хоста", "shu xostning DNS serverini ishlatish"],
    "no bridge with an IPv4 address": ["нет мостов с IPv4-адресом", "IPv4 manzilli koʻprik yoʻq"],
    "The DNS server is not running": ["DNS-сервер не работает", "DNS server ishlamayapti"],
    "The DNS server can not start while it does - stop it first.": ["Пока это так, DNS-сервер не запустится - сначала остановите его.", "Shunday ekan, DNS server ishga tushmaydi - avval uni toʻxtating."],
    "{0} listens on port 53 on all addresses": ["{0} слушает порт 53 на всех адресах", "{0} barcha manzillarda 53-portni tinglaydi"],
    "Apply the DNS server settings?": ["Применить настройки DNS-сервера?", "DNS server sozlamalarini qoʻllaysizmi?"],
    "Turn the DNS server off?": ["Выключить DNS-сервер?", "DNS serverni oʻchirasizmi?"],
    "DNS server settings": ["настройки DNS-сервера", "DNS server sozlamalari"],
    "DNS server settings must be an object": ["настройки DNS-сервера должны быть объектом", "DNS server sozlamalari obyekt boʻlishi kerak"],
    "invalid interface name {0}": ["неверное имя интерфейса {0}", "notoʻgʻri interfeys nomi {0}"],
    "DNS redirect on {0} needs the DNS server to listen on {1} too": ["для перенаправления DNS на {0} DNS-сервер должен слушать и на {1}", "{0} da DNS yoʻnaltirish uchun DNS server {1} da ham tinglashi kerak"],
    "cache size must be a number": ["размер кэша должен быть числом", "kesh hajmi raqam boʻlishi kerak"],
    "cache size must be 0-10000 entries": ["размер кэша должен быть 0-10000 записей", "kesh hajmi 0-10000 yozuv boʻlishi kerak"],
    "a conditional forward must be an object": ["условная переадресация должна быть объектом", "shartli yoʻnaltirish obyekt boʻlishi kerak"],
    "conditional forward {0}: give at least one server": ["условная переадресация {0}: укажите хотя бы один сервер", "{0} shartli yoʻnaltirishi: kamida bitta server kiriting"],
    "conditional forward {0} is listed twice": ["условная переадресация {0} указана дважды", "{0} shartli yoʻnaltirishi ikki marta koʻrsatilgan"],
    "a host record must be an object": ["запись хоста должна быть объектом", "xost yozuvi obyekt boʻlishi kerak"],
    "host record {0}: {1} is not an IP address": ["запись хоста {0}: {1} - не IP-адрес", "{0} xost yozuvi: {1} IP manzil emas"],
    "choose at least one bridge the DNS server listens on": ["выберите хотя бы один мост, на котором слушает DNS-сервер", "DNS server tinglaydigan kamida bitta koʻprikni tanlang"],
    "bridge {0} has no IPv4 address to listen on": ["у моста {0} нет IPv4-адреса, на котором можно слушать", "{0} koʻprigida tinglash uchun IPv4 manzil yoʻq"],
    "{0} is the WAN interface - a DNS server there answers the internet (open resolver, used for attacks); tick \"Allow on the WAN interface\" only if a firewall limits it": ["{0} - WAN-интерфейс: DNS-сервер там отвечает всему интернету (открытый резолвер, его используют для атак); отметьте «Разрешить на WAN-интерфейсе», только если доступ ограничен файрволом", "{0} - WAN interfeysi: u yerdagi DNS server butun internetga javob beradi (ochiq resolver, hujumlar uchun ishlatiladi); faqat fayrvol cheklasa «WAN interfeysida ruxsat berish»ni belgilang"],
    "{0} is this DNS server itself - it would ask itself in a loop": ["{0} - это сам DNS-сервер: он будет спрашивать сам себя по кругу", "{0} - bu DNS serverning oʻzi: u oʻziga aylana boʻylab murojaat qiladi"],
    "{0}: {1} is not an IP address (optionally with #port, e.g. 10.0.0.53#5353)": ["{0}: {1} - не IP-адрес (можно с #портом, например 10.0.0.53#5353)", "{0}: {1} IP manzil emas (#port bilan boʻlishi mumkin, masalan 10.0.0.53#5353)"],
    "{0}: invalid port in {1}": ["{0}: неверный порт в {1}", "{0}: {1} da notoʻgʻri port"],
    "{0}: {1} is not a valid DNS name": ["{0}: {1} - неверное DNS-имя", "{0}: {1} notoʻgʻri DNS nomi"],
    "upstream": ["вышестоящий сервер", "yuqori server"],
    "local domain": ["локальный домен", "mahalliy domen"],
    "conditional forward": ["условная переадресация", "shartli yoʻnaltirish"],
    "conditional forward {0}": ["условная переадресация {0}", "{0} shartli yoʻnaltirishi"],
    "host record": ["запись хоста", "xost yozuvi"],
    "the DNS server is not running": ["DNS-сервер не работает", "DNS server ishlamayapti"],
    "no answer from {0}: {1}": ["нет ответа от {0}: {1}", "{0} dan javob yoʻq: {1}"],
    "invalid answer from {0}": ["неверный ответ от {0}", "{0} dan notoʻgʻri javob"],
    "server failure": ["сбой сервера", "server xatosi"],
    "no such name": ["нет такого имени", "bunday nom yoʻq"],
    "error {0}": ["ошибка {0}", "xato {0}"],
    "{0} listens on port 53 on all addresses - stop it, or make it listen on specific addresses (for systemd-resolved its stub on 127.0.0.53 is fine)": ["{0} слушает порт 53 на всех адресах - остановите его или настройте на конкретные адреса (для systemd-resolved его заглушка на 127.0.0.53 не мешает)", "{0} barcha manzillarda 53-portni tinglaydi - uni toʻxtating yoki aniq manzillarda tinglashga sozlang (systemd-resolved’ning 127.0.0.53 dagi stub’i xalaqit bermaydi)"],
    "{0} already answers DNS on {1} - stop it first": ["{0} уже отвечает на DNS на {1} - сначала остановите его", "{0} allaqachon {1} da DNS’ga javob bermoqda - avval uni toʻxtating"],
    "the DNS server did not start ({0})": ["DNS-сервер не запустился ({0})", "DNS server ishga tushmadi ({0})"],
    "the DNS server did not start ({0}): {1}": ["DNS-сервер не запустился ({0}): {1}", "DNS server ishga tushmadi ({0}): {1}"],
    "the instance is {0} - see Debug > DNS server; journal: {1}": ["экземпляр в состоянии {0} - см. Отладка > DNS-сервер; журнал: {1}", "nusxa holati: {0} - Debug > DNS server ga qarang; jurnal: {1}"],
    "none of {0} has an IPv4 address - guests can't reach it": ["ни у одного из {0} нет IPv4-адреса - гости не могут до него достучаться", "{0} ning hech birida IPv4 manzil yoʻq - mehmonlar unga ulana olmaydi"],
    "answers on {0}; proxmox.com -> {1}": ["отвечает на {0}; proxmox.com -> {1}", "{0} da javob beradi; proxmox.com -> {1}"],
    "answers on {0}, but proxmox.com gives: {1} - check the upstream servers": ["отвечает на {0}, но для proxmox.com: {1} - проверьте вышестоящие серверы", "{0} da javob beradi, lekin proxmox.com uchun: {1} - yuqori serverlarni tekshiring"],
    "running, but {0} - check the firewall and the listen addresses": ["работает, но {0} - проверьте файрвол и адреса, на которых он слушает", "ishlayapti, lekin {0} - fayrvol va tinglash manzillarini tekshiring"],
    "DNS server: port 53": ["DNS-сервер: порт 53", "DNS server: 53-port"],
    # Extra bridge addresses
    "Bridge addresses": ["Адреса мостов", "Koʻprik manzillari"],
    "+ Address": ["+ Адрес", "+ Manzil"],
    "Extra IPv4 addresses on existing bridges - for example a second guest network on vmbr1 or another public IP on vmbr0. Only that address is added or removed; networking is never restarted and /etc/network/interfaces is not edited.": ["Дополнительные IPv4-адреса на существующих мостах - например, вторая сеть гостей на vmbr1 или ещё один публичный IP на vmbr0. Добавляется или удаляется только этот адрес; сеть не перезапускается, /etc/network/interfaces не редактируется.", "Mavjud koʻpriklardagi qoʻshimcha IPv4 manzillar - masalan, vmbr1 da ikkinchi mehmon tarmogʻi yoki vmbr0 da yana bir ommaviy IP. Faqat shu manzil qoʻshiladi yoki olib tashlanadi; tarmoq qayta ishga tushirilmaydi va /etc/network/interfaces tahrirlanmaydi."],
    "Bridge address": ["Адрес моста", "Koʻprik manzili"],
    "New bridge address": ["Новый адрес моста", "Yangi koʻprik manzili"],
    "Edit bridge address": ["Изменить адрес моста", "Koʻprik manzilini tahrirlash"],
    "Address / prefix length": ["Адрес / длина префикса", "Manzil / prefiks uzunligi"],
    "optional, e.g. lab network": ["необязательно, например lab network", "ixtiyoriy, masalan lab network"],
    "Add even if another device answers for this address (ARP)": ["Добавить, даже если другое устройство отвечает на этот адрес (ARP)", "Boshqa qurilma bu manzilga javob bersa ham qoʻshish (ARP)"],
    "Removing or changing an address, or adding one on the WAN bridge, must be confirmed within 60 s, or it is reverted.": ["Удаление или изменение адреса, а также добавление адреса на WAN-мост нужно подтвердить за 60 с, иначе оно будет отменено.", "Manzilni olib tashlash yoki oʻzgartirish, shuningdek WAN koʻprigiga manzil qoʻshishni 60 soniya ichida tasdiqlash kerak, aks holda u bekor qilinadi."],
    "Apply the bridge address?": ["Применить адрес моста?", "Koʻprik manzilini qoʻllaysizmi?"],
    "Remove this address from the bridge?": ["Убрать этот адрес с моста?", "Bu manzilni koʻprikdan olib tashlaysizmi?"],
    "It takes effect now. Confirm within 60 s, or the previous addresses come back.": ["Изменение вступает в силу сразу. Подтвердите его за 60 с, иначе вернутся прежние адреса.", "Oʻzgarish darhol kuchga kiradi. Uni 60 soniya ichida tasdiqlang, aks holda oldingi manzillar qaytadi."],
    "The new bridge addresses are active.": ["Новые адреса мостов активны.", "Yangi koʻprik manzillari faol."],
    "Not written to {0}": ["Не записано в {0}", "{0} ga yozilmadi"],
    "missing": ["отсутствует", "yoʻq"],
    "in use": ["используется", "ishlatilmoqda"],
    "this page": ["эта страница", "shu sahifa"],
    "you opened this page through this address": ["вы открыли эту страницу через этот адрес", "bu sahifani shu manzil orqali ochgansiz"],
    "kept after reboot": ["сохранится после перезагрузки", "qayta yuklashdan keyin saqlanadi"],
    "not in ifquery": ["нет в ifquery", "ifquery da yoʻq"],
    "listed by ifquery": ["есть в выводе ifquery", "ifquery roʻyxatida bor"],
    "not listed by ifquery - pve-gateway re-adds it at start": ["нет в выводе ifquery - pve-gateway добавляет его при запуске", "ifquery roʻyxatida yoʻq - pve-gateway uni ishga tushganda qayta qoʻshadi"],
    "bridge address must be an object": ["адрес моста должен быть объектом", "koʻprik manzili obyekt boʻlishi kerak"],
    "bridge address not found": ["адрес моста не найден", "koʻprik manzili topilmadi"],
    "choose the bridge, e.g. vmbr1": ["выберите мост, например vmbr1", "koʻprikni tanlang, masalan vmbr1"],
    "address must look like 10.10.20.1/24 (address/prefix length)": ["адрес должен выглядеть как 10.10.20.1/24 (адрес/длина префикса)", "manzil 10.10.20.1/24 koʻrinishida boʻlishi kerak (manzil/prefiks uzunligi)"],
    "give the prefix length too, e.g. 10.10.20.1/24": ["укажите и длину префикса, например 10.10.20.1/24", "prefiks uzunligini ham kiriting, masalan 10.10.20.1/24"],
    "{0} is not usable as a host address": ["{0} нельзя использовать как адрес хоста", "{0} ni xost manzili sifatida ishlatib boʻlmaydi"],
    "{0} is the network or broadcast address of {1}": ["{0} - адрес сети или широковещательный адрес {1}", "{0} - {1} ning tarmoq yoki broadcast manzili"],
    "{0} is already added (on {1})": ["{0} уже добавлен (на {1})", "{0} allaqachon qoʻshilgan ({1} da)"],
    "{0} is already an address of {1}": ["{0} уже является адресом {1}", "{0} allaqachon {1} manzili"],
    "{0} overlaps {1} on {2} - use another network (two interfaces with one network break routing)": ["{0} пересекается с {1} на {2} - возьмите другую сеть (одна сеть на двух интерфейсах ломает маршрутизацию)", "{0} {2} dagi {1} bilan kesishadi - boshqa tarmoq oling (ikki interfeysda bitta tarmoq marshrutlashni buzadi)"],
    "{0} is already used by {1} on {2} - tick \"Add even if another device answers\" only if that device is gone": ["{0} уже использует {1} на {2} - отметьте «Добавить, даже если другое устройство отвечает», только если этого устройства больше нет", "{0} ni {2} da allaqachon {1} ishlatmoqda - «Boshqa qurilma javob bersa ham qoʻshish»ni faqat u qurilma endi yoʻq boʻlsa belgilang"],
    "you opened this page through {0} - open it through another address first": ["вы открыли эту страницу через {0} - сначала откройте её через другой адрес", "bu sahifani {0} orqali ochgansiz - avval uni boshqa manzil orqali oching"],
    "{0} can't be removed: {1}": ["{0} нельзя убрать: {1}", "{0} ni olib tashlab boʻlmaydi: {1}"],
    "it is the gateway of DHCP on {0} - change that first": ["это шлюз DHCP на {0} - сначала измените его", "bu {0} dagi DHCP shlyuzi - avval uni oʻzgartiring"],
    "outbound NAT {0} uses it as SNAT address - change that first": ["исходящий NAT {0} использует его как адрес SNAT - сначала измените его", "{0} chiquvchi NAT uni SNAT manzili sifatida ishlatadi - avval uni oʻzgartiring"],
    "cannot add {0} to {1}: {2}": ["не удалось добавить {0} на {1}: {2}", "{0} ni {1} ga qoʻshib boʻlmadi: {2}"],
    "cannot remove {0} from {1}: {2}": ["не удалось убрать {0} с {1}: {2}", "{0} ni {1} dan olib tashlab boʻlmadi: {2}"],
    "{0} exists and was not written by pve-gateway - move it away first": ["{0} существует и записан не pve-gateway - сначала перенесите его", "{0} mavjud va uni pve-gateway yozmagan - avval uni boshqa joyga koʻchiring"],
    "not on the bridge after the apply: {0}": ["после применения нет на мосту: {0}", "qoʻllangandan keyin koʻprikda yoʻq: {0}"],
    "ifupdown2 is not installed - pve-gateway re-adds the addresses when it starts": ["ifupdown2 не установлен - pve-gateway добавляет адреса при запуске", "ifupdown2 oʻrnatilmagan - pve-gateway manzillarni ishga tushganda qoʻshadi"],
    "/etc/network/interfaces does not include interfaces.d - add this line at the end: source /etc/network/interfaces.d/*": ["/etc/network/interfaces не подключает interfaces.d - добавьте в конец строку: source /etc/network/interfaces.d/*", "/etc/network/interfaces interfaces.d ni ulamaydi - oxiriga shu qatorni qoʻshing: source /etc/network/interfaces.d/*"],
    "bridge address {0} on {1}": ["адрес моста {0} на {1}", "{1} dagi {0} koʻprik manzili"],
    "missing on the bridge - the watchdog adds it back within 5 minutes; if it keeps disappearing, check the bridge in Proxmox (System > Network)": ["отсутствует на мосту - watchdog вернёт его в течение 5 минут; если он пропадает снова, проверьте мост в Proxmox (Система > Сеть)", "koʻprikda yoʻq - watchdog uni 5 daqiqa ichida qaytaradi; yana yoʻqolsa, koʻprikni Proxmox’da tekshiring (System > Network)"],
    "active, but ifquery {0} does not list it - ifupdown2 did not merge {1}; pve-gateway still adds it at every start": ["активен, но ifquery {0} его не показывает - ifupdown2 не объединил {1}; pve-gateway всё равно добавляет его при каждом запуске", "faol, lekin ifquery {0} uni koʻrsatmaydi - ifupdown2 {1} ni birlashtirmadi; pve-gateway baribir uni har safar ishga tushganda qoʻshadi"],
    "active; {0}": ["активен; {0}", "faol; {0}"],
    "active and in {0}": ["активен и записан в {0}", "faol va {0} da bor"],
    # Native DHCP
    "Native DHCP": ["Собственный DHCP", "Oʻz DHCP serveri"],
    "Native DHCP (settings and reservations)": ["Собственный DHCP (настройки и резервации)", "Oʻz DHCP serveri (sozlamalar va rezervlar)"],
    "+ DHCP on a bridge": ["+ DHCP на мосту", "+ Koʻprikda DHCP"],
    "DHCP on a bridge": ["DHCP на мосту", "Koʻprikda DHCP"],
    "DHCP on {0}": ["DHCP на {0}", "{0} da DHCP"],
    "DHCP for guests on an ordinary Linux bridge, without SDN: pve-gateway runs one dnsmasq per bridge (pvegw-dhcp@<bridge>, DHCP only). A reservation always gives a guest's MAC address the same IP.": ["DHCP для гостей на обычном Linux-мосту, без SDN: pve-gateway запускает отдельный dnsmasq на каждый мост (pvegw-dhcp@<мост>, только DHCP). Резервация всегда выдаёт MAC-адресу гостя один и тот же IP.", "SDN’siz oddiy Linux koʻprigidagi mehmonlar uchun DHCP: pve-gateway har bir koʻprik uchun alohida dnsmasq ishga tushiradi (pvegw-dhcp@<koʻprik>, faqat DHCP). Rezerv mehmonning MAC manziliga doim bir xil IP beradi."],
    "Bridge": ["Мост", "Koʻprik"],
    "Range start": ["Начало диапазона", "Diapazon boshi"],
    "Range end": ["Конец диапазона", "Diapazon oxiri"],
    "Gateway for clients": ["Шлюз для клиентов", "Mijozlar uchun shlyuz"],
    "the bridge's address": ["адрес моста", "koʻprik manzili"],
    "DNS servers for clients": ["DNS-серверы для клиентов", "Mijozlar uchun DNS serverlar"],
    "Lease time": ["Время аренды", "Ijara muddati"],
    "optional, e.g. lan": ["необязательно, например lan", "ixtiyoriy, masalan lan"],
    "Excluded addresses (one address or range a-b per line)": ["Исключённые адреса (адрес или диапазон a-b, по одному в строке)", "Chiqarib tashlangan manzillar (har qatorda bitta manzil yoki a-b diapazon)"],
    "Only guests with a reservation get an address": ["Адрес получают только гости с резервацией", "Faqat rezervi bor mehmonlar manzil oladi"],
    "Allow on the WAN interface (this would answer DHCP requests from the provider's network)": ["Разрешить на WAN-интерфейсе (будут обслуживаться DHCP-запросы из сети провайдера)", "WAN interfeysida ruxsat berish (provayder tarmogʻidan kelgan DHCP soʻrovlariga javob beriladi)"],
    "Another DHCP server on the same network (a router VM, the provider's box) would hand out addresses too - use Check for other DHCP servers after saving.": ["Другой DHCP-сервер в той же сети (VM-роутер, устройство провайдера) тоже будет раздавать адреса - после сохранения используйте «Найти другие DHCP-серверы».", "Shu tarmoqdagi boshqa DHCP server (router VM, provayder qurilmasi) ham manzil tarqatadi - saqlagandan keyin «Boshqa DHCP serverlarni tekshirish»dan foydalaning."],
    "Reservation": ["Резервация", "Rezerv"],
    "New reservation · {0}": ["Новая резервация · {0}", "Yangi rezerv · {0}"],
    "Edit reservation · {0}": ["Изменить резервацию · {0}", "Rezervni tahrirlash · {0}"],
    "Hostname": ["Имя хоста", "Xost nomi"],
    "optional, e.g. web-01": ["необязательно, например web-01", "ixtiyoriy, masalan web-01"],
    "optional, shown here only": ["необязательно, показывается только здесь", "ixtiyoriy, faqat shu yerda koʻrinadi"],
    "no guest on this bridge - type the MAC": ["на этом мосту нет гостей - введите MAC", "bu koʻprikda mehmon yoʻq - MAC ni kiriting"],
    "The guest's own hostname is not changed. A running guest gets the new address when it renews its lease (or after a restart).": ["Имя хоста внутри гостя не меняется. Работающий гость получит новый адрес при продлении аренды (или после перезапуска).", "Mehmonning oʻz xost nomi oʻzgarmaydi. Ishlayotgan mehmon yangi manzilni ijarani yangilaganda (yoki qayta ishga tushganda) oladi."],
    "search IP, MAC, hostname, VM": ["поиск: IP, MAC, имя хоста, VM", "qidiruv: IP, MAC, xost nomi, VM"],
    "Expires": ["Истекает", "Tugaydi"],
    "lease": ["аренда", "ijara"],
    "expired": ["истекла", "muddati oʻtgan"],
    "now {0}": ["сейчас {0}", "hozir {0}"],
    "the guest still uses its old lease until it renews": ["гость использует старую аренду, пока не продлит её", "mehmon ijarani yangilamaguncha eski manzilni ishlatadi"],
    "Reserve": ["Зарезервировать", "Rezervlash"],
    "Release": ["Освободить", "Boʻshatish"],
    "Released": ["Освобождено", "Boʻshatildi"],
    "reserved MACs only": ["только зарезервированные MAC", "faqat rezervlangan MAC"],
    "{0} / {1} leased": ["выдано {0} из {1}", "{1} tadan {0} tasi berilgan"],
    "Check for other DHCP servers": ["Найти другие DHCP-серверы", "Boshqa DHCP serverlarni tekshirish"],
    "Check for other DHCP servers on {0}?": ["Найти другие DHCP-серверы на {0}?", "{0} da boshqa DHCP serverlarni tekshirasizmi?"],
    "Sends one DHCP request from this host on the bridge and lists every server that answers, pve-gateway included. Takes 3 seconds; nothing is changed.": ["Отправляет с этого хоста один DHCP-запрос в мост и показывает все ответившие серверы, включая pve-gateway. Занимает 3 секунды; ничего не меняется.", "Bu xostdan koʻprikka bitta DHCP soʻrovi yuboradi va javob bergan barcha serverlarni, jumladan pve-gateway’ni koʻrsatadi. 3 soniya davom etadi; hech narsa oʻzgarmaydi."],
    "Check": ["Проверить", "Tekshirish"],
    "Checking…": ["Проверка…", "Tekshirilmoqda…"],
    "No DHCP server answered.": ["Ни один DHCP-сервер не ответил.", "Hech bir DHCP server javob bermadi."],
    "{0} (another server!)": ["{0} (другой сервер!)", "{0} (boshqa server!)"],
    "offered {0}": ["предложил {0}", "{0} ni taklif qildi"],
    "No leases or reservations yet.": ["Аренд и резерваций пока нет.", "Hozircha ijara va rezervlar yoʻq."],
    "Apply the DHCP change?": ["Применить изменение DHCP?", "DHCP oʻzgarishini qoʻllaysizmi?"],
    "Save DHCP on {0}?": ["Сохранить DHCP на {0}?", "{0} dagi DHCP ni saqlaysizmi?"],
    "Start DHCP on {0}?": ["Запустить DHCP на {0}?", "{0} da DHCP ni ishga tushirasizmi?"],
    "Stop DHCP on {0} and delete its settings?": ["Остановить DHCP на {0} и удалить его настройки?", "{0} dagi DHCP ni toʻxtatib, sozlamalarini oʻchirasizmi?"],
    "Delete the reservation of {0}?": ["Удалить резервацию {0}?", "{0} rezervini oʻchirasizmi?"],
    "Release the lease of {0}?": ["Освободить аренду {0}?", "{0} ijarasini boʻshatasizmi?"],
    "The address is only freed on the server: the guest keeps using it until it renews. Use it for devices that are gone.": ["Адрес освобождается только на сервере: гость пользуется им, пока не продлит аренду. Подходит для устройств, которых уже нет.", "Manzil faqat serverda boʻshatiladi: mehmon ijarani yangilamaguncha undan foydalanishda davom etadi. Endi yoʻq qurilmalar uchun ishlating."],
    "Runs: apt-get install dnsmasq (the default dnsmasq service is turned off; pve-gateway runs one per bridge).": ["Выполняет: apt-get install dnsmasq (стандартная служба dnsmasq отключается; pve-gateway запускает отдельный экземпляр на каждый мост).", "Bajaradi: apt-get install dnsmasq (standart dnsmasq xizmati oʻchiriladi; pve-gateway har bir koʻprik uchun alohida nusxa ishga tushiradi)."],
    "Click Install dnsmasq (the default dnsmasq service is turned off; pve-gateway runs one per bridge).": ["Нажмите «Установить dnsmasq» (стандартная служба dnsmasq отключается; pve-gateway запускает отдельный экземпляр на каждый мост).", "«dnsmasq ni oʻrnatish»ni bosing (standart dnsmasq xizmati oʻchiriladi; pve-gateway har bir koʻprik uchun alohida nusxa ishga tushiradi)."],
    "{0} listens on UDP 67 on all interfaces": ["{0} слушает UDP 67 на всех интерфейсах", "{0} barcha interfeyslarda UDP 67 ni tinglaydi"],
    "Native DHCP can not start while it does - stop it first.": ["Пока это так, собственный DHCP не запустится - сначала остановите его.", "Shunday ekan, oʻz DHCP serveri ishga tushmaydi - avval uni toʻxtating."],
    "DHCP network must be an object": ["сеть DHCP должна быть объектом", "DHCP tarmogʻi obyekt boʻlishi kerak"],
    "DHCP network not found": ["сеть DHCP не найдена", "DHCP tarmogʻi topilmadi"],
    "reservation must be an object": ["резервация должна быть объектом", "rezerv obyekt boʻlishi kerak"],
    "reservation not found": ["резервация не найдена", "rezerv topilmadi"],
    "reservation {0}: {1} - move or delete it first": ["резервация {0}: {1} - сначала перенесите или удалите её", "{0} rezervi: {1} - avval uni koʻchiring yoki oʻchiring"],
    "MAC address must look like bc:24:11:12:34:56": ["MAC-адрес должен выглядеть как bc:24:11:12:34:56", "MAC manzil bc:24:11:12:34:56 koʻrinishida boʻlishi kerak"],
    "{0} is a multicast MAC address, not a network card": ["{0} - групповой (multicast) MAC-адрес, а не сетевая карта", "{0} multicast MAC manzil, tarmoq kartasi emas"],
    "{0} is not a usable address in {1}": ["{0} нельзя использовать в {1}", "{0} ni {1} da ishlatib boʻlmaydi"],
    "hostname: letters, digits and - only (one label, max 63), e.g. web-01": ["имя хоста: только буквы, цифры и - (одна метка, не больше 63), например web-01", "xost nomi: faqat harflar, raqamlar va - (bitta yorliq, koʻpi bilan 63), masalan web-01"],
    "VM / CT ID must be a number like 100": ["ID VM / CT должен быть числом, например 100", "VM / CT ID raqam boʻlishi kerak, masalan 100"],
    "network device must look like net0": ["сетевое устройство должно выглядеть как net0", "tarmoq qurilmasi net0 koʻrinishida boʻlishi kerak"],
    "{0} is the gateway address": ["{0} - адрес шлюза", "{0} shlyuz manzili"],
    "{0} is the address of {1} itself": ["{0} - адрес самого {1}", "{0} - {1} ning oʻz manzili"],
    "{0} is already reserved for {1}": ["{0} уже зарезервирован за {1}", "{0} allaqachon {1} uchun rezervlangan"],
    "MAC {0} already has a reservation ({1}, {2})": ["у MAC {0} уже есть резервация ({1}, {2})", "MAC {0} da allaqachon rezerv bor ({1}, {2})"],
    "hostname {0} is already used by {1}": ["имя хоста {0} уже использует {1}", "{0} xost nomini allaqachon {1} ishlatmoqda"],
    "choose the bridge the guests are on, e.g. vmbr1": ["выберите мост, на котором находятся гости, например vmbr1", "mehmonlar ulangan koʻprikni tanlang, masalan vmbr1"],
    "the range must go from the lower to the higher address": ["диапазон должен идти от меньшего адреса к большему", "diapazon kichik manzildan kattasiga borishi kerak"],
    "the range is too large (max 65536 addresses)": ["диапазон слишком большой (не больше 65536 адресов)", "diapazon juda katta (koʻpi bilan 65536 manzil)"],
    "bridge {0} has no IPv4 address - give it one in Proxmox (System > Network) first": ["у моста {0} нет IPv4-адреса - сначала задайте его в Proxmox (Система > Сеть)", "{0} koʻprigida IPv4 manzil yoʻq - avval uni Proxmox’da bering (System > Network)"],
    "the range {0}-{1} is not inside a subnet of {2} ({3})": ["диапазон {0}-{1} не входит в подсеть {2} ({3})", "{0}-{1} diapazoni {2} quyi tarmogʻiga kirmaydi ({3})"],
    "the range {0}-{1} is not inside {2}": ["диапазон {0}-{1} не входит в {2}", "{0}-{1} diapazoni {2} ga kirmaydi"],
    "subnet {0} is too small for DHCP": ["подсеть {0} слишком мала для DHCP", "{0} quyi tarmogʻi DHCP uchun juda kichik"],
    "exclusion {0} must be an address or a range a-b inside {1}": ["исключение {0} должно быть адресом или диапазоном a-b внутри {1}", "{0} istisnosi {1} ichidagi manzil yoki a-b diapazon boʻlishi kerak"],
    "the range includes the network or broadcast address of {0}": ["диапазон включает адрес сети или широковещательный адрес {0}", "diapazon {0} ning tarmoq yoki broadcast manzilini oʻz ichiga oladi"],
    "gateway {0} is not in {1}": ["шлюз {0} не входит в {1}", "{0} shlyuzi {1} ga kirmaydi"],
    "lease time like 30m, 12h, 7d or infinite (at least 2m)": ["время аренды вида 30m, 12h, 7d или infinite (не меньше 2m)", "ijara muddati 30m, 12h, 7d yoki infinite koʻrinishida (kamida 2m)"],
    "the range includes {0}, {1} - start after it or add it to the exclusions": ["диапазон включает {0} ({1}) - начните после него или добавьте его в исключения", "diapazon {0} ni ({1}) oʻz ichiga oladi - undan keyin boshlang yoki istisnolarga qoʻshing"],
    "the address of {0}": ["адрес {0}", "{0} manzili"],
    "the exclusions leave no address in the range": ["после исключений в диапазоне не осталось адресов", "istisnolardan keyin diapazonda manzil qolmadi"],
    "{0} is the WAN interface (default route) - DHCP there would answer the provider's network; tick \"Allow on the WAN interface\" only if you are sure": ["{0} - WAN-интерфейс (маршрут по умолчанию): DHCP там будет отвечать сети провайдера; отметьте «Разрешить на WAN-интерфейсе», только если вы уверены", "{0} - WAN interfeysi (standart marshrut): u yerdagi DHCP provayder tarmogʻiga javob beradi; faqat ishonchingiz komil boʻlsa «WAN interfeysida ruxsat berish»ni belgilang"],
    "{0} is an SDN VNet with Proxmox DHCP - manage its DHCP on the SDN part of this tab": ["{0} - VNet SDN с DHCP от Proxmox: управляйте его DHCP в разделе SDN на этой вкладке", "{0} - Proxmox DHCP’li SDN VNet: uning DHCP’sini shu yorliqning SDN qismida boshqaring"],
    "{0} already has a DHCP network ({1}-{2}) - edit that one": ["на {0} уже есть сеть DHCP ({1}-{2}) - измените её", "{0} da allaqachon DHCP tarmogʻi bor ({1}-{2}) - oʻshani tahrirlang"],
    "dnsmasq is not installed - click Install dnsmasq on the Network tab (or run: apt install dnsmasq && systemctl disable --now dnsmasq)": ["dnsmasq не установлен - нажмите «Установить dnsmasq» на вкладке Сеть (или выполните: apt install dnsmasq && systemctl disable --now dnsmasq)", "dnsmasq oʻrnatilmagan - Tarmoq yorligʻida «dnsmasq ni oʻrnatish»ni bosing (yoki bajaring: apt install dnsmasq && systemctl disable --now dnsmasq)"],
    "{0} listens on UDP port 67 on all interfaces - stop it (systemctl disable --now {1}) or bind it to one interface first": ["{0} слушает UDP-порт 67 на всех интерфейсах - остановите его (systemctl disable --now {1}) или сначала привяжите к одному интерфейсу", "{0} barcha interfeyslarda UDP 67-portni tinglaydi - uni toʻxtating (systemctl disable --now {1}) yoki avval bitta interfeysga bogʻlang"],
    "{0} already serves DHCP on {1} - stop it first": ["{0} уже раздаёт DHCP на {1} - сначала остановите его", "{0} allaqachon {1} da DHCP tarqatmoqda - avval uni toʻxtating"],
    "DHCP on {0} did not start ({1})": ["DHCP на {0} не запустился ({1})", "{0} da DHCP ishga tushmadi ({1})"],
    "DHCP on {0} did not start ({1}): {2}": ["DHCP на {0} не запустился ({1}): {2}", "{0} da DHCP ishga tushmadi ({1}): {2}"],
    "no lease for {0} ({1}) on {2}": ["нет аренды для {0} ({1}) на {2}", "{2} da {0} ({1}) uchun ijara yoʻq"],
    "cannot release the lease: {0}": ["не удалось освободить аренду: {0}", "ijarani boʻshatib boʻlmadi: {0}"],
    "cannot probe on {0}: {1} (port 68 in use by a DHCP client on this host?)": ["не удалось проверить на {0}: {1} (порт 68 занят DHCP-клиентом на этом хосте?)", "{0} da tekshirib boʻlmadi: {1} (68-portni shu xostdagi DHCP mijoz band qilganmi?)"],
    "native DHCP: dnsmasq": ["собственный DHCP: dnsmasq", "oʻz DHCP serveri: dnsmasq"],
    "the instance is {0} - see Debug > DHCP {1}; journal: {2}": ["экземпляр в состоянии {0} - см. Отладка > DHCP {1}; журнал: {2}", "nusxa holati: {0} - Debug > DHCP {1} ga qarang; jurnal: {2}"],
    "{0} no longer has an address in {1} - guests get a gateway that does not answer": ["у {0} больше нет адреса в {1} - гости получают шлюз, который не отвечает", "{0} da endi {1} dagi manzil yoʻq - mehmonlar javob bermaydigan shlyuz oladi"],
    "{0}-{1}, {2} of {3} addresses leased, {4} reservation(s)": ["{0}-{1}, выдано адресов: {2} из {3}, резерваций: {4}", "{0}-{1}, {3} tadan {2} ta manzil berilgan, {4} ta rezerv"],
    "{0}-{1}, {2} of {3} addresses leased, {4} reservation(s) - the pool is almost full, make the range larger": ["{0}-{1}, выдано адресов: {2} из {3}, резерваций: {4} - пул почти заполнен, увеличьте диапазон", "{0}-{1}, {3} tadan {2} ta manzil berilgan, {4} ta rezerv - pul deyarli toʻla, diapazonni kattalashtiring"],
    "DHCP on {0}: other DHCP server": ["DHCP на {0}: другой DHCP-сервер", "{0} da DHCP: boshqa DHCP server"],
    "DHCP on {0}: reservations": ["DHCP на {0}: резервирования", "{0} da DHCP: rezervatsiyalar"],
    "DNS server: local names": ["DNS-сервер: локальные имена", "DNS server: mahalliy nomlar"],
    "DHCP on {0}: dnsmasq (user {1}) can't read its reservations: {2} - see Debug > checks": ["DHCP на {0}: dnsmasq (пользователь {1}) не может прочитать резервирования: {2} - см. Отладка > проверки", "{0} da DHCP: dnsmasq ({1} foydalanuvchisi) rezervatsiyalarni oʻqiy olmayapti: {2} - Debug > tekshiruvlarga qarang"],
    "DHCP on {0} was stopped: dnsmasq did not load its reservations ({1})": ["DHCP на {0} остановлен: dnsmasq не загрузил резервирования ({1})", "{0} da DHCP toʻxtatildi: dnsmasq rezervatsiyalarni yuklamadi ({1})"],
    "the DNS server (user {0}) can't read its names: {1} - see Debug > checks": ["DNS-сервер (пользователь {0}) не может прочитать имена: {1} - см. Отладка > проверки", "DNS server ({0} foydalanuvchisi) nomlarni oʻqiy olmayapti: {1} - Debug > tekshiruvlarga qarang"],
    "the DNS server is running without its local names: {0}": ["DNS-сервер работает без локальных имён: {0}", "DNS server mahalliy nomlarsiz ishlayapti: {0}"],
    "dnsmasq (user {0}) can't read {1}: {2} - restart pve-gateway to repair the permissions": ["dnsmasq (пользователь {0}) не может прочитать {1}: {2} - перезапустите pve-gateway, чтобы исправить права", "dnsmasq ({0} foydalanuvchisi) {1} ni oʻqiy olmayapti: {2} - huquqlarni tuzatish uchun pve-gateway ni qayta ishga tushiring"],
    "dnsmasq did not load {0}: {1} - restart pve-gateway to re-apply it": ["dnsmasq не загрузил {0}: {1} - перезапустите pve-gateway, чтобы применить заново", "dnsmasq {0} ni yuklamadi: {1} - qayta qoʻllash uchun pve-gateway ni qayta ishga tushiring"],
    "dnsmasq has not logged loading {0} - restart pve-gateway to be sure it is in use": ["dnsmasq не сообщал о загрузке {0} - перезапустите pve-gateway, чтобы убедиться, что файл используется", "dnsmasq {0} yuklanganini xabar qilmagan - fayl ishlatilayotganiga ishonch hosil qilish uchun pve-gateway ni qayta ishga tushiring"],
    "dnsmasq (user {0}) loaded {1}": ["dnsmasq (пользователь {0}) загрузил {1}", "dnsmasq ({0} foydalanuvchisi) {1} ni yukladi"],
    "dnsmasq files (as user {0})": ["Файлы dnsmasq (от имени пользователя {0})", "dnsmasq fayllari ({0} foydalanuvchisi nomidan)"],
    "DHCP on {0}: DNS": ["DHCP на {0}: DNS", "{0} da DHCP: DNS"],
    "no DNS server for clients - edit the network and add one": ["для клиентов не задан DNS-сервер - измените сеть и добавьте его", "mijozlar uchun DNS server yoʻq - tarmoqni tahrirlab, uni qoʻshing"],
    # DHCP import / export
    "Import…": ["Импорт…", "Import…"],
    "Export…": ["Экспорт…", "Eksport…"],
    "Import": ["Импортировать", "Import qilish"],
    "Import {0}": ["Импортировать {0}", "{0} tasini import qilish"],
    "Download the reservations": ["Скачать резервации", "Rezervlarni yuklab olish"],
    "CSV with leases": ["CSV с арендами", "Ijaralar bilan CSV"],
    "JSON with leases": ["JSON с арендами", "Ijaralar bilan JSON"],
    "dnsmasq (dhcp-host=)": ["dnsmasq (dhcp-host=)", "dnsmasq (dhcp-host=)"],
    "Import reservations": ["Импорт резерваций", "Rezervlarni import qilish"],
    "Import reservations · {0}": ["Импорт резерваций · {0}", "Rezervlarni import qilish · {0}"],
    "From another DHCP server: CSV (with an IP and a MAC column), JSON, XML (also Kerio Control's config export) or dnsmasq (lease file, dhcp-host= lines). Nothing changes until you check the preview and click Import.": ["Из другого DHCP-сервера: CSV (со столбцами IP и MAC), JSON, XML (в том числе экспорт конфигурации Kerio Control) или dnsmasq (файл аренд, строки dhcp-host=). Ничего не меняется, пока вы не проверите предпросмотр и не нажмёте «Импортировать».", "Boshqa DHCP serverdan: CSV (IP va MAC ustunlari bilan), JSON, XML (Kerio Control konfiguratsiya eksporti ham) yoki dnsmasq (ijara fayli, dhcp-host= qatorlari). Oldindan koʻrishni tekshirib, «Import qilish»ni bosmaguningizcha hech narsa oʻzgarmaydi."],
    "File": ["Файл", "Fayl"],
    "Format": ["Формат", "Format"],
    "Format: {0}": ["Формат: {0}", "Format: {0}"],
    "detect automatically": ["определить автоматически", "avtomatik aniqlash"],
    "Only active entries (skip expired, released, declined)": ["Только активные записи (пропустить истёкшие, освобождённые, отклонённые)", "Faqat faol yozuvlar (muddati oʻtgan, boʻshatilgan, rad etilganlarni oʻtkazib yuborish)"],
    "Keep existing reservations (a MAC that already has one is skipped)": ["Сохранить существующие резервации (MAC, у которого она уже есть, пропускается)", "Mavjud rezervlarni saqlash (rezervi bor MAC oʻtkazib yuboriladi)"],
    "Turn leases into reservations (otherwise only static entries are imported)": ["Превратить аренды в резервации (иначе импортируются только статические записи)", "Ijaralarni rezervga aylantirish (aks holda faqat statik yozuvlar import qilinadi)"],
    "Name / guest": ["Имя / гость", "Nom / mehmon"],
    "Why": ["Причина", "Sabab"],
    "add": ["добавить", "qoʻshish"],
    "update": ["заменить", "almashtirish"],
    "unchanged": ["без изменений", "oʻzgarishsiz"],
    "conflict": ["конфликт", "ziddiyat"],
    "skip": ["пропустить", "oʻtkazib yuborish"],
    "Import {0} reservation(s) into {1}?": ["Импортировать резерваций: {0} в {1}?", "{1} ga {0} ta rezervni import qilasizmi?"],
    "A safety backup is taken first (Settings > Backups). dnsmasq reloads its reservations; nothing else changes.": ["Сначала делается страховочный бэкап (Настройки > Бэкапы). dnsmasq перечитывает резервации; больше ничего не меняется.", "Avval himoya bekapi olinadi (Sozlamalar > Bekaplar). dnsmasq rezervlarni qayta oʻqiydi; boshqa hech narsa oʻzgarmaydi."],
    "Imported: {0} new, {1} changed": ["Импортировано: новых {0}, изменённых {1}", "Import qilindi: {0} ta yangi, {1} ta oʻzgargan"],
    "the file is too large (max 2 MB)": ["файл слишком большой (не больше 2 МБ)", "fayl juda katta (koʻpi bilan 2 MB)"],
    "the file is empty": ["файл пустой", "fayl boʻsh"],
    "format must be one of: {0}": ["формат должен быть одним из: {0}", "format quyidagilardan biri boʻlishi kerak: {0}"],
    "format must be csv, json or dnsmasq": ["формат должен быть csv, json или dnsmasq", "format csv, json yoki dnsmasq boʻlishi kerak"],
    "JSON must be a list of entries (or an object with lists)": ["JSON должен быть списком записей (или объектом со списками)", "JSON yozuvlar roʻyxati (yoki roʻyxatli obyekt) boʻlishi kerak"],
    "invalid JSON: {0}": ["неверный JSON: {0}", "notoʻgʻri JSON: {0}"],
    "too many entries (max {0})": ["слишком много записей (не больше {0})", "yozuvlar juda koʻp (koʻpi bilan {0})"],
    "nothing to import - select rows marked add or update": ["нечего импортировать - выберите строки с действием «добавить» или «заменить»", "import qilinadigan narsa yoʻq - «qoʻshish» yoki «almashtirish» belgili qatorlarni tanlang"],
    "row {0} ({1}): {2} - nothing was imported": ["строка {0} ({1}): {2} - ничего не импортировано", "{0}-qator ({1}): {2} - hech narsa import qilinmadi"],
    "XML with a DOCTYPE, entities or processing instructions is refused - export it without them": ["XML с DOCTYPE, сущностями или инструкциями обработки отклоняется - экспортируйте его без них", "DOCTYPE, entity yoki processing instruction’li XML rad etiladi - uni ularsiz eksport qiling"],
    "XML entity &{0}; is refused (only the 5 built-in entities are allowed)": ["XML-сущность &{0}; отклонена (разрешены только 5 встроенных)", "&{0}; XML entity rad etildi (faqat 5 ta oʻrnatilgan entity ruxsat etilgan)"],
    "XML file is too large or too deeply nested": ["XML-файл слишком большой или слишком глубоко вложен", "XML fayl juda katta yoki juda chuqur ichma-ich"],
    "invalid XML near character {0}": ["неверный XML около символа {0}", "{0}-belgi atrofida notoʻgʻri XML"],
    "invalid XML: unexpected </{0}>": ["неверный XML: неожиданный </{0}>", "notoʻgʻri XML: kutilmagan </{0}>"],
    "invalid XML: more than one root element": ["неверный XML: больше одного корневого элемента", "notoʻgʻri XML: bittadan ortiq ildiz element"],
    "invalid XML: text outside the root element": ["неверный XML: текст вне корневого элемента", "notoʻgʻri XML: ildiz elementdan tashqaridagi matn"],
    "invalid XML: no element": ["неверный XML: нет элементов", "notoʻgʻri XML: element yoʻq"],
    "invalid XML: <{0}> is not closed": ["неверный XML: <{0}> не закрыт", "notoʻgʻri XML: <{0}> yopilmagan"],
    "invalid character reference &{0};": ["неверная ссылка на символ &{0};", "notoʻgʻri belgi havolasi &{0};"],
    "state {0} (only active entries)": ["состояние {0} (только активные записи)", "holat: {0} (faqat faol yozuvlar)"],
    "a dynamic lease - tick \"Turn leases into reservations\" to import it": ["динамическая аренда - отметьте «Превратить аренды в резервации», чтобы импортировать её", "dinamik ijara - uni import qilish uchun «Ijaralarni rezervga aylantirish»ni belgilang"],
    "invalid MAC address {0}": ["неверный MAC-адрес {0}", "notoʻgʻri MAC manzil {0}"],
    "invalid IP address {0}": ["неверный IP-адрес {0}", "notoʻgʻri IP manzil {0}"],
    "{0} is outside {1}": ["{0} вне {1}", "{0} {1} dan tashqarida"],
    "{0} is the network or broadcast address": ["{0} - адрес сети или широковещательный адрес", "{0} tarmoq yoki broadcast manzili"],
    "IP {0} is also in row {1}": ["IP {0} есть и в строке {1}", "IP {0} {1}-qatorda ham bor"],
    "MAC {0} is also in row {1}": ["MAC {0} есть и в строке {1}", "MAC {0} {1}-qatorda ham bor"],
    "already reserved": ["уже зарезервирован", "allaqachon rezervlangan"],
    "{0} is reserved for {1}": ["{0} зарезервирован за {1}", "{0} {1} uchun rezervlangan"],
    "this MAC already has a reservation ({0}) - untick \"Keep existing reservations\" to replace it": ["у этого MAC уже есть резервация ({0}) - снимите «Сохранить существующие резервации», чтобы заменить её", "bu MAC’da allaqachon rezerv bor ({0}) - almashtirish uchun «Mavjud rezervlarni saqlash» belgisini olib tashlang"],
    "replaces {0}": ["заменяет {0}", "{0} ni almashtiradi"],
    "replaces {0} ({1})": ["заменяет {0} ({1})", "{0} ({1}) ni almashtiradi"],
    "hostname already used by {0} - imported without it": ["имя хоста уже использует {0} - импортировано без него", "xost nomini allaqachon {0} ishlatmoqda - usiz import qilindi"],
    "the guest's NIC is on {0}, not {1}": ["сетевая карта гостя на {0}, а не на {1}", "mehmonning tarmoq kartasi {1} da emas, {0} da"],
    "{0} is the address of {1}": ["{0} - адрес {1}", "{0} - {1} manzili"],
    # Outbound NAT
    "Outbound NAT": ["Исходящий NAT", "Chiquvchi NAT"],
    "+ NAT rule": ["+ Правило NAT", "+ NAT qoidasi"],
    "New NAT rule": ["Новое правило NAT", "Yangi NAT qoidasi"],
    "Edit NAT rule": ["Изменить правило NAT", "NAT qoidasini tahrirlash"],
    "Guests on a private network reach the internet with this host's address. Masquerade uses the interface's current address, SNAT a fixed one. Traffic inside the network and replies to forwarded ports are left alone.": ["Гости из частной сети выходят в интернет с адресом этого хоста. Masquerade использует текущий адрес интерфейса, SNAT - фиксированный. Трафик внутри сети и ответы на проброшенные порты не затрагиваются.", "Xususiy tarmoqdagi mehmonlar internetga shu xost manzili bilan chiqadi. Masquerade interfeysning joriy manzilini, SNAT esa belgilangan manzilni ishlatadi. Tarmoq ichidagi trafik va yoʻnaltirilgan portlarga javoblar oʻzgarmaydi."],
    "Source network": ["Исходная сеть", "Manba tarmogʻi"],
    "Source network (the guests)": ["Исходная сеть (гости)", "Manba tarmogʻi (mehmonlar)"],
    "Out via": ["Выход через", "Chiqish"],
    "Out via interface": ["Выход через интерфейс", "Chiqish interfeysi"],
    "Address": ["Адрес", "Manzil"],
    "Masquerade": ["Masquerade", "Masquerade"],
    "Masquerade (the interface's address)": ["Masquerade (адрес интерфейса)", "Masquerade (interfeys manzili)"],
    "SNAT (a fixed address)": ["SNAT (фиксированный адрес)", "SNAT (belgilangan manzil)"],
    "SNAT address": ["Адрес SNAT", "SNAT manzili"],
    "New connections": ["Новые соединения", "Yangi ulanishlar"],
    "optional, e.g. guests": ["необязательно, например guests", "ixtiyoriy, masalan guests"],
    "{0} active": ["активно: {0}", "{0} ta faol"],
    "A change on the internet-facing interface must be confirmed within 60 s, or it is reverted.": ["Изменение на интерфейсе в сторону интернета нужно подтвердить за 60 с, иначе оно будет отменено.", "Internetga qaragan interfeysdagi oʻzgarishni 60 soniya ichida tasdiqlash kerak, aks holda u bekor qilinadi."],
    "The new outbound NAT is active.": ["Новый исходящий NAT активен.", "Yangi chiquvchi NAT faol."],
    "Apply the NAT rule?": ["Применить правило NAT?", "NAT qoidasini qoʻllaysizmi?"],
    "Delete this NAT rule?": ["Удалить это правило NAT?", "Bu NAT qoidasini oʻchirasizmi?"],
    "It takes effect now.": ["Изменение вступает в силу сразу.", "Oʻzgarish darhol kuchga kiradi."],
    "It takes effect now. Confirm within 60 s, or the previous NAT rules come back.": ["Изменение вступает в силу сразу. Подтвердите его за 60 с, иначе вернутся прежние правила NAT.", "Oʻzgarish darhol kuchga kiradi. Uni 60 soniya ichida tasdiqlang, aks holda oldingi NAT qoidalari qaytadi."],
    "Other NAT rule for {0}": ["Другое правило NAT для {0}", "{0} uchun boshqa NAT qoidasi"],
    "Other NAT rule for the same traffic: {0}": ["Другое правило NAT для того же трафика: {0}", "Shu trafik uchun boshqa NAT qoidasi: {0}"],
    "{0} - matches the same traffic; the pve-gateway rule runs first, remove the other one if it is not needed": ["{0} - совпадает с тем же трафиком; правило pve-gateway срабатывает первым, удалите другое, если оно не нужно", "{0} - shu trafikka mos keladi; pve-gateway qoidasi birinchi ishlaydi, kerak boʻlmasa boshqasini oʻchiring"],
    "net.ipv4.ip_forward is off": ["net.ipv4.ip_forward выключен", "net.ipv4.ip_forward oʻchiq"],
    "Guests can not reach the internet through this host - click Re-apply on the Ports tab.": ["Гости не могут выйти в интернет через этот хост - нажмите «Применить заново» на вкладке Порты.", "Mehmonlar bu xost orqali internetga chiqa olmaydi - Portlar yorligʻida «Qayta qoʻllash»ni bosing."],
    "outbound NAT {0}": ["исходящий NAT {0}", "chiquvchi NAT {0}"],
    "outbound NAT {0}: other NAT rule": ["исходящий NAT {0}: другое правило NAT", "chiquvchi NAT {0}: boshqa NAT qoidasi"],
    "{0} -> {1} (masquerade)": ["{0} -> {1} (masquerade)", "{0} -> {1} (masquerade)"],
    "{0} -> {1} (SNAT to {2})": ["{0} -> {1} (SNAT на {2})", "{0} -> {1} ({2} ga SNAT)"],
    "interface {0} does not exist - edit the rule on the Network tab": ["интерфейса {0} нет - измените правило на вкладке Сеть", "{0} interfeysi yoʻq - qoidani Tarmoq yorligʻida tahrirlang"],
    "{0} is no longer an address of {1} - SNAT sends packets the network can't answer; edit the rule or switch it to masquerade": ["{0} больше не адрес {1} - SNAT отправляет пакеты, на которые сеть не сможет ответить; измените правило или переключите его на masquerade", "{0} endi {1} manzili emas - SNAT tarmoq javob bera olmaydigan paketlar yuboradi; qoidani tahrirlang yoki masquerade ga oʻtkazing"],
    "the rule is not loaded - click Re-apply": ["правило не загружено - нажмите «Применить заново»", "qoida yuklanmagan - «Qayta qoʻllash»ni bosing"],
    "NAT rule must be an object": ["правило NAT должно быть объектом", "NAT qoidasi obyekt boʻlishi kerak"],
    "NAT rule not found": ["правило NAT не найдено", "NAT qoidasi topilmadi"],
    "source must be an IPv4 network, e.g. 10.10.10.0/24": ["источник должен быть сетью IPv4, например 10.10.10.0/24", "manba IPv4 tarmogʻi boʻlishi kerak, masalan 10.10.10.0/24"],
    "source 0.0.0.0/0 would also rewrite the host's own traffic - give the guests' network, e.g. 10.10.10.0/24": ["источник 0.0.0.0/0 изменил бы и собственный трафик хоста - укажите сеть гостей, например 10.10.10.0/24", "0.0.0.0/0 manbasi xostning oʻz trafigini ham oʻzgartiradi - mehmonlar tarmogʻini kiriting, masalan 10.10.10.0/24"],
    "choose the outgoing interface (the one towards the internet, e.g. vmbr0)": ["выберите исходящий интерфейс (в сторону интернета, например vmbr0)", "chiquvchi interfeysni tanlang (internet tomonidagi, masalan vmbr0)"],
    "mode must be masquerade or snat": ["режим должен быть masquerade или snat", "rejim masquerade yoki snat boʻlishi kerak"],
    "SNAT needs the address to use, e.g. 203.0.113.10": ["для SNAT нужен адрес, например 203.0.113.10", "SNAT uchun manzil kerak, masalan 203.0.113.10"],
    "interface {0} does not exist on this host": ["интерфейса {0} на этом хосте нет", "bu xostda {0} interfeysi yoʻq"],
    "{0} is not an address of {1} - SNAT needs one of: {2}": ["{0} - не адрес {1}; для SNAT нужен один из: {2}", "{0} {1} manzili emas - SNAT uchun quyidagilardan biri kerak: {2}"],
    "source {0} contains {1}, the host's own address on {2} - it would rewrite the host's own traffic; give the guests' network": ["источник {0} содержит {1} - собственный адрес хоста на {2}; это изменило бы трафик самого хоста, укажите сеть гостей", "{0} manbasi {1} ni oʻz ichiga oladi - bu {2} dagi xostning oʻz manzili; xostning oʻz trafigi oʻzgarib ketadi, mehmonlar tarmogʻini kiriting"],
    "source {0} overlaps NAT rule '{1}' ({2}) on {3}": ["источник {0} пересекается с правилом NAT '{1}' ({2}) на {3}", "{0} manbasi {3} dagi '{1}' ({2}) NAT qoidasi bilan kesishadi"],
    "source {0} overlaps WireGuard tunnel {1}, which already masquerades its clients": ["источник {0} пересекается с туннелем WireGuard {1}, который уже маскирует своих клиентов", "{0} manbasi WireGuard {1} tunneli bilan kesishadi, u allaqachon oʻz mijozlarini maskalaydi"],
    "before a change": ["перед изменением", "oʻzgarishdan oldin"],
    # WireGuard: adopt tunnels lost by old versions
    "WireGuard interfaces not in this list": ["Интерфейсы WireGuard, которых нет в этом списке", "Bu roʻyxatda yoʻq WireGuard interfeyslari"],
    "Version 1.15 and older lost a running tunnel from its list when the service restarted - the interface kept running. Adopt brings it back without restarting it; peers keep working, and device configs can be downloaded again where their keys are still stored.": ["Версии 1.15 и более ранние теряли работающий туннель из списка при перезапуске службы - сам интерфейс продолжал работать. «Принять» возвращает его без перезапуска: пиры продолжают работать, а конфигурации устройств снова можно скачать, если их ключи сохранились.", "1.15 va undan eski versiyalar xizmat qayta ishga tushganda ishlayotgan tunnelni roʻyxatdan yoʻqotardi - interfeysning oʻzi ishlashda davom etardi. «Qabul qilish» uni qayta ishga tushirmasdan qaytaradi: peerlar ishlashda davom etadi, kalitlari saqlangan qurilmalarning konfiguratsiyasini yana yuklab olish mumkin."],
    "State": ["Состояние", "Holat"],
    "Peers": ["Пиры", "Peerlar"],
    "Origin": ["Происхождение", "Kelib chiqishi"],
    "Adopt": ["Принять", "Qabul qilish"],
    "left alone": ["не трогается", "tegilmaydi"],
    "created by pve-gateway": ["создан pve-gateway", "pve-gateway yaratgan"],
    "created by an older pve-gateway": ["создан старой версией pve-gateway", "pve-gateway’ning eski versiyasi yaratgan"],
    "created outside pve-gateway": ["создан не через pve-gateway", "pve-gateway’dan tashqarida yaratilgan"],
    "no config file": ["нет файла конфигурации", "konfiguratsiya fayli yoʻq"],
    "Adopt {0}?": ["Принять {0}?", "{0} ni qabul qilasizmi?"],
    "pve-gateway takes the tunnel back into its list as it runs now (no restart). A safety backup is taken first.": ["pve-gateway возвращает туннель в свой список в том виде, в котором он сейчас работает (без перезапуска). Сначала делается страховочный бэкап.", "pve-gateway tunnelni hozir qanday ishlayotgan boʻlsa, shunday holda roʻyxatiga qaytaradi (qayta ishga tushirmasdan). Avval himoya bekapi olinadi."],
    "Adopted {0}: {1} peer(s), {2} with stored keys": ["Принят {0}: пиров {1}, с сохранёнными ключами {2}", "{0} qabul qilindi: {1} ta peer, {2} tasining kaliti saqlangan"],
    "no WireGuard interface {0} outside pve-gateway's list": ["интерфейса WireGuard {0} вне списка pve-gateway нет", "pve-gateway roʻyxatidan tashqarida {0} WireGuard interfeysi yoʻq"],
    "{0} was not created by pve-gateway (or has no private key in its config) - it is left alone": ["{0} создан не pve-gateway (или в его конфигурации нет приватного ключа) - он не трогается", "{0} ni pve-gateway yaratmagan (yoki uning konfiguratsiyasida maxfiy kalit yoʻq) - unga tegilmaydi"],
    "created by pve-gateway and {0}, but missing from its list (version 1.15 or older dropped running tunnels on a restart) - VPN tab > Adopt": ["создан pve-gateway, состояние: {0}, но его нет в списке (версии 1.15 и более ранние теряли работающие туннели при перезапуске) - вкладка VPN > Принять", "pve-gateway yaratgan, holati: {0}, lekin roʻyxatda yoʻq (1.15 va undan eski versiyalar qayta ishga tushganda ishlayotgan tunnellarni yoʻqotardi) - VPN yorligʻi > Qabul qilish"],
    "running": ["работает", "ishlayapti"],
    "stopped": ["остановлен", "toʻxtatilgan"],
    "not created by pve-gateway - left alone": ["создан не pve-gateway - не трогается", "pve-gateway yaratmagan - tegilmaydi"],
    # Transactions and confirmation
    "cannot take the safety backup, nothing was changed: {0}": ["не удалось сделать страховочный бэкап, ничего не изменено: {0}", "himoya bekapini yaratib boʻlmadi, hech narsa oʻzgarmadi: {0}"],
    "nothing to confirm - the change was already reverted or kept": ["нечего подтверждать - изменение уже отменено или сохранено", "tasdiqlanadigan narsa yoʻq - oʻzgarish allaqachon bekor qilingan yoki saqlangan"],
    "{0} - nothing was changed": ["{0} - ничего не изменено", "{0} - hech narsa oʻzgarmadi"],
    "{0} (restoring the previous configuration also failed: {1})": ["{0} (восстановить предыдущую конфигурацию тоже не удалось: {1})", "{0} (oldingi konfiguratsiyani tiklash ham amalga oshmadi: {1})"],
    "restore failed: {0}": ["восстановление не удалось: {0}", "tiklash amalga oshmadi: {0}"],
    "pve-gateway's iptables hooks are missing after the apply": ["после применения нет переходов iptables в цепочки pve-gateway", "qoʻllangandan keyin pve-gateway zanjirlariga iptables oʻtishlari yoʻq"],
    "Applies: {0}": ["Применяется: {0}", "Qoʻllanadi: {0}"],
    "Nothing on the host changes.": ["На хосте ничего не меняется.", "Xostda hech narsa oʻzgarmaydi."],
    "No changes.": ["Изменений нет.", "Oʻzgarishlar yoʻq."],
    "… and {0} more": ["… и ещё {0}", "… va yana {0} ta"],
    # WireGuard lifecycle and health
    "/etc/wireguard/{0}.conf exists and isn't managed by pve-gateway - pick another name": ["/etc/wireguard/{0}.conf уже существует и не управляется pve-gateway - выберите другое имя", "/etc/wireguard/{0}.conf mavjud va pve-gateway tomonidan boshqarilmaydi - boshqa nom tanlang"],
    "interface {0} already exists on this host and isn't managed by pve-gateway - pick another name": ["интерфейс {0} уже есть на этом хосте и не управляется pve-gateway - выберите другое имя", "{0} interfeysi bu xostda allaqachon bor va pve-gateway tomonidan boshqarilmaydi - boshqa nom tanlang"],
    "UDP port {0} is already in use on this host ({1}) - pick another port": ["UDP-порт {0} уже занят на этом хосте ({1}) - выберите другой порт", "UDP {0} porti bu xostda allaqachon band ({1}) - boshqa port tanlang"],
    "another socket (a WireGuard interface or a kernel service)": ["другой сокет (интерфейс WireGuard или служба ядра)", "boshqa soket (WireGuard interfeysi yoki yadro xizmati)"],
    "{0} is IPv6, but IPv6 is turned off on this host": ["{0} - это IPv6, но IPv6 на этом хосте выключен", "{0} - bu IPv6, lekin bu xostda IPv6 oʻchirilgan"],
    "a site's networks can't include the default route (0.0.0.0/0) - list its LAN subnets": ["сети площадки не могут включать маршрут по умолчанию (0.0.0.0/0) - перечислите её локальные подсети", "sayt tarmoqlari standart marshrutni (0.0.0.0/0) oʻz ichiga ololmaydi - uning LAN quyi tarmoqlarini sanab bering"],
    "{0} overlaps the tunnel network {1}": ["{0} пересекается с сетью туннеля {1}", "{0} tunnel tarmogʻi {1} bilan kesishadi"],
    "{0} overlaps {1} of peer {2}": ["{0} пересекается с {1} пира {2}", "{0} {2} peerining {1} tarmogʻi bilan kesishadi"],
    "{0} overlaps {1} of peer {2} on tunnel {3}": ["{0} пересекается с {1} пира {2} в туннеле {3}", "{0} {3} tunnelidagi {2} peerining {1} tarmogʻi bilan kesishadi"],
    "{0} overlaps the host network {1} on {2} - routing it into the tunnel would cut it off": ["{0} пересекается с сетью хоста {1} на {2} - маршрут в туннель отрезал бы её", "{0} {2} dagi {1} xost tarmogʻi bilan kesishadi - uni tunnelga yoʻnaltirish bu tarmoqni uzib qoʻyadi"],
    "a route to {0} already exists (dev {1}) - wg-quick would fail with 'RTNETLINK answers: File exists'": ["маршрут в {0} уже существует (dev {1}) - wg-quick завершился бы с ошибкой 'RTNETLINK answers: File exists'", "{0} ga marshrut allaqachon bor (dev {1}) - wg-quick 'RTNETLINK answers: File exists' xatosi bilan toʻxtardi"],
    "the peers {0} have addresses outside {1} - keep the subnet, or remove those peers first": ["у пиров {0} адреса вне {1} - оставьте подсеть или сначала удалите этих пиров", "{0} peerlarining manzillari {1} dan tashqarida - quyi tarmoqni oʻzgartirmang yoki avval bu peerlarni oʻchiring"],
    "WireGuard {0}: {1} - {2}": ["WireGuard {0}: {1} - {2}", "WireGuard {0}: {1} - {2}"],
    "WireGuard {0}: could not stop it: {1}": ["WireGuard {0}: не удалось остановить: {1}", "WireGuard {0}: toʻxtatib boʻlmadi: {1}"],
    "{0} (rolling back the other tunnels also failed: {1})": ["{0} (откат остальных туннелей тоже не удался: {1})", "{0} (boshqa tunnellarni orqaga qaytarish ham bajarilmadi: {1})"],
    "/etc/wireguard/{0}.conf isn't managed by pve-gateway - not touching it (rename the tunnel)": ["/etc/wireguard/{0}.conf не управляется pve-gateway - файл не трогаем (переименуйте туннель)", "/etc/wireguard/{0}.conf pve-gateway tomonidan boshqarilmaydi - unga tegilmaydi (tunnel nomini oʻzgartiring)"],
    "the wireguard kernel module is not available - run: modprobe wireguard (and check the running kernel)": ["модуль ядра wireguard недоступен - выполните: modprobe wireguard (и проверьте работающее ядро)", "wireguard yadro moduli mavjud emas - bajaring: modprobe wireguard (va ishlayotgan yadroni tekshiring)"],
    "previous config restored; the running tunnel was not changed": ["предыдущая конфигурация восстановлена; работающий туннель не изменялся", "oldingi konfiguratsiya tiklandi; ishlab turgan tunnel oʻzgartirilmadi"],
    "previous config restored and the tunnel is up again": ["предыдущая конфигурация восстановлена, туннель снова работает", "oldingi konfiguratsiya tiklandi va tunnel yana ishlayapti"],
    "previous config restored, but the tunnel did not come back: {0}": ["предыдущая конфигурация восстановлена, но туннель не поднялся: {0}", "oldingi konfiguratsiya tiklandi, lekin tunnel qayta ishga tushmadi: {0}"],
    "previous config restored, the tunnel stays down as before": ["предыдущая конфигурация восстановлена, туннель остаётся выключенным, как и был", "oldingi konfiguratsiya tiklandi, tunnel avvalgidek oʻchiq qoladi"],
    "new tunnel, nothing to restore; its config stays in /etc/wireguard/{0}.conf for inspection": ["новый туннель, восстанавливать нечего; его конфигурация оставлена в /etc/wireguard/{0}.conf для проверки", "yangi tunnel, tiklanadigan narsa yoʻq; uning konfiguratsiyasi tekshirish uchun /etc/wireguard/{0}.conf da qoldirildi"],
    "wg-quick strip failed (exit {0}): {1}": ["wg-quick strip завершился с ошибкой (код {0}): {1}", "wg-quick strip bajarilmadi (kod {0}): {1}"],
    "wg syncconf failed (exit {0}): {1}": ["wg syncconf завершился с ошибкой (код {0}): {1}", "wg syncconf bajarilmadi (kod {0}): {1}"],
    "the interface did not come up": ["интерфейс не поднялся", "interfeys ishga tushmadi"],
    "config file": ["файл конфигурации", "konfiguratsiya fayli"],
    "interface": ["интерфейс", "interfeys"],
    "listen port": ["порт", "port"],
    "routes": ["маршруты", "marshrutlar"],
    "handshakes": ["рукопожатия", "handshake lar"],
    "systemd unit": ["юнит systemd", "systemd unit"],
    "auto-recovery": ["автовосстановление", "avtotiklash"],
    "missing - save the tunnel again to rewrite it": ["отсутствует - сохраните туннель ещё раз, чтобы записать его заново", "yoʻq - qayta yozish uchun tunnelni yana saqlang"],
    "not managed by pve-gateway": ["не управляется pve-gateway", "pve-gateway tomonidan boshqarilmaydi"],
    "missing - check the last apply below and: journalctl -u wg-quick@{0}": ["отсутствует - смотрите последнее применение ниже и: journalctl -u wg-quick@{0}", "yoʻq - quyidagi oxirgi qoʻllashni va journalctl -u wg-quick@{0} ni tekshiring"],
    "administratively down - run: ip link set {0} up": ["выключен администратором - выполните: ip link set {0} up", "maʼmuriy oʻchirilgan - bajaring: ip link set {0} up"],
    "listening on {0}, expected {1} - save the tunnel again": ["слушает {0}, ожидается {1} - сохраните туннель ещё раз", "{0} ni tinglayapti, {1} kutilgan - tunnelni yana saqlang"],
    "missing: {0} - save the tunnel again": ["отсутствуют: {0} - сохраните туннель ещё раз", "yoʻq: {0} - tunnelni yana saqlang"],
    "{0} route(s) into the tunnel": ["маршрутов в туннель: {0}", "tunnelga {0} ta marshrut"],
    "{0}/{1} peers with a handshake in the last 3 minutes": ["пиров с рукопожатием за последние 3 минуты: {0}/{1}", "oxirgi 3 daqiqada handshake qilgan peerlar: {0}/{1}"],
    "wg-quick@{0} {1}": ["wg-quick@{0} {1}", "wg-quick@{0} {1}"],
    "{0} {1} ago by {2} ({3})": ["{0} {1} назад, {2} ({3})", "{0} {1} oldin, {2} ({3})"],
    "{0} {1} ago by {2} ({3}) - {4}": ["{0} {1} назад, {2} ({3}) - {4}", "{0} {1} oldin, {2} ({3}) - {4}"],
    "{0} {1} ago by {2} ({3}) - {4} - rollback: {5}": ["{0} {1} назад, {2} ({3}) - {4} - откат: {5}", "{0} {1} oldin, {2} ({3}) - {4} - orqaga qaytarish: {5}"],
    "gave up after {0} attempts in 24 h - fix the cause, then save the tunnel": ["остановлено после {0} попыток за 24 ч - устраните причину и сохраните туннель", "24 soatda {0} urinishdan keyin toʻxtatildi - sababini tuzating, soʻng tunnelni saqlang"],
    "{0} attempt(s) in 24 h, next in {1}": ["попыток за 24 ч: {0}, следующая через {1}", "24 soatda {0} ta urinish, keyingisi {1} dan keyin"],
    "Bring a tunnel back automatically if its interface disappears": ["Автоматически поднимать туннель, если его интерфейс пропал", "Interfeysi yoʻqolsa, tunnelni avtomatik qayta ishga tushirish"],
    "Only a missing or stopped interface is restarted - never because peers are offline. Pauses of 1, 5, 15 and 60 minutes between tries, at most 6 tries a day, then an alert.": ["Перезапускается только пропавший или остановленный интерфейс - никогда из-за того, что пиры не в сети. Паузы между попытками 1, 5, 15 и 60 минут, не больше 6 попыток в сутки, затем оповещение.", "Faqat yoʻqolgan yoki toʻxtagan interfeys qayta ishga tushiriladi - peerlar oflayn boʻlgani uchun hech qachon. Urinishlar orasida 1, 5, 15 va 60 daqiqa tanaffus, sutkasiga koʻpi bilan 6 urinish, soʻng ogohlantirish."],
    "automatic recovery of WireGuard tunnels": ["автовосстановление туннелей WireGuard", "WireGuard tunnellarini avtotiklash"],
    "Health: all checks pass": ["Состояние: все проверки пройдены", "Holat: barcha tekshiruvlar oʻtdi"],
    "Health: {0} problem(s)": ["Состояние: проблем - {0}", "Holat: {0} ta muammo"],
    "Domains (nginx)": ["Домены (nginx)", "Domenlar (nginx)"],
    "HTTP/2 for HTTPS domains": ["HTTP/2 для HTTPS-доменов", "HTTPS domenlar uchun HTTP/2"],
    "HTTP/2 for domains": ["HTTP/2 для доменов", "domenlar uchun HTTP/2"],
    "Faster for browsers. Turn it off if a guest app or client has trouble with HTTP/2; domains then use HTTP/1.1.": ["Быстрее для браузеров. Отключите, если у приложения в гостевой системе или у клиента проблемы с HTTP/2; тогда домены работают по HTTP/1.1.", "Brauzerlar uchun tezroq. Agar mehmon tizimdagi ilova yoki mijozda HTTP/2 bilan muammo boʻlsa, oʻchiring; shunda domenlar HTTP/1.1 dan foydalanadi."],
    "With nginx {0} the setting is shared by every site on port 443: if another site still has \"listen 443 ssl http2\", HTTP/2 stays on.": ["В nginx {0} эта настройка общая для всех сайтов на порту 443: если у другого сайта остаётся \"listen 443 ssl http2\", HTTP/2 останется включённым.", "nginx {0} da bu sozlama 443-portdagi barcha saytlar uchun umumiy: agar boshqa saytda \"listen 443 ssl http2\" qolsa, HTTP/2 yoqilgan qoladi."],
    "nginx HTTP/2": ["nginx HTTP/2", "nginx HTTP/2"],
    "on for the domains (port 443)": ["включён для доменов (порт 443)", "domenlar uchun yoqilgan (443-port)"],
    "off - browsers use HTTP/1.1 (Settings > Domains)": ["выключен - браузеры используют HTTP/1.1 (Настройки > Домены)", "oʻchirilgan - brauzerlar HTTP/1.1 dan foydalanadi (Sozlamalar > Domenlar)"],
    "Install stream module": ["Установить модуль stream", "Stream modulini oʻrnatish"],
    "Install the nginx stream module?": ["Установить модуль stream для nginx?", "nginx stream moduli oʻrnatilsinmi?"],
    "Runs: apt-get install libnginx-mod-stream. Then the rule is saved again.": ["Выполняет: apt-get install libnginx-mod-stream. Затем правило сохраняется снова.", "Bajaradi: apt-get install libnginx-mod-stream. Soʻng qoida qayta saqlanadi."],
    "Installing…": ["Установка…", "Oʻrnatilmoqda…"],
    "port {0} is used by {1} - free it or pick another port": ["порт {0} занят программой {1} - освободите его или выберите другой порт", "{0} portini {1} egallagan - uni boʻshating yoki boshqa port tanlang"],
    "nothing listens - check Debug > nginx last apply and: journalctl -u nginx": ["никто не слушает - проверьте Отладка > nginx last apply и: journalctl -u nginx", "hech narsa tinglamayapti - Debug > nginx last apply va journalctl -u nginx ni tekshiring"],
    "nginx stream config {0}": ["конфигурация nginx stream {0}", "nginx stream konfiguratsiyasi {0}"],
    "guest is behind a gateway - nginx connects from this host, so replies come back here": ["гость находится за шлюзом - nginx подключается с этого хоста, поэтому ответы возвращаются сюда", "mehmon shlyuz ortida - nginx shu xostdan ulanadi, shuning uchun javoblar bu yerga qaytadi"],
    "guest is behind a gateway, not on a local bridge - replies to internet clients may bypass this host; set Client IP to Masquerade all or PROXY protocol": ["гость находится за шлюзом, а не на локальном мосту - ответы интернет-клиентам могут идти в обход этого хоста; выберите IP клиента: Masquerade для всех или PROXY protocol", "mehmon mahalliy koʻprikda emas, shlyuz ortida - internet mijozlarga javoblar bu xostni chetlab oʻtishi mumkin; Mijoz IP manzilini Masquerade (hammasi) yoki PROXY protocol qilib belgilang"],
    "the guest sees the client's real IP; its default gateway must be this host{0}": ["гость видит реальный IP клиента; шлюзом по умолчанию у гостя должен быть этот хост{0}", "mehmon mijozning haqiqiy IP manzilini koʻradi; uning standart shlyuzi shu xost boʻlishi kerak{0}"],
    "internet clients keep their real IP (the guest's default gateway must be this host{0}); private sources (other guests, LAN, VPN) are masqueraded, so they can use the public IP too": ["интернет-клиенты сохраняют реальный IP (шлюзом по умолчанию у гостя должен быть этот хост{0}); частные адреса (другие гости, LAN, VPN) маскарадятся, поэтому они тоже могут обращаться по публичному IP", "internet mijozlar haqiqiy IP manzilini saqlaydi (mehmonning standart shlyuzi shu xost boʻlishi kerak{0}); xususiy manbalar (boshqa mehmonlar, LAN, VPN) maskarad qilinadi, shuning uchun ular ham ochiq IP dan foydalana oladi"],
    "Masquerade is on: the guest sees this host's IP{0}, not the client's - use PROXY protocol (TCP) or Masquerade private sources only to keep it": ["Masquerade включён: гость видит IP этого хоста{0}, а не клиента - чтобы сохранить его, используйте PROXY protocol (TCP) или Masquerade только для частных адресов", "Masquerade yoqilgan: mehmon mijozniki emas, shu xostning IP manzilini{0} koʻradi - uni saqlash uchun PROXY protocol (TCP) yoki faqat xususiy manbalar uchun Masquerade dan foydalaning"],
    "the guest sees this host's IP{0} as the source; the client IP comes in a PROXY protocol v1 header, so the service must expect it (nginx: listen ... proxy_protocol; HAProxy: accept-proxy; Traefik: proxyProtocol.trustedIPs); connections straight to the guest, without the header, then fail": ["гость видит IP этого хоста{0} как источник; IP клиента передаётся в заголовке PROXY protocol v1, поэтому сервис должен его ожидать (nginx: listen ... proxy_protocol; HAProxy: accept-proxy; Traefik: proxyProtocol.trustedIPs); прямые подключения к гостю без заголовка тогда не работают", "mehmon manba sifatida shu xostning IP manzilini{0} koʻradi; mijoz IP manzili PROXY protocol v1 sarlavhasida keladi, shuning uchun xizmat uni kutishi kerak (nginx: listen ... proxy_protocol; HAProxy: accept-proxy; Traefik: proxyProtocol.trustedIPs); mehmonga sarlavhasiz toʻgʻridan-toʻgʻri ulanishlar unda ishlamaydi"],
    "Keep the client IP (DNAT only)": ["Сохранять IP клиента (только DNAT)", "Mijoz IP manzilini saqlash (faqat DNAT)"],
    "Masquerade private sources only (hairpin)": ["Masquerade только для частных адресов (hairpin)", "Masquerade faqat xususiy manbalar uchun (hairpin)"],
    "Masquerade all (SNAT) — guest sees this host": ["Masquerade для всех (SNAT) — гость видит этот хост", "Masquerade hammasi uchun (SNAT) — mehmon shu xostni koʻradi"],
    "PROXY protocol (TCP, via nginx)": ["PROXY protocol (TCP, через nginx)", "PROXY protocol (TCP, nginx orqali)"],
    "masquerade private sources only": ["masquerade только для частных адресов", "masquerade faqat xususiy manbalar uchun"],
    "PROXY protocol": ["PROXY protocol", "PROXY protocol"],
    "The guest sees the real client IP. Its default gateway must be this host, and other guests can't reach it via the public IP.": ["Гость видит реальный IP клиента. Его шлюзом по умолчанию должен быть этот хост, а другие гости не смогут обратиться к нему по публичному IP.", "Mehmon mijozning haqiqiy IP manzilini koʻradi. Uning standart shlyuzi shu xost boʻlishi kerak, boshqa mehmonlar esa unga ochiq IP orqali murojaat qila olmaydi."],
    "Internet clients keep their real IP (the guest's gateway must be this host). Private sources - other guests, LAN, VPN - are masqueraded, so they can reach it via the public IP too.": ["Интернет-клиенты сохраняют реальный IP (шлюзом гостя должен быть этот хост). Частные адреса - другие гости, LAN, VPN - маскарадятся, поэтому тоже могут обращаться к нему по публичному IP.", "Internet mijozlar haqiqiy IP manzilini saqlaydi (mehmonning shlyuzi shu xost boʻlishi kerak). Xususiy manbalar - boshqa mehmonlar, LAN, VPN - maskarad qilinadi, shuning uchun ular ham unga ochiq IP orqali murojaat qila oladi."],
    "The guest sees this host's IP instead of the client's. Works when the guest's gateway is not this host.": ["Гость видит IP этого хоста вместо IP клиента. Работает, когда шлюз гостя - не этот хост.", "Mehmon mijozniki oʻrniga shu xostning IP manzilini koʻradi. Mehmonning shlyuzi bu xost boʻlmasa ham ishlaydi."],
    "nginx on this host forwards the connection and sends the client IP in a PROXY protocol v1 header. Works with any gateway, but the guest's service must accept PROXY protocol (nginx: listen ... proxy_protocol; HAProxy: accept-proxy). TCP only, needs nginx.": ["nginx на этом хосте пересылает соединение и передаёт IP клиента в заголовке PROXY protocol v1. Работает с любым шлюзом, но сервис гостя должен принимать PROXY protocol (nginx: listen ... proxy_protocol; HAProxy: accept-proxy). Только TCP, нужен nginx.", "Shu xostdagi nginx ulanishni uzatadi va mijoz IP manzilini PROXY protocol v1 sarlavhasida yuboradi. Istalgan shlyuz bilan ishlaydi, lekin mehmon xizmati PROXY protocol ni qabul qilishi kerak (nginx: listen ... proxy_protocol; HAProxy: accept-proxy). Faqat TCP, nginx kerak."],
}


def i18n_js():
    return "window.I18N = %s;\n" % json.dumps(I18N, ensure_ascii=False, separators=(",", ":"))


# --------------------------------------------------------------------------- UI

INDEX_HTML = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PVE Gateway</title><link rel="icon" type="image/svg+xml" href="/favicon.svg"><link rel="stylesheet" href="/app.css">
</head><body>
<div id="login" class="center" hidden>
  <form id="loginForm" class="card login">
    <h1 class="brand"><img src="/favicon.svg" alt="" width="32" height="32">PVE Gateway
      <select class="lang-sel" aria-label="Language"></select></h1>
    <p class="muted" id="loginHint">Sign in with your Proxmox account</p>
    <label>User<input name="username" autocomplete="username" value="root@pam" required></label>
    <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
    <label id="tfaRow" hidden>Two-factor code<input name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="123456 (or recovery:…)"></label>
    <button type="submit">Sign in</button>
    <p id="loginErr" class="err"></p>
  </form>
</div>
<div id="app" hidden>
  <header>
    <h1 class="brand"><img src="/favicon.svg" alt="" width="26" height="26">PVE Gateway</h1>
    <nav class="tabs"><a href="#rules" data-view="rules">Ports</a><a href="#domains" data-view="domains">Domains</a><a href="#monitor" data-view="monitor">Monitor</a><a href="#security" data-view="security">Security</a><a href="#vpn" data-view="vpn">VPN</a><a href="#network" data-view="network">Network</a><a href="#settings" data-view="settings">Settings</a><a href="#debug" data-view="debug">Debug</a></nav>
    <div id="status" class="chips"></div>
    <span class="spacer"></span>
    <span id="who" class="muted"></span>
    <button id="logout" class="ghost">Sign out</button>
  </header>
  <div id="pendingBar" hidden></div>
  <main id="view-rules">
    <div class="bar">
      <button id="addBtn">+ Add rule</button>
      <button id="reapply" class="ghost" title="Re-write iptables rules from saved config">Re-apply</button>
      <span id="msg"></span>
    </div>
    <div id="netRules" class="card netbar" hidden></div>
    <div class="card scroll">
      <table>
        <thead><tr><th>On</th><th>Name</th><th>Proto</th><th>Host port</th><th></th><th>Destination</th><th>Source</th><th>Iface</th><th class="num">Hits</th><th></th></tr></thead>
        <tbody id="rules"></tbody>
      </table>
      <p id="empty" class="muted pad" hidden>No forwarding rules yet. Click <b>+ Add rule</b>.</p>
    </div>
    <p class="muted small">Only traffic addressed to this host is forwarded. Rules are kept in iptables chains
      <code>PVEGW_*</code> and restored automatically when the service starts.</p>
  </main>
  <main id="view-domains" hidden>
    <div class="bar">
      <button id="addDomBtn">+ Add domain</button>
      <span id="domMsg"></span>
    </div>
    <div id="netDomains" class="card netbar" hidden></div>
    <div id="webPorts" class="card netbar" hidden></div>
    <div id="nginxErr" class="card banner" hidden></div>
    <div class="card scroll">
      <table>
        <thead><tr><th>On</th><th>Domain</th><th></th><th>Upstream</th><th>TLS</th><th>Allowed</th><th></th></tr></thead>
        <tbody id="domains"></tbody>
      </table>
      <p id="domEmpty" class="muted pad" hidden>No domains yet. Point a DNS A record at this host, then click <b>+ Add domain</b>.</p>
    </div>
    <div class="sub-head"><h2>Wildcard certificates</h2><button id="addWcBtn" class="ghost">+ Add wildcard</button></div>
    <div class="card scroll">
      <table>
        <thead><tr><th>On</th><th>Certificate</th><th>DNS provider</th><th>Status</th><th>Used by</th><th></th></tr></thead>
        <tbody id="wildcards"></tbody>
      </table>
      <p id="wcEmpty" class="muted pad" hidden>One certificate for <b>example.com</b> + <b>*.example.com</b>, verified through your
        DNS provider's API. It doesn't need port 80, and new subdomains get HTTPS instantly: pick <i>Wildcard</i> as the domain's HTTPS option.</p>
    </div>
    <p class="muted small">nginx on this host answers on ports 80/443 and proxies each domain to a guest
      (<code>/etc/nginx/conf.d/pve-gateway.conf</code>). With Let's Encrypt, certbot gets and renews certificates automatically.
      DNS must point at this host's public IP, and if the host is behind a router, the router must forward ports 80 and 443 to it.</p>
  </main>
  <main id="view-monitor" hidden>
    <div class="bar">
      <button id="addMonBtn">+ Add check</button>
      <button id="suggestMon" class="ghost" title="HTTP checks for every domain, TCP checks for every port rule">Add checks for my domains &amp; ports</button>
      <span id="monMsg" class="muted small"></span>
    </div>
    <div class="card scroll">
      <table>
        <thead><tr><th>Status</th><th>Name</th><th>Target</th><th>Last 60</th><th class="num">Response</th><th class="num">Uptime</th><th>Since</th><th></th></tr></thead>
        <tbody id="monitors"></tbody>
      </table>
      <p id="monEmpty" class="muted pad" hidden>No health checks yet. Click <b>Add checks for my domains &amp; ports</b> to start with one check per domain and port rule.</p>
    </div>
    <div class="sub-head"><h2>Alerts</h2></div>
    <div class="card form-card" id="alertsCard">
      <p class="muted small">Sent when a check goes down (after the configured number of failures), comes back up, or a certificate is about to expire.</p>
      <div class="grid">
        <label>E-mail to<input id="alEmail" placeholder="you@example.com (uses this host's mail system)"></label>
        <label>Webhook URL<input id="alHook" placeholder="Slack / Discord / any URL (JSON POST)"></label>
        <label>Telegram bot token<input id="alTgToken" type="password" autocomplete="off" placeholder="123456:ABC…"></label>
        <label>Telegram chat id<input id="alTgChat" placeholder="e.g. 123456789"></label>
        <label>Alert after failures in a row<input id="alFails" inputmode="numeric"></label>
        <label>Warn when a certificate expires within (days)<input id="alCert" inputmode="numeric"></label>
      </div>
      <p id="alErr" class="err"></p>
      <div class="actions"><span id="alMsg" class="muted small"></span><button type="button" class="ghost" id="alTest">Send test alert</button><button type="button" id="alSave">Save</button></div>
    </div>
    <div class="sub-head"><h2>Port scanner</h2></div>
    <div class="card form-card">
      <p class="muted small">TCP scan from this host. It shows what this host can reach - the view from the internet can differ (provider firewall, rules that only match outside traffic). Only this host, private networks and your guests can be scanned.</p>
      <div class="grid">
        <label>Target<input id="scanTarget" list="scanTargets" placeholder="IP address" autocomplete="off"><datalist id="scanTargets"></datalist></label>
        <label>Ports<select id="scanPorts"><option value="common">~90 common ports</option><option value="1-1024">1-1024</option><option value="1-5000">1-5000</option><option value="custom">custom…</option></select></label>
        <label class="wide" id="scanCustomRow" hidden>Custom ports<input id="scanCustom" placeholder="22,80,443,8000-8100"></label>
      </div>
      <p id="scanErr" class="err"></p>
      <div class="actions"><span id="scanMsg" class="muted small"></span><button type="button" id="scanBtn">Scan</button></div>
      <div class="scroll"><table id="scanTable" hidden><thead><tr><th class="num">Port</th><th>Service</th><th>Risk</th></tr></thead><tbody id="scanRows"></tbody></table></div>
    </div>
  </main>
  <main id="view-security" hidden>
    <div class="sub-head" style="margin-top:0"><h2>Firewall</h2><span id="fwState"></span><span class="spacer"></span>
      <span id="fwDirty" class="muted small"></span><button type="button" id="fwApply">Apply</button></div>
    <p id="fwErr" class="err"></p>
    <div class="card form-card">
      <div class="grid">
        <label>Backend<select id="fwBackend"><option value="custom">pve-gateway (iptables + ip6tables)</option>
          <option value="pve">Proxmox firewall (rules visible in the Proxmox UI)</option></select></label>
        <label>Traffic no rule matches<select id="fwPolicy"><option value="accept">allow (only DROP/REJECT rules block)</option>
          <option value="drop">drop (only allowed ports are open)</option></select></label>
        <label class="check"><input type="checkbox" id="fwEnabled"> Firewall enabled</label>
        <label class="check"><input type="checkbox" id="fwPing"> Answer ping</label>
      </div>
      <p class="hint" id="fwSafety"></p>
    </div>
    <div class="bar" style="margin-top:12px">
      <button type="button" class="ghost" id="fwAdd">+ Add rule</button>
      <select id="fwTemplate"><option value="">Add from template…</option></select>
    </div>
    <div class="card scroll">
      <table><thead><tr><th>#</th><th>On</th><th>Action</th><th>Proto</th><th>Ports</th><th>Source</th><th>Comment</th><th></th></tr></thead>
        <tbody id="fwRules"></tbody></table>
      <p id="fwEmpty" class="muted pad" hidden>No rules yet - add one or start from a template.</p>
    </div>
    <div id="fwOtherWrap" hidden>
      <div class="sub-head"><h2>Other Proxmox firewall rules</h2><span class="muted small">not managed by pve-gateway, evaluated after its rules</span></div>
      <div class="card scroll"><table><thead><tr><th>#</th><th>Action</th><th>Proto</th><th>Ports</th><th>Source</th><th>Comment</th></tr></thead>
        <tbody id="fwOther"></tbody></table></div>
    </div>
    <div class="sub-head"><h2>Fail2ban</h2><span id="f2bState"></span><span class="spacer"></span>
      <button type="button" id="f2bInstall" hidden>Install fail2ban</button>
      <button type="button" class="ghost" id="f2bUnbanAll" hidden>Unban all</button></div>
    <p id="f2bMsg" class="muted small"></p>
    <div class="card scroll" id="f2bJailsCard" hidden>
      <table><thead><tr><th>Jail</th><th class="num">Failed now / total</th><th class="num">Banned now / total</th><th></th></tr></thead>
        <tbody id="f2bJails"></tbody></table>
    </div>
    <div class="sub-head" id="f2bBannedHead" hidden><h2>Banned IPs <span id="f2bBannedCount" class="muted"></span></h2>
      <input id="f2bFilter" placeholder="filter by IP or jail" spellcheck="false" style="width:220px">
      <span class="spacer"></span><button type="button" class="ghost" id="f2bCopy">Copy list</button></div>
    <div class="card scroll" id="f2bBannedCard" hidden>
      <table><thead><tr><th>IP address</th><th>Jail</th><th>Network</th><th></th></tr></thead><tbody id="f2bBanned"></tbody></table>
      <p id="f2bBannedEmpty" class="muted pad" hidden>No banned IPs.</p>
      <p id="f2bBannedMore" class="muted pad small" hidden></p>
    </div>
    <div class="bar" id="f2bBanBar" hidden style="margin-top:12px">
      <input id="f2bBanIp" placeholder="IP to ban" spellcheck="false" style="width:180px"><select id="f2bBanJail"></select>
      <button type="button" class="ghost" id="f2bBan">Ban</button><span id="f2bActErr" class="err"></span>
    </div>
    <div class="card form-card" id="f2bSettings" hidden style="margin-top:14px">
      <h2>Fail2ban settings</h2>
      <label class="check"><input type="checkbox" id="f2bManaged"> Let pve-gateway manage fail2ban</label>
      <p class="hint">Writes <code id="f2bFile"></code> (read last, so it overrides jail.local) and its own <code>pvegw-*</code> filters; unticking removes it.</p>
      <div class="grid" id="f2bFields">
        <label>Ban time<input id="f2bBantime" placeholder="1h (10m, 1d, -1 = forever)"></label>
        <label>Count failures within<input id="f2bFindtime" placeholder="10m"></label>
        <label>Failures before a ban<input id="f2bMaxretry" inputmode="numeric"></label>
        <label class="wide">Never ban (IPs / networks)<textarea id="f2bIgnore" rows="2" spellcheck="false" placeholder="203.0.113.7&#10;10.20.0.0/24"></textarea></label>
        <p class="hint wide">Your IP: <b id="f2bMyIp" class="mono"></b> <button type="button" class="link" id="f2bAddMe">+ add it</button> - localhost is always excluded.</p>
        <div class="wide" id="f2bJailToggles"></div>
      </div>
      <p id="f2bErr" class="err"></p>
      <div class="actions"><span id="f2bSaved" class="muted small"></span><button type="button" id="f2bSave">Save &amp; apply</button></div>
    </div>
  </main>
  <main id="view-vpn" hidden>
    <div class="sub-head" style="margin-top:0"><h2>WireGuard VPN</h2><span id="wgState"></span><span class="spacer"></span>
      <button type="button" id="wgInstall" hidden>Install WireGuard</button>
      <button type="button" id="wgNewTunnel" class="ghost" hidden>+ New tunnel</button></div>
    <p id="wgMsg" class="muted small"></p>
    <label class="check" id="wgRecoverRow" hidden><input type="checkbox" id="wgAutoRecover"> Bring a tunnel back automatically if its interface disappears</label>
    <p class="hint" id="wgRecoverHint" hidden>Only a missing or stopped interface is restarted - never because peers are offline. Pauses of 1, 5, 15 and 60 minutes between tries, at most 6 tries a day, then an alert.</p>
    <div id="wgUnknown" class="card wg-unknown" hidden></div>
    <div id="wgTunnels"></div>
    <p class="muted small">Clients reach the tunnel network and the routes you list (e.g. the guest bridges). With NAT on, guests see
      this host's bridge address, so they need no route back to the VPN. The WireGuard port is opened in pve-gateway's firewall automatically.</p>
  </main>
  <main id="view-network" hidden>
    <div class="sub-head" style="margin-top:0"><h2>Outbound NAT</h2><span id="natState"></span><span class="spacer"></span>
      <button type="button" id="natAdd">+ NAT rule</button></div>
    <p class="muted small">Guests on a private network reach the internet with this host's address. Masquerade uses the interface's
      current address, SNAT a fixed one. Traffic inside the network and replies to forwarded ports are left alone.</p>
    <p id="natErr" class="err"></p>
    <ul id="natChecks" class="checks card" hidden></ul>
    <div class="card scroll" id="natBox" hidden><table>
      <thead><tr><th>On</th><th>Name</th><th>Source network</th><th>Out via</th><th>Address</th><th class="num">New connections</th><th></th></tr></thead>
      <tbody id="natRows"></tbody></table></div>
    <div class="sub-head"><h2>Bridge addresses</h2><span id="bipState"></span><span class="spacer"></span>
      <button type="button" id="bipAdd">+ Address</button></div>
    <p class="muted small">Extra IPv4 addresses on existing bridges - for example a second guest network on vmbr1 or another public IP
      on vmbr0. Only that address is added or removed; networking is never restarted and /etc/network/interfaces is not edited.</p>
    <p id="bipErr" class="err"></p>
    <ul id="bipChecks" class="checks card" hidden></ul>
    <div class="card scroll" id="bipBox" hidden><table>
      <thead><tr><th>On</th><th>Bridge</th><th>Address</th><th>Name</th><th>Status</th><th></th></tr></thead>
      <tbody id="bipRows"></tbody></table></div>
    <div class="sub-head"><h2>Native DHCP</h2><span id="dhcpState"></span><span class="spacer"></span>
      <button type="button" id="dhcpInstall" class="ghost" hidden>Install dnsmasq</button>
      <button type="button" id="dhcpAdd">+ DHCP on a bridge</button></div>
    <p class="muted small">DHCP for guests on an ordinary Linux bridge, without SDN: pve-gateway runs one dnsmasq per bridge
      (pvegw-dhcp@&lt;bridge&gt;, DHCP only). A reservation always gives a guest's MAC address the same IP.</p>
    <p id="dhcpErr" class="err"></p>
    <ul id="dhcpChecks" class="checks card" hidden></ul>
    <div id="dhcpNets"></div>
    <div class="sub-head"><h2>DNS server</h2><span id="dnsState"></span><span class="spacer"></span></div>
    <p class="muted small">A caching DNS server for guests (pvegw-dns), on the addresses of the bridges you choose. It also answers
      local names: the records below and the hostnames of native DHCP reservations.</p>
    <div class="card form-card dns-card">
      <ul id="dnsChecks" class="checks" hidden></ul>
      <label class="check"><input type="checkbox" id="dnsEnabled"> Run the DNS server</label>
      <div class="dns-field"><span>Listen on</span><div id="dnsBridges" class="check-list"></div></div>
      <div class="grid">
        <label>Upstream DNS servers<input id="dnsUpstream" spellcheck="false"></label>
        <label>Cache size (entries)<input id="dnsCache" type="number" min="0" max="10000"></label>
        <label>Local domain<input id="dnsDomain" placeholder="optional, e.g. lan" spellcheck="false"></label>
      </div>
      <label class="check"><input type="checkbox" id="dnsDhcpNames"> Answer the hostnames of native DHCP reservations</label>
      <div class="grid">
        <label>Conditional forwarding (one per line: domain = server, server)<textarea id="dnsForwards" rows="3" spellcheck="false" placeholder="corp.example = 10.0.0.53&#10;10.in-addr.arpa = 10.0.0.53"></textarea></label>
        <label>Local records (one per line: name address)<textarea id="dnsHosts" rows="3" spellcheck="false" placeholder="nas.lan 10.10.10.5"></textarea></label>
      </div>
      <div class="dns-field"><span>Redirect guests' DNS to this server on</span><div id="dnsRedirect" class="check-list"></div></div>
      <p class="hint">Guests on these bridges that ask another DNS server (8.8.8.8, the provider's) get the answer from this one instead.</p>
      <label class="check"><input type="checkbox" id="dnsLog"> Log every query (for troubleshooting, in Debug)</label>
      <label class="check" id="dnsWanRow" hidden><input type="checkbox" id="dnsAllowWan"> Allow on the WAN interface (only behind a firewall: an open resolver is abused for attacks)</label>
      <p id="dnsErr" class="err"></p>
      <div class="actions"><span id="dnsDirty" class="muted small"></span><span class="spacer"></span>
        <button type="button" class="ghost" id="dnsInstall" hidden>Install dnsmasq</button><button type="button" id="dnsSave">Apply</button></div>
      <div class="dns-test"><input id="dnsTestName" placeholder="name to look up, e.g. web.lan" spellcheck="false">
        <button type="button" class="ghost" id="dnsTest">Look up</button><span id="dnsTestOut" class="small no-tr"></span></div>
    </div>
    <div class="sub-head"><h2>Network: DHCP, IPAM &amp; DNS</h2><span id="sdnState"></span><span class="spacer"></span>
      <button type="button" id="sdnInstall" hidden>Install dnsmasq</button>
      <button type="button" id="sdnNewZone" class="ghost" hidden>+ Zone</button></div>
    <p id="sdnMsg" class="muted small"></p>
    <div id="sdnPending" class="card pending-bar" hidden><span>Changes are saved in Proxmox but not active yet.</span>
      <span class="spacer"></span><button type="button" id="sdnApply">Apply SDN changes</button></div>
    <ul id="sdnReq" class="checks card" hidden></ul>
    <div id="sdnZones"></div>
    <div id="sdnIpamBox" hidden>
      <div class="sub-head"><h2>IPAM</h2><span class="muted small">addresses Proxmox has handed out or reserved</span><span class="spacer"></span>
        <button type="button" id="sdnNewIp" class="ghost">+ Reservation</button></div>
      <div class="card scroll"><table>
        <thead><tr><th>IP</th><th>VNet</th><th>MAC</th><th>Guest / name</th><th>Type</th><th></th></tr></thead>
        <tbody id="sdnIpam"></tbody></table></div>
    </div>
    <p class="muted small">Uses Proxmox SDN (Datacenter &gt; SDN), so everything also shows up in the Proxmox UI. A VNet is a bridge:
      set a guest's network device to it (Hardware &gt; Network Device &gt; Bridge). With DHCP on, guests get an address from the subnet's
      range and Proxmox records it in the IPAM. With SNAT on, they reach the internet through this host, and you forward ports to them on the Ports tab.
      DNS names need a DNS plugin (PowerDNS), set up in the Proxmox UI under Datacenter &gt; SDN &gt; Options.</p>
  </main>
  <main id="view-settings" hidden>
    <div class="card form-card">
      <h2>Language</h2>
      <label>Language of this web interface (saved in this browser)<select class="lang-sel wide-sel" aria-label="Language"></select></label>
    </div>
    <div class="card form-card">
      <h2>Updates</h2>
      <p id="updStatus" class="muted"></p>
      <div id="updChanges" class="changes"></div>
      <p id="updErr" class="err"></p>
      <label class="check"><input type="checkbox" id="autoUpd"> Install new versions automatically (checked once a day)</label>
      <div class="actions"><a id="updLink" class="muted small" target="_blank" rel="noopener">changes on GitHub</a>
        <span class="spacer"></span><button type="button" class="ghost" id="updCheck">Check now</button>
        <button type="button" id="updRun" hidden>Update</button></div>
    </div>
    <div class="card form-card">
      <h2>Domains (nginx)</h2>
      <label class="check"><input type="checkbox" id="http2"> HTTP/2 for HTTPS domains</label>
      <p class="hint">Faster for browsers. Turn it off if a guest app or client has trouble with HTTP/2; domains then use HTTP/1.1.</p>
      <p class="hint" id="http2Shared" hidden></p>
      <label class="check"><input type="checkbox" id="srvTokens"> Show the nginx version in error pages and the Server header</label>
      <p class="hint">Off by default: scanners look for hosts that run a known-vulnerable version.</p>
      <label class="check"><input type="checkbox" id="sessTickets"> TLS session tickets</label>
      <p class="hint">Off by default (CVE-2026-97629: session forgery with tickets). Returning visitors still resume their TLS session through the session cache.</p>
      <p id="nginxErr" class="err"></p>
    </div>
    <div class="card form-card">
      <h2>Web UI access</h2>
      <p class="muted small">Only these source IPs / networks can open this page (port <span id="uiPort"></span>).
        Leave empty to allow everyone. Connections from this host itself (localhost) always work, so you can't lock yourself out
        of an ssh tunnel - and <code>pve-gateway ui-allow any</code> on the host resets it.</p>
      <label>Allowed source IPs / networks<textarea id="uiAllow" rows="4" spellcheck="false" placeholder="203.0.113.7&#10;10.20.0.0/24"></textarea></label>
      <p class="hint">Your IP: <b id="myIp" class="mono"></b> <button type="button" class="link" id="addMyIp">+ add it</button></p>
      <label id="usersRow">Proxmox users allowed to sign in<textarea id="uiUsers" rows="2" spellcheck="false" placeholder="root@pam&#10;admin@pve"></textarea></label>
      <label>Extra hostnames for this UI<textarea id="uiHosts" rows="2" spellcheck="false" placeholder="pve.example.com"></textarea></label>
      <p class="hint" id="ownHosts"></p>
      <p id="setErr" class="err"></p>
      <div class="actions"><span id="setMsg" class="muted small"></span><button type="button" id="saveSettings">Save</button></div>
    </div>
    <div class="card form-card wide-card">
      <div class="sub-head card-head"><h2>Backups</h2><span class="spacer"></span>
        <button type="button" class="ghost" id="bkUploadBtn">Upload backup…</button><input type="file" id="bkFile" accept=".gz,.tgz,application/gzip" hidden>
        <button type="button" id="bkCreate">Create backup</button></div>
      <p class="muted small">A backup holds the configuration (rules, domains, checks, firewall, fail2ban, VPN, settings) and, if you
        choose, the secrets kept outside it (DNS API credentials, WireGuard keys, alert tokens) and the Let's Encrypt certificates.
        Copies are kept on this host in <code id="bkDir"></code>. Download one to keep it somewhere else - it is the way to move
        pve-gateway to a new host. Before every restore the current state is saved, so a restore can be undone.</p>
      <div class="grid">
        <label class="check"><input type="checkbox" id="bkSecrets" checked> Include secrets (keep such a file private)</label>
        <label class="check"><input type="checkbox" id="bkCerts"> Include Let's Encrypt certificates</label>
        <label class="check wide"><input type="checkbox" id="bkDaily"> Daily automatic backup on this host (keeps the last 7)</label>
      </div>
      <p id="bkErr" class="err"></p><p id="bkMsg" class="muted small"></p>
      <div class="scroll"><table>
        <thead><tr><th>Created</th><th>Type</th><th>Version</th><th>Contents</th><th class="num">Size</th><th></th></tr></thead>
        <tbody id="bkRows"></tbody></table></div>
      <p id="bkEmpty" class="muted pad" hidden>No backups yet.</p>
    </div>
  </main>
  <main id="view-debug" hidden>
    <div class="bar">
      <button id="dbgRefresh">Refresh</button>
      <button id="dbgCopy" class="ghost">Copy report</button>
      <button id="dbgDownload" class="ghost">Download report</button>
      <label class="check inline"><input type="checkbox" id="dbgVerbose"> Verbose logging (every iptables command + request)</label>
      <span id="dbgMsg" class="muted small"></span>
    </div>
    <div id="mockBar" class="card mockbar" hidden>
      <b>Mock host</b><span class="muted small">Break the simulated host on purpose and see what the checks report:</span>
      <div id="mockBtns" class="mockbtns"></div>
    </div>
    <div class="card"><ul id="checks" class="checks"></ul></div>
    <div id="sections"></div>
    <p class="muted small">CLI on the host: <code>pve-gateway status</code>, <code>pve-gateway test [rule]</code>,
      <code>pve-gateway debug</code>, <code>pve-gateway -v serve</code>, <code>journalctl -u pve-gateway -f</code></p>
  </main>
</div>

<dialog id="domDlg">
  <form id="domForm" class="form">
    <h2 id="domTitle">Add domain</h2>
    <div class="grid">
      <label class="wide">Domain<input name="domain" required placeholder="cloud.example.com" autocapitalize="off" spellcheck="false"></label>
      <label class="wide">Aliases<input name="aliases" placeholder="www.example.com (optional, space separated)" autocapitalize="off" spellcheck="false"></label>
      <label class="check wide"><input type="checkbox" name="alias_redirect"> Aliases redirect (301) to the main domain instead of showing the same site</label>
      <label class="wide">Group<input name="group" maxlength="30" list="domGroups" placeholder="default" autocomplete="off"></label>
      <datalist id="domGroups"></datalist>
      <label class="wide">Guest<select name="guest"><option value="">— pick a guest to fill its IP —</option></select></label>
      <label>Upstream IP<input name="ip" required placeholder="type it or pick a guest" spellcheck="false"></label>
      <label>Upstream port<input name="port" required value="80" inputmode="numeric"></label>
      <p class="hint wide ip-hint" hidden></p>
      <label class="check wide"><input type="checkbox" name="upstream_https"> Upstream uses HTTPS (self-signed certificates are accepted)</label>
      <label>HTTPS<select name="tls"><option value="letsencrypt">Let's Encrypt (automatic)</option>
        <option value="wildcard">Wildcard certificate (DNS)</option><option value="none">None (HTTP only)</option></select></label>
      <label class="le-only">Let's Encrypt email<input name="acme_email" type="email" placeholder="expiry notices (optional)"></label>
      <p id="wcHint" class="hint wide" hidden></p>
      <label class="check wide tls-on"><input type="checkbox" name="force_https" checked> Redirect HTTP to HTTPS</label>
      <label class="check wide tls-on"><input type="checkbox" name="hsts"> HSTS: browsers insist on HTTPS for this domain for 180 days</label>
      <label class="check wide"><input type="checkbox" name="headers" checked> Security headers (nosniff, same-origin framing, referrer policy)</label>
      <label class="check wide"><input type="checkbox" name="cloudflare"> Behind the Cloudflare proxy (orange cloud): pass the real visitor IP to the guest and to "Allowed sources"</label>
      <p class="hint wide"><b>Client IP</b> - how the guest learns the visitor's IP address.</p>
      <label>X-Forwarded-For<select name="ip_xff"><option value="append">append the client IP (standard)</option>
        <option value="replace">only the client IP (can't be faked)</option><option value="off">don't send</option></select></label>
      <label class="check"><input type="checkbox" name="ip_real" checked> Send X-Real-IP</label>
      <label>Also send the client IP as<input name="ip_header" placeholder="optional, e.g. True-Client-IP" spellcheck="false" autocomplete="off"></label>
      <label>Trusted proxies in front of this host<input name="trusted_proxies" placeholder="optional, e.g. 10.20.0.2 192.0.2.0/24" spellcheck="false" autocomplete="off"></label>
      <label class="proxy-only">Their header with the client IP<input name="trusted_header" placeholder="X-Forwarded-For" spellcheck="false" autocomplete="off"></label>
      <p class="hint wide proxy-only">Requests from these proxies are taken to come from the IP in that header - for the guest, the logs and
        "Allowed sources". Only list proxies you control: anyone else could fake their IP.</p>
      <label>Max upload size<input name="max_body" value="100m" placeholder="100m, 2g, 0 = unlimited"></label>
      <label>Allowed sources<input name="source" placeholder="anyone (or 203.0.113.0/24 …)"></label>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p id="domErr" class="err"></p>
    <div class="actions"><button type="button" id="domCancel" class="ghost">Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="wcDlg">
  <form id="wcForm" class="form">
    <h2 id="wcTitle">Add wildcard certificate</h2>
    <div class="grid">
      <label class="wide">Zone<input name="zone" required placeholder="example.com" autocapitalize="off" spellcheck="false"></label>
      <p class="hint wide">Covers <b id="wcCovers">example.com and *.example.com</b>. One level only: a.example.com yes, a.b.example.com no.</p>
      <label class="wide">DNS provider<select name="provider"></select></label>
      <p id="wcHelp" class="hint wide"></p>
      <div id="wcFields" class="grid wide"></div>
      <label>Propagation wait (seconds)<input name="propagation" inputmode="numeric" placeholder="plugin default"></label>
      <label>Let's Encrypt email<input name="acme_email" type="email" placeholder="expiry notices (optional)"></label>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p class="hint">Credentials are stored on this host only (mode 0600) and are never shown again.</p>
    <p id="wcErr" class="err"></p>
    <div class="actions"><button type="button" id="wcCancel" class="ghost">Cancel</button><button type="submit">Save &amp; issue</button></div>
  </form>
</dialog>

<dialog id="monDlg">
  <form id="monForm" class="form">
    <h2 id="monTitle">Add check</h2>
    <div class="grid">
      <label>Name<input name="name" maxlength="40" placeholder="e.g. website"></label>
      <label>Type<select name="type"><option value="http">HTTP(S)</option><option value="tcp">TCP port</option><option value="ping">Ping</option></select></label>
      <label class="wide">Target<input name="target" required autocapitalize="off" spellcheck="false"></label>
      <label>Every (seconds)<input name="interval" inputmode="numeric" value="60"></label>
      <label>Timeout (seconds)<input name="timeout" inputmode="numeric" value="5"></label>
      <label class="http-only">Expected status<input name="expect" value="200-399"></label>
      <label class="check wide http-only"><input type="checkbox" name="verify_tls" checked> Verify the TLS certificate (and warn before it expires)</label>
      <label class="check wide"><input type="checkbox" name="alert" checked> Send alerts for this check</label>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p id="monErr" class="err"></p>
    <div class="actions"><button type="button" id="monCancel" class="ghost">Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="fwDlg">
  <form id="fwForm" class="form">
    <h2 id="fwTitle">Add rule</h2>
    <div class="grid">
      <label>Action<select name="action"><option value="ACCEPT">ACCEPT - allow</option><option value="DROP">DROP - silently block</option>
        <option value="REJECT">REJECT - block and tell the sender</option></select></label>
      <label>Protocol<select name="proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option><option value="any">any</option></select></label>
      <label class="fw-ports">Ports<input name="ports" placeholder="80,443 or 8000-8100" spellcheck="false"></label>
      <label>Source<input name="source" placeholder="anyone (or 203.0.113.0/24)" spellcheck="false"></label>
      <label class="wide">Comment<input name="comment" maxlength="40"></label>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p id="fwFormErr" class="err"></p>
    <div class="actions"><button type="button" id="fwCancel" class="ghost">Cancel</button><button type="submit">OK</button></div>
  </form>
</dialog>

<dialog id="sdnZDlg">
  <form id="sdnZForm" class="form">
    <h2 id="sdnZTitle">New zone</h2>
    <div class="grid">
      <label>Zone ID<input name="zone" maxlength="8" placeholder="e.g. lab" spellcheck="false"></label>
      <label class="check"><input type="checkbox" name="dhcp" checked> DHCP (dnsmasq)</label>
      <label>DNS plugin<select name="dns"></select></label>
      <label>Reverse DNS plugin<select name="reversedns"></select></label>
      <label class="wide">DNS zone (domain for guest names)<input name="dnszone" placeholder="optional, e.g. lab.example.com" spellcheck="false"></label>
    </div>
    <p class="muted small">New zones are "simple" zones: isolated bridges on this host, with no VLAN setup needed. The Proxmox IPAM keeps track of the addresses.</p>
    <p id="sdnZErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="sdnVDlg">
  <form id="sdnVForm" class="form">
    <h2 id="sdnVTitle">New VNet</h2>
    <div class="grid">
      <label>Name (bridge)<input name="vnet" maxlength="8" placeholder="e.g. labnet" spellcheck="false"></label>
      <label>Zone<select name="zone"></select></label>
      <label class="wide">Description<input name="alias" maxlength="40" placeholder="optional"></label>
    </div>
    <p id="sdnVErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="sdnSDlg">
  <form id="sdnSForm" class="form">
    <h2 id="sdnSTitle">New subnet</h2>
    <div class="grid">
      <label>Subnet<input name="cidr" placeholder="10.20.30.0/24" spellcheck="false"></label>
      <label>Gateway (this host)<input name="gateway" placeholder="first address" spellcheck="false"></label>
      <label class="wide dhcp-only">DHCP ranges (start-end, one per line)<textarea name="dhcp_range" rows="2" spellcheck="false" placeholder="10.20.30.100-10.20.30.200"></textarea></label>
      <label class="dhcp-only">DNS server for DHCP clients<input name="dns_server" placeholder="optional, e.g. 1.1.1.1" spellcheck="false"></label>
      <label class="check"><input type="checkbox" name="snat" checked> SNAT (internet through this host)</label>
    </div>
    <p id="sdnSErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="dhcpDlg">
  <form id="dhcpForm" class="form">
    <h2 id="dhcpTitle">DHCP on a bridge</h2>
    <div class="grid">
      <label class="wide">Bridge<select name="bridge"></select></label>
      <label>Range start<input name="start" placeholder="10.10.10.100" spellcheck="false"></label>
      <label>Range end<input name="end" placeholder="10.10.10.200" spellcheck="false"></label>
      <label>Gateway for clients<input name="gateway" placeholder="the bridge's address" spellcheck="false"></label>
      <label>DNS servers for clients<input name="dns" spellcheck="false">
        <button type="button" class="link" id="dhcpDnsSelf" hidden>use this host's DNS server</button></label>
      <label>Lease time<input name="lease_time" placeholder="12h" spellcheck="false"></label>
      <label>Domain<input name="domain" placeholder="optional, e.g. lan" spellcheck="false"></label>
      <label class="wide">Excluded addresses (one address or range a-b per line)<textarea name="exclusions" rows="2" spellcheck="false" placeholder="10.10.10.150-10.10.10.159"></textarea></label>
      <label class="wide">Comment<input name="comment" maxlength="120" placeholder="optional"></label>
      <label class="check wide"><input type="checkbox" name="known_only"> Only guests with a reservation get an address</label>
      <label class="check wide dhcp-wan"><input type="checkbox" name="allow_wan"> Allow on the WAN interface (this would answer DHCP requests from the provider's network)</label>
      <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p class="muted small">Another DHCP server on the same network (a router VM, the provider's box) would hand out addresses too - use Check for other DHCP servers after saving.</p>
    <p id="dhcpFErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="bipDlg">
  <form id="bipForm" class="form">
    <h2 id="bipTitle">Bridge address</h2>
    <div class="grid">
      <label class="wide">Bridge<select name="bridge"></select></label>
      <label>Address / prefix length<input name="cidr" placeholder="10.10.20.1/24" spellcheck="false"></label>
      <label>Name<input name="label" maxlength="40" placeholder="optional, e.g. lab network"></label>
      <label class="wide">Comment<input name="comment" maxlength="120" placeholder="optional"></label>
      <label class="check wide"><input type="checkbox" name="force"> Add even if another device answers for this address (ARP)</label>
      <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p class="muted small">Removing or changing an address, or adding one on the WAN bridge, must be confirmed within 60 s, or it is reverted.</p>
    <p id="bipFErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="dhcpImpDlg" class="wide-dlg">
  <form id="dhcpImpForm" class="form">
    <h2 id="dhcpImpTitle">Import reservations</h2>
    <p class="muted small">From another DHCP server: CSV (with an IP and a MAC column), JSON, XML (also Kerio Control's config
      export) or dnsmasq (lease file, dhcp-host= lines). Nothing changes until you check the preview and click Import.</p>
    <div class="grid">
      <label class="wide">File<input type="file" name="file" accept=".csv,.json,.xml,.conf,.leases,.txt,text/*"></label>
      <label>Format<select name="format"><option value="auto">detect automatically</option><option value="csv">CSV</option>
        <option value="json">JSON</option><option value="xml">XML</option><option value="dnsmasq">dnsmasq</option></select></label>
      <label class="check wide"><input type="checkbox" name="only_active" checked> Only active entries (skip expired, released, declined)</label>
      <label class="check wide"><input type="checkbox" name="keep_existing" checked> Keep existing reservations (a MAC that already has one is skipped)</label>
      <label class="check wide"><input type="checkbox" name="reserve_all"> Turn leases into reservations (otherwise only static entries are imported)</label>
    </div>
    <p id="dhcpImpSum" class="small"></p>
    <div class="scroll imp-table" id="dhcpImpBox" hidden><table>
      <thead><tr><th></th><th class="num">#</th><th>IP</th><th>MAC</th><th>Hostname</th><th>Name / guest</th><th>Action</th><th>Why</th></tr></thead>
      <tbody id="dhcpImpRows"></tbody></table></div>
    <p id="dhcpImpErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit" id="dhcpImpGo" disabled>Import</button></div>
  </form>
</dialog>

<dialog id="dhcpRDlg">
  <form id="dhcpRForm" class="form">
    <h2 id="dhcpRTitle">Reservation</h2>
    <div class="grid">
      <label class="wide">Guest network device<select name="guest"></select></label>
      <label>MAC address<input name="mac" placeholder="bc:24:11:12:34:56" spellcheck="false"></label>
      <label>IP address<input name="ip" spellcheck="false"></label>
      <label>Hostname<input name="hostname" placeholder="optional, e.g. web-01" spellcheck="false"></label>
      <label>Name<input name="name" maxlength="40" placeholder="optional, shown here only"></label>
    </div>
    <p class="muted small">The guest's own hostname is not changed. A running guest gets the new address when it renews its lease (or after a restart).</p>
    <p id="dhcpRErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="natDlg">
  <form id="natForm" class="form">
    <h2 id="natTitle">New NAT rule</h2>
    <div class="grid">
      <label>Name<input name="name" maxlength="40" placeholder="optional, e.g. guests"></label>
      <label>Source network (the guests)<input name="source" list="natNets" placeholder="10.10.10.0/24" spellcheck="false"></label>
      <label>Out via interface<select name="out_iface"></select></label>
      <label>Address<select name="mode"><option value="masquerade">Masquerade (the interface's address)</option><option value="snat">SNAT (a fixed address)</option></select></label>
      <label class="snat-only">SNAT address<select name="snat_ip"></select></label>
      <label class="wide">Comment<input name="comment" maxlength="120" placeholder="optional"></label>
      <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <datalist id="natNets"></datalist>
    <p class="muted small">A change on the internet-facing interface must be confirmed within 60 s, or it is reverted.</p>
    <p id="natFErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="sdnIDlg">
  <form id="sdnIForm" class="form">
    <h2>New IP reservation</h2>
    <div class="grid">
      <label>VNet<select name="vnet"></select></label>
      <label>Guest network device<select name="nic"></select></label>
      <label>MAC address<input name="mac" placeholder="bc:24:11:12:34:56" spellcheck="false"></label>
      <label>IP address<input name="ip" spellcheck="false"></label>
      <label>VM / CT ID<input name="vmid" inputmode="numeric" placeholder="optional"></label>
    </div>
    <p class="muted small">The guest always gets this address from DHCP. A running guest picks it up when it renews its lease (or after a restart).</p>
    <p id="sdnIErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="wgTDlg">
  <form id="wgTForm" class="form">
    <h2 id="wgTTitle">New tunnel</h2>
    <div class="grid">
      <label>Interface<input name="name" placeholder="wg0" spellcheck="false"></label>
      <label>UDP port<input name="port" inputmode="numeric"></label>
      <label>Tunnel address (this host)<input name="address" placeholder="10.99.0.1/24" spellcheck="false"></label>
      <label>Public endpoint for clients<input name="endpoint" placeholder="this host's public IP or name" spellcheck="false"></label>
      <label class="wide">Networks clients can reach (besides the tunnel)<textarea name="client_routes" rows="2" spellcheck="false" placeholder="10.10.10.0/24"></textarea></label>
      <label>DNS for clients<input name="dns" placeholder="optional, e.g. 10.10.10.1" spellcheck="false"></label>
      <label class="check"><input type="checkbox" name="nat" checked> NAT to guest networks</label>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled (up now and at boot)</label>
    </div>
    <p id="wgTErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" id="wgTCancel">Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="wgPDlg">
  <form id="wgPForm" class="form">
    <h2 id="wgPTitle">Add device</h2>
    <div class="grid">
      <label class="wide">Name<input name="name" maxlength="40" placeholder="e.g. laptop"></label>
      <label>Type<select name="kind"><option value="device">Device (phone, laptop) - keys generated here</option>
        <option value="site">Site / router - it has its own key</option></select></label>
      <label>VPN address<input name="address" placeholder="next free" spellcheck="false"></label>
      <label class="wide site-only">Its public key<input name="public_key" placeholder="44 characters, ends with =" spellcheck="false"></label>
      <label class="wide site-only">Networks behind it<input name="allowed_ips" placeholder="e.g. 192.168.77.0/24 (optional)" spellcheck="false"></label>
      <label class="site-only">Its endpoint<input name="endpoint" placeholder="optional: host:port" spellcheck="false"></label>
      <label class="site-only">Keepalive (s)<input name="keepalive" inputmode="numeric" placeholder="0"></label>
      <label class="check"><input type="checkbox" name="psk" checked> Pre-shared key (extra protection)</label>
      <label class="check"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p id="wgPErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" id="wgPCancel">Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>

<dialog id="wgCDlg">
  <h2 id="wgCTitle">Client configuration</h2>
  <p class="muted small">Import this into the WireGuard app on the device. It contains the device's private key - keep it private.</p>
  <textarea id="wgCText" rows="14" readonly style="width:100%"></textarea>
  <div class="actions"><button type="button" class="ghost" id="wgCCopy">Copy</button><button type="button" class="ghost" id="wgCDown">Download</button>
    <button type="button" id="wgCClose">Close</button></div>
</dialog>

<dialog id="askDlg" class="ask">
  <form method="dialog">
    <h2 id="askTitle"></h2>
    <p id="askText" class="muted"></p>
    <div id="askExtra"></div>
    <div class="actions"><button value="no" class="ghost">Cancel</button><button value="yes" id="askOk">OK</button></div>
  </form>
</dialog>

<dialog id="bkDlg">
  <form id="bkForm" class="form">
    <h2>Restore backup</h2>
    <p id="bkInfo" class="muted small"></p>
    <p class="muted small">Choose what to restore. Everything else stays as it is now. Host-specific settings (listen port, TLS
      certificate of this page, file paths) are never taken from a backup.</p>
    <div id="bkParts" class="grid"></div>
    <p id="bkNote" class="hint"></p>
    <p id="bkDErr" class="err"></p>
    <div class="actions"><button type="button" class="ghost" data-close>Cancel</button><button type="submit" class="danger">Restore</button></div>
  </form>
</dialog>

<dialog id="testDlg">
  <h2 id="testTitle">Test</h2>
  <ul id="testSteps" class="checks"></ul>
  <p class="muted small">Tests run on the Proxmox host itself. They show whether the host and guest side work,
    not whether your router, ISP or DNS sends outside traffic here. Watch the port hit counters for that.</p>
  <div class="actions"><button type="button" id="testAgain" class="ghost">Run again</button><button type="button" id="testClose">Close</button></div>
</dialog>

<dialog id="dlg">
  <form id="ruleForm" class="form">
    <h2 id="dlgTitle">Add rule</h2>
    <div class="grid">
      <label>Name<input name="name" maxlength="40" placeholder="e.g. web server"></label>
      <label>Group<input name="group" maxlength="30" list="ruleGroups" placeholder="default" autocomplete="off"></label>
      <datalist id="ruleGroups"></datalist>
      <label>Protocol<select name="proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="both">TCP + UDP</option></select></label>
      <label>Host port<input name="ext_port" required placeholder="8080 or 8000-8010"></label>
      <label class="wide">Guest<select name="guest"><option value="">— pick a guest to fill its IP —</option></select></label>
      <label>Destination IP<input name="ip" required placeholder="type it or pick a guest" spellcheck="false"></label>
      <label>Destination port<input name="int_port" placeholder="same as host port"></label>
      <p class="hint wide ip-hint" hidden></p>
      <label>Allowed source<input name="source" placeholder="any (or 203.0.113.0/24)"></label>
      <label>Incoming interface<select name="iface"><option value="">any</option></select></label>
      <label class="wide">Client IP<select name="client_ip">
        <option value="keep">Keep the client IP (DNAT only)</option>
        <option value="private">Masquerade private sources only (hairpin)</option>
        <option value="all">Masquerade all (SNAT) &mdash; guest sees this host</option>
        <option value="proxy">PROXY protocol (TCP, via nginx)</option>
      </select></label>
      <p class="hint wide ci-hint"></p>
      <label class="check wide"><input type="checkbox" name="enabled" checked> Enabled</label>
    </div>
    <p id="formErr" class="err"></p>
    <div class="actions"><button type="button" id="streamInstall" class="ghost" hidden>Install stream module</button><button type="button" id="cancel" class="ghost">Cancel</button><button type="submit">Save</button></div>
  </form>
</dialog>
<script src="/i18n.js"></script>
<script src="/app.js"></script>
</body></html>
"""

APP_CSS = r"""
:root{--bg:#f5f6f8;--card:#fff;--fg:#1d2330;--muted:#6b7280;--line:#e3e6eb;--accent:#e57000;--accent-fg:#fff;
--ok:#15803d;--ok-bg:#dcfce7;--bad:#b91c1c;--bad-bg:#fee2e2;--warn:#a16207;--warn-bg:#fef9c3;--input:#fff;
--btn:#eef0f3;--btn-line:#c9ced6;--link:#b35500}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--fg:#e6e8eb;--muted:#9aa3ae;--line:#2d333c;
--accent:#ff8a1f;--accent-fg:#14171c;--ok:#4ade80;--ok-bg:#14301f;--bad:#f87171;--bad-bg:#3a1717;--warn:#facc15;--warn-bg:#3a3010;--input:#14171c;
--btn:#2a3039;--btn-line:#48515d;--link:#ffa04d}}
*{box-sizing:border-box}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
h1{font-size:17px;margin:0}
h1.brand{display:flex;align-items:center;gap:9px}h1.brand img{flex:none;border-radius:6px}h2{font-size:16px;margin:0 0 14px}
code{font-size:12px;background:var(--line);padding:1px 4px;border-radius:4px}
header{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:12px 20px;background:var(--card);border-bottom:1px solid var(--line)}
main{max-width:1200px;margin:0 auto;padding:16px 20px}
.preview{margin:4px 0 8px}.preview-list{max-height:240px;overflow:auto;border:1px solid var(--line);border-radius:6px;padding:6px 8px;background:var(--bg)}
.preview-list>div{white-space:pre-wrap;word-break:break-all}.diff-add{color:var(--ok)}.diff-remove{color:var(--bad)}.diff-change{color:var(--warn)}
#pendingBar{max-width:1200px;margin:0 auto;padding:16px 20px 0}#pendingBar .warn-banner{margin-bottom:0}#pendingBar .warn-banner+.warn-banner{margin-top:8px}
.spacer{flex:1}.muted{color:var(--muted)}.small{font-size:12px}.pad{padding:16px;margin:0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px}
.scroll{overflow-x:auto}
.bar{display:flex;gap:8px;align-items:center;margin-bottom:12px;flex-wrap:wrap}
button{font:inherit;border:1px solid var(--accent);background:var(--accent);color:var(--accent-fg);padding:7px 14px;border-radius:7px;cursor:pointer;font-weight:600}
button:disabled{opacity:.5;cursor:default}
button.ghost{background:var(--btn);color:var(--fg);border-color:var(--btn-line);font-weight:600}
button.ghost:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
/* table/row actions (Edit, Test, Delete): coloured text so they read as buttons, a tint on hover */
button.link{background:none;border:1px solid transparent;color:var(--link);padding:3px 7px;font-weight:600;border-radius:6px}
button.link:hover:not(:disabled){background:var(--btn);border-color:var(--btn-line)}
button.link.del{color:var(--bad)}button.link.del:hover:not(:disabled){background:var(--bad-bg);border-color:transparent}
button.link:disabled{color:var(--muted)}
tr.group-row td{background:var(--bg);padding:5px 12px}.grp-head{display:flex;align-items:center;gap:8px;position:sticky;left:12px;width:max-content}.grp-head .link{font-size:12px;padding:1px 6px}
tr.group-row:not(:first-child) td{border-top:1px solid var(--line)}
button.grp-toggle{background:none;border:none;color:var(--fg);padding:2px 0;font-weight:700}
.lock-mark{font-size:12px}button.lock-btn{filter:grayscale(1);opacity:.55;padding:3px 5px}button.lock-btn.on,button.lock-btn:hover{filter:none;opacity:1}
h1.brand select.lang-sel{width:auto;padding:4px 6px;font-size:12px;font-weight:400;margin-left:auto}
select.lang-sel.wide-sel{max-width:260px}
a.link-btn{color:var(--link);font-weight:600;padding:3px 7px;border-radius:6px;text-decoration:none;font-size:inherit}
a.link-btn:hover{background:var(--btn)}
#bkRows .chip{margin-left:6px}#bkErr:empty,#bkMsg:empty{display:none}.form-card.wide-card{max-width:none}.sub-head.card-head{margin:0}.part-state{margin-left:6px}
button.danger{background:var(--bad);border-color:var(--bad);color:var(--accent-fg)}
dialog.ask{max-width:440px}dialog.ask h2{font-size:16px;margin:0 0 8px}dialog.ask p{margin:0 0 4px;white-space:pre-wrap}
table{width:100%;border-collapse:collapse;white-space:nowrap}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line)}
th{font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.03em}
tbody tr:last-child td{border-bottom:none}
tr.off td:not(:first-child){opacity:.45}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
td.arrow{color:var(--muted);padding:0 2px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.tag{display:inline-block;font-size:11px;font-weight:600;padding:1px 7px;border-radius:99px;background:var(--line);text-transform:uppercase}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{font-size:12px;padding:2px 9px;border-radius:99px;font-weight:600}
.chip.ok{background:var(--ok-bg);color:var(--ok)}.chip.bad{background:var(--bad-bg);color:var(--bad)}.chip.warn{background:var(--warn-bg);color:var(--warn)}
.switch{appearance:none;width:32px;height:18px;border-radius:99px;background:var(--line);position:relative;cursor:pointer;margin:0;vertical-align:middle}
.switch:after{content:"";position:absolute;top:2px;left:2px;width:14px;height:14px;border-radius:50%;background:#fff;transition:left .15s}
.switch:checked{background:var(--ok)}.switch:checked:after{left:16px}
.center{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}
.login{width:100%;max-width:340px;padding:24px;display:flex;flex-direction:column;gap:12px}
label{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:600;color:var(--muted)}
textarea{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg);background:var(--input);border:1px solid var(--line);border-radius:7px;padding:7px 9px;resize:vertical}
textarea:focus{outline:2px solid var(--accent);outline-offset:-1px}
.form-card{padding:18px 20px;max-width:680px;display:flex;flex-direction:column;gap:12px}.form-card h2{margin:0}
.form-card .actions{align-items:center}.form-card + .form-card{margin-top:14px}
.changes:empty{display:none}.changes{border-left:3px solid var(--ok);padding-left:12px}
.changes b{font-size:13px}.changes pre{white-space:pre-wrap;margin:4px 0 10px;font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--muted)}
a.chip{text-decoration:none}
input,select{font:inherit;color:var(--fg);background:var(--input);border:1px solid var(--line);border-radius:7px;padding:7px 9px;font-weight:400}
input:focus,select:focus{outline:2px solid var(--accent);outline-offset:-1px}
label.check{flex-direction:row;align-items:flex-start;gap:8px;font-weight:400;color:var(--fg);font-size:13px}
label.check input{margin-top:3px}
.err{color:var(--bad);margin:0;min-height:1em;font-size:13px}
#msg{font-size:13px;color:var(--muted)}
dialog{border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--fg);padding:22px;width:min(560px,calc(100vw - 32px))}
dialog::backdrop{background:rgba(0,0,0,.45)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.grid .wide{grid-column:1/-1}
.actions{display:flex;justify-content:flex-end;gap:8px;margin-top:8px}
.tabs{display:flex;gap:2px;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:2px}
.tabs a{padding:4px 12px;border-radius:6px;color:var(--muted);text-decoration:none;font-weight:600;font-size:13px}
.tabs a.on{background:var(--card);color:var(--fg);box-shadow:0 1px 2px rgba(0,0,0,.12)}
label.check.inline{display:inline-flex;align-items:center;margin-left:4px}label.check.inline input{margin:0}
.checks{list-style:none;margin:0;padding:4px 0}
.checks li{display:flex;gap:10px;align-items:flex-start;padding:8px 14px;border-bottom:1px solid var(--line)}
.checks li:last-child{border-bottom:none}
.checks .d{color:var(--muted);font-size:12px;white-space:pre-wrap;word-break:break-word}
.pill{flex:none;min-width:44px;text-align:center;font-size:11px;font-weight:700;padding:2px 6px;border-radius:5px;text-transform:uppercase;margin-top:1px}
.pill.ok{background:var(--ok-bg);color:var(--ok)}.pill.fail{background:var(--bad-bg);color:var(--bad)}
.pill.warn{background:var(--warn-bg);color:var(--warn)}.pill.info{background:var(--line);color:var(--muted)}
details.sec{margin-top:10px}
details.sec summary{cursor:pointer;padding:10px 14px;font-weight:600;list-style-position:inside}
details.sec pre{margin:0;padding:12px 14px;border-top:1px solid var(--line);overflow:auto;max-height:480px;
font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre}
#testDlg{width:min(640px,calc(100vw - 32px))}#testDlg .checks{border:1px solid var(--line);border-radius:8px;margin-bottom:10px}
.spin{color:var(--muted);padding:14px}
.banner{padding:10px 14px;margin-bottom:12px;color:var(--bad);border-color:var(--bad);white-space:pre-wrap;font-size:13px}
.netbar{display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px;padding:10px 14px;margin-bottom:12px}
.netbar .hint{flex-basis:100%;margin:2px 0 0}
button.net{display:inline-flex;gap:6px;align-items:center;background:var(--bg);color:var(--fg);border:1px solid var(--line);
padding:3px 10px;font-weight:400;font-size:12px;border-radius:99px}
button.net:hover{border-color:var(--muted)}button.net.wan{border-color:var(--accent)}
.net .nif{font-weight:600}.ntag{font-size:10px;font-weight:700;text-transform:uppercase;color:var(--accent)}.ntag.pub{color:var(--ok)}
.bars{display:flex;gap:1px;align-items:flex-end;height:18px}.bars i{width:3px;height:100%;border-radius:1px;background:var(--ok);opacity:.85}
.bars i.no{background:var(--bad)}.pill.up{background:var(--ok-bg);color:var(--ok)}.pill.down{background:var(--bad-bg);color:var(--bad)}
.pill.unknown{background:var(--line);color:var(--muted)}.pill.failing{background:var(--warn-bg);color:var(--warn)}.pill.high{background:var(--bad-bg);color:var(--bad)}
.pill.admin{background:var(--warn-bg);color:var(--warn)}.pill.low{background:var(--line);color:var(--muted)}
.warn-banner{color:var(--fg);border-color:var(--warn);background:var(--warn-bg);display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.sub-head{display:flex;align-items:center;gap:10px;margin:22px 0 10px}.sub-head h2{margin:0;font-size:15px}
.sub-head button{padding:4px 12px;font-size:13px}
.hint{margin:-4px 0 0;font-size:12px;color:var(--muted)}.hint.bad{color:var(--bad)}
form > .hint{margin:12px 0 0}
#wcFields:empty{display:none}
.names a{color:var(--fg);text-decoration:none;font-weight:500}.names a:hover{text-decoration:underline}
.dns-card .dns-field{margin:8px 0}.dns-card .dns-field>span{display:block;font-size:13px;color:var(--muted);margin-bottom:4px}
.check-list{display:flex;flex-wrap:wrap;gap:4px 16px}.dns-test{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px;border-top:1px solid var(--line);padding-top:10px}
.dns-test input{width:260px}#dhcpDnsSelf{display:block;margin-top:2px;font-size:12px}
.wg-unknown{padding:12px 14px;margin-bottom:14px;border-color:var(--warn)}.wg-unknown h3{margin:0 0 4px;font-size:15px}
.dhcp-card{padding:12px 14px;margin-bottom:12px}.export-sel{width:auto}.imp-count{margin-left:10px}.imp-count b{margin-left:4px}.imp-table{max-height:320px;overflow:auto}
dialog.wide-dlg{width:min(980px,96vw)}.dhcp-card .dhcp-head{margin:0 0 6px}.dhcp-card .dhcp-tools{margin:6px 0}.dhcp-card .meta{color:var(--muted);font-size:12px;margin:0}.dhcp-card .sub-head{flex-wrap:wrap;gap:8px}.dhcp-card pre{max-height:120px;overflow:auto}
.names .alias{display:block;color:var(--muted);font-size:12px}.warn-text{color:var(--warn)}
.pending-bar{display:flex;align-items:center;gap:10px;padding:10px 14px;margin-bottom:12px;border-color:var(--warn);background:var(--warn-bg);color:var(--warn)}
#view-network .sub-head{flex-wrap:wrap}#view-network .sub-head button{white-space:nowrap}
tr.sub td:first-child{padding-left:22px}#sdnZones td .chip{margin-left:6px;font-family:inherit}
.mockbar{padding:12px 14px;margin-bottom:12px;display:flex;flex-direction:column;gap:6px;border-style:dashed;border-color:var(--warn)}
.mockbtns{display:flex;flex-wrap:wrap;gap:6px}.mockbtns button{padding:4px 10px;font-size:12px}
@media (max-width:560px){.grid{grid-template-columns:1fr}header,main,#pendingBar{padding-left:16px;padding-right:16px}}
"""

APP_JS = r"""
'use strict';
const $ = s => document.querySelector(s);

// ---- i18n: text is translated where it enters the page (initial HTML + a MutationObserver), using the I18N catalog
// from /i18n.js: exact texts, and templates whose {0}, {1}, ... match any value. Misses stay English.
const LANGS = {en: 'English', ru: 'Русский', uz: 'Oʻzbekcha'};
const LANG = (() => {
  try { const l = localStorage.getItem('pvegw.lang'); if (LANGS[l]) return l; } catch (e) { /* storage blocked */ }
  const n = (navigator.language || '').slice(0, 2).toLowerCase();
  return LANGS[n] ? n : 'en';
})();
const TR = {exact: new Map(), pats: [], cache: new Map(), mine: new Set()};  // mine: texts we produced
const norm = s => s.replace(/\s+/g, ' ').trim();
if (LANG !== 'en') {
  const col = LANG === 'ru' ? 0 : 1;
  for (const [k0, v] of Object.entries(window.I18N || {})) {
    const t = v && v[col], k = norm(k0);  // looked up whitespace-normalised, like the page text
    if (!t) continue;
    if (!/\{\d+\}/.test(k)) { TR.exact.set(k, t); continue; }
    const letters = (k.replace(/\{\d+\}/g, '').match(/[A-Za-z]/g) || []).length;
    if (!letters) continue;  // "{0} {1}" would match anything
    // short templates ("{0} h") only match numbers; a single value followed by only a word or two of text
    // ("{0} rules") only matches one word there - otherwise they would swallow whole sentences
    const words = (k.replace(/\{\d+\}/g, '').match(/[A-Za-z]+/g) || []).length + 9 * ((k.match(/\{\d+\}/g) || []).length - 1);
    const re = new RegExp('^' + k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\\\{(\d+)\\\}/g, (m, n, at) =>
      letters < 3 ? '(\\d[\\d.,]*)' : at === 0 && words <= 2 ? '(\\S+)' : '(.+?)') + '$', 's');
    TR.pats.push({re, t, lit: k.replace(/\{\d+\}/g, '').length});
  }
  TR.pats.sort((a, b) => b.lit - a.lit);  // most specific template first
}
function tr(s, depth) {
  if (LANG === 'en' || !s || !/[A-Za-z]{2}/.test(s)) return s;
  const key = norm(s);
  if (TR.mine.has(key)) return s;  // already translated - the observer sees our own changes too
  let out = TR.cache.get(key);
  if (out === undefined) {
    out = TR.exact.get(key);
    if (out === undefined) {
      for (const p of TR.pats) {
        const m = key.match(p.re);
        if (m) {  // values can be texts themselves ("{0} - nginx can't reach ..." with "502 via ...")
          out = p.t.replace(/\{(\d+)\}/g, (_, i) => { const v = m[+i + 1]; return v === undefined ? '' : (depth || 0) < 2 ? tr(v, (depth || 0) + 1) : TR.exact.get(v) || v; });
          break;
        }
      }
    }
    if (TR.cache.size > 5000) TR.cache.clear();
    TR.cache.set(key, out === undefined ? null : out);
  }
  if (!out) return s;
  if (TR.mine.size > 20000) TR.mine.clear();
  TR.mine.add(norm(out));
  const lead = s.match(/^\s*/)[0], trail = s.match(/\s*$/)[0];
  return lead + out + trail;
}
const NO_TR = 'script,style,code,pre,textarea,.no-tr';
const TR_ATTRS = ['placeholder', 'title', 'aria-label'];
function trTree(root) {
  if (LANG === 'en') return;
  if (root.nodeType === 3) { if (root.parentElement && !root.parentElement.closest(NO_TR)) { const v = tr(root.nodeValue); if (v !== root.nodeValue) root.nodeValue = v; } return; }
  if (root.nodeType !== 1 || root.closest(NO_TR)) return;
  const els = [root, ...root.querySelectorAll('[placeholder],[title],[aria-label]')];
  for (const e of els) for (const a of TR_ATTRS) if (e.hasAttribute(a)) { const v = tr(e.getAttribute(a)); if (v !== e.getAttribute(a)) e.setAttribute(a, v); }
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {acceptNode: n => n.parentElement.closest(NO_TR) ? 2 : 1});
  for (let n = w.nextNode(); n; n = w.nextNode()) { const v = tr(n.nodeValue); if (v !== n.nodeValue) n.nodeValue = v; }
}
if (LANG !== 'en') {
  document.documentElement.lang = LANG;
  trTree(document.body);
  new MutationObserver(ms => { for (const m of ms) {
    if (m.type === 'childList') m.addedNodes.forEach(trTree);
    else if (m.type === 'characterData') trTree(m.target);
    else if (m.type === 'attributes') { const v = tr(m.target.getAttribute(m.attributeName) || ''); if (v && v !== m.target.getAttribute(m.attributeName)) m.target.setAttribute(m.attributeName, v); }
  } }).observe(document.body, {childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: TR_ATTRS});
}
for (const sel of document.querySelectorAll('.lang-sel')) {
  for (const [k, v] of Object.entries(LANGS)) sel.append(Object.assign(document.createElement('option'), {value: k, textContent: v}));
  sel.value = LANG;
  sel.classList.add('no-tr');
  sel.onchange = () => { try { localStorage.setItem('pvegw.lang', sel.value); } catch (e) { /* storage blocked */ } location.reload(); };
}
load.n = 0;
let S = {rules: [], counters: {}, ifaces: []}, guests = null, editing = null, timer = null, view = 'rules', testing = null;

async function api(method, path, body) {
  const r = await fetch(path, {method, credentials: 'same-origin',
    headers: {'Content-Type': 'application/json', 'X-PVEGW': '1'},
    body: body === undefined ? undefined : JSON.stringify(body)});
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/api/login') { showLogin(); throw new Error('Login required'); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

// Confirmation for every change: ask(title, detail, okLabel, danger) -> Promise<boolean>. Escape / Cancel = no.
function ask(title, text, ok, danger, extra) {
  const d = $('#askDlg');
  if (d.open) { d.returnValue = ''; d.onclose && d.onclose(); d.onclose = null; d.close(); }  // a second click: the first question is cancelled
  $('#askTitle').textContent = title; $('#askText').textContent = text || ''; $('#askText').hidden = !text;
  $('#askExtra').replaceChildren(...(extra ? [extra] : []));
  $('#askOk').textContent = ok || 'Save'; $('#askOk').classList.toggle('danger', !!danger);
  d.returnValue = '';
  return new Promise(res => { d.onclose = () => res(d.returnValue === 'yes'); d.showModal(); $('#askOk').focus(); });
}
// What a change would do (?dry_run=1 answer): the config differences, failed checks, and the parts it applies.
function previewBox(p) {
  const sym = {add: '+', remove: '−', change: '~'};
  const rows = (p.changes || []).slice(0, 40).map(c => el('div', {class: 'mono small'},
    el('span', {class: 'diff-' + c.op, textContent: sym[c.op] + ' '}), el('span', {class: 'no-tr', textContent: c.path}),
    c.op === 'change' ? el('span', {class: 'muted no-tr', textContent: ': ' + c.old + ' → ' + c.new}) : null));
  const bad = Object.entries(p.tests || {}).filter(([, v]) => v !== 'ok');
  return el('div', {class: 'preview'},
    el('p', {class: 'muted small', textContent: p.components.length ? 'Applies: ' + p.components.join(', ') : 'Nothing on the host changes.'}),
    ...bad.map(([k, v]) => el('p', {class: 'err', textContent: k + ': ' + v})),
    rows.length ? el('div', {class: 'preview-list'}, ...rows) : el('p', {class: 'muted small', textContent: 'No changes.'}),
    (p.changes || []).length > 40 ? el('p', {class: 'muted small', textContent: '… and ' + (p.changes.length - 40) + ' more'}) : null);
}
// Checkbox toggles: put the box back when the change is not confirmed.
async function askToggle(e, what) {
  if (await ask((e.target.checked ? 'Enable ' : 'Disable ') + what + '?', 'The change is applied right away.', e.target.checked ? 'Enable' : 'Disable', !e.target.checked)) return true;
  e.target.checked = !e.target.checked; return false;
}

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e[k] = v;
  }
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

function fmtBytes(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + ' ' + u[i];
}

function flash(t, isErr) {
  const m = $('#msg'); m.textContent = t; m.style.color = isErr ? 'var(--bad)' : '';
  clearTimeout(flash.t); flash.t = setTimeout(() => m.textContent = '', isErr ? 8000 : 3000);
}

function showLogin() {
  clearInterval(timer); timer = null;
  $('#app').hidden = true; $('#login').hidden = false;
  $('#loginForm').password.focus();
  fetch('/api/authinfo').then(r => r.json()).then(a => {
    $('#loginForm').username.value = a.user;
    $('#loginHint').textContent = a.mock ? 'Mock mode (simulated host): admin / admin'
      : a.mode === 'local' ? 'Sign in with the local pve-gateway account' : 'Sign in with your Proxmox account';
  }).catch(() => {});
}

async function load() {
  const prev = S.web_ports;
  S = await api('GET', '/api/state' + (view === 'domains' && !(load.n++ % 6) ? '?ports=1' : ''));  // ports check every ~30s
  if (S.web_ports === null && prev) S.web_ports = prev;
  $('#login').hidden = true; $('#app').hidden = false;
  setPending(S.pending);
  render();
  if (!load.started) { load.started = true; setView(); }
  if (!timer) timer = setInterval(() => {
    if (!document.hidden && view !== 'debug' && view !== 'settings' && ![...document.querySelectorAll('dialog')].some(x => x.open)) load().catch(() => {});
    else if (PEND.length) loadPending();
    if (!document.hidden && view === 'monitor' && !$('#monDlg').open) loadMonitor();
    if (!document.hidden && view === 'security') { loadSecurity(); if (!$('#fwDlg').open) loadFirewall(); }
    if (!document.hidden && view === 'vpn' && ![...document.querySelectorAll('dialog')].some(x => x.open)) loadVpn();
    if (!document.hidden && view === 'network' && ![...document.querySelectorAll('dialog')].some(x => x.open)) loadNetwork();
  }, 5000);
}

// ---- changes waiting for confirmation (firewall, ...): applied now, reverted by the server unless kept in time
const PEND_TEXT = {firewall: 'The new firewall is active.', nat: 'The new outbound NAT is active.', bridge_ips: 'The new bridge addresses are active.'};
let PEND = [], pendTick = null, PEND_LEFT = {};
function loadPending() { return api('GET', '/api/pending').then(r => setPending(r.pending)).catch(() => {}); }
function setPending(list) {
  list = list || [];
  const key = l => l.map(p => p.component).join(',');
  const same = key(list) === key(PEND);
  PEND = list.map(p => Object.assign({}, p, {until: Date.now() + p.seconds * 1000}));
  if (!same) renderPending();
  if (PEND.length && !pendTick) pendTick = setInterval(tickPending, 1000);
  tickPending();
}
function renderPending() {
  const bar = $('#pendingBar');
  bar.hidden = !PEND.length;
  PEND_LEFT = {};
  for (const p of PEND) PEND_LEFT[p.component] = el('b', {class: 'no-tr'});
  bar.replaceChildren(...PEND.map(p => el('div', {class: 'card banner warn-banner'},
    el('span', {textContent: PEND_TEXT[p.component] || p.what}), el('b', {textContent: 'Can you still reach this page?'}),
    el('span', {textContent: 'It is reverted in'}), PEND_LEFT[p.component] || null, el('span', {textContent: 's unless you keep it.'}),
    el('span', {class: 'spacer'}),
    el('button', {type: 'button', textContent: 'Keep', onclick: () => endPending(p.component, 'confirm')}),
    el('button', {type: 'button', class: 'ghost', textContent: 'Revert now', onclick: () => endPending(p.component, 'revert')}))));
}
function tickPending() {
  const now = Date.now();
  for (const p of PEND) {
    const b = PEND_LEFT[p.component];
    if (b) b.textContent = Math.max(0, Math.ceil((p.until - now) / 1000));
  }
  if (PEND.some(p => p.until < now - 1500)) loadPending().then(pendingReload);
  if (!PEND.length && pendTick) { clearInterval(pendTick); pendTick = null; }
}
async function endPending(comp, action) {
  try { const r = await api('POST', '/api/pending/' + comp + '/' + action, {});
    if (r.problems && r.problems.length) flash(r.problems.join('; '), true); }
  catch (e) { flash(e.message, true); }
  await loadPending();
  pendingReload();
}
function pendingReload() {  // the page shows the state that is active again
  if (view === 'security') loadFirewall(true);
  if (view === 'network') { loadNat(); loadBip(); }
}

function netLabel(iface) {
  const ips = (S.networks || []).filter(n => n.iface === iface);
  return ips.length ? iface + ' — ' + ips.map(n => n.cidr + (n.public ? ' public' : '') + (n.wan ? ' · WAN' : '')).join(', ') : iface;
}

function renderNet() {
  const nets = S.networks || [], pub = nets.filter(n => n.public), wan = nets.find(n => n.wan);
  const lan = nets.filter(n => !n.wan && !n.public);
  for (const [id, mode] of [['#netRules', 'ports'], ['#netDomains', 'domains']]) {
    const box = $(id); box.hidden = !nets.length;
    if (!nets.length) continue;
    let tip = '', tip2 = '';  // two text nodes: each sentence is translated on its own
    if (pub.length) tip = (mode === 'domains' ? 'Point DNS A records at ' : 'Forwarded ports are reachable at ') + pub.map(n => n.ip).join(', ') + '.';
    else if (wan) tip = 'This host is behind NAT (' + wan.ip + ' is private): forward the ports on your router to ' + wan.ip +
      (mode === 'domains' ? ' and point DNS at the router\'s public IP.' : '.');
    if (mode === 'ports' && lan.length) tip2 = 'Guests on ' + lan.map(n => n.iface).join(', ') +
      ' answer forwarded traffic directly only if their gateway is this host (' + lan.map(n => n.ip).join(', ') +
      '); behind another router (e.g. a firewall VM), enable Masquerade on the rule.';
    box.replaceChildren(el('span', {class: 'muted small', textContent: 'Host network'}),
      ...nets.map(n => el('button', {type: 'button', class: 'net' + (n.wan ? ' wan' : ''), title: 'Copy ' + n.ip,
        onclick: () => navigator.clipboard.writeText(n.ip).then(() => (mode === 'domains' ? domFlash : flash)('Copied ' + n.ip), () => {})},
        el('span', {class: 'nif', textContent: n.iface}), el('span', {class: 'mono', textContent: n.cidr}),
        n.public ? el('span', {class: 'ntag pub', textContent: 'public'}) : null,
        n.wan ? el('span', {class: 'ntag', textContent: 'wan'}) : null)),
      tip || tip2 ? el('p', {class: 'hint'}, tip, tip && tip2 ? ' ' : '', tip2) : null);
  }
}

function render() {
  renderDomains();
  renderNet();
  $('#who').textContent = S.user + ' · v' + S.version;
  const st = $('#status'); st.replaceChildren();
  const chip = (cls, t, title) => st.append(el('span', {class: 'chip ' + cls, textContent: t, title: title || ''}));
  if (S.dry_run) chip('warn', 'DRY RUN', 'iptables commands are only printed');
  if (S.mock) chip('warn', 'MOCK', 'simulated Proxmox host - nothing real is touched');
  if (S.update && S.update.available) st.append(el('a', {class: 'chip ok', href: '#settings', textContent: 'v' + S.update.latest + ' available',
    title: 'a new pve-gateway version is available - update in Settings'}));
  if (S.ui_open) st.append(el('a', {class: 'chip warn', href: '#settings', textContent: 'UI open to all IPs',
    title: 'anyone can reach this login page - restrict it in Settings'}));
  chip(S.status.active ? 'ok' : 'bad', S.status.active ? 'rules active' : 'rules not loaded');
  chip(S.status.ip_forward ? 'ok' : 'bad', S.status.ip_forward ? 'ip_forward on' : 'ip_forward off');
  if (S.status.last_error) chip('bad', 'error', S.status.last_error);

  const tb = $('#rules'); tb.replaceChildren();
  $('#empty').hidden = S.rules.length > 0;
  renderGrouped(tb, 'rules', S.rules, 10, 'rule', ruleRow);
}

// ---- groups: rules and domains are shown per group; "default" first, headers only once a second group exists
let groupsClosed = {};
try { groupsClosed = JSON.parse(localStorage.getItem('pvegw.closedGroups') || '{}'); } catch (e) { groupsClosed = {}; }
function grouped(items) {
  const m = {};
  for (const x of items) (m[x.group || 'default'] = m[x.group || 'default'] || []).push(x);
  return Object.keys(m).sort((a, b) => (a !== 'default') - (b !== 'default') || a.localeCompare(b)).map(g => [g, m[g]]);
}
function groupNames(items) { return [...new Set(['default', ...items.map(x => x.group || 'default')])]; }
function renderGrouped(tb, kind, items, cols, noun, rowFn) {
  const gs = grouped(items);
  if (gs.length === 1 && gs[0][0] === 'default') { for (const x of items) tb.append(rowFn(x)); return; }
  for (const [g, xs] of gs) {
    const key = kind + ':' + g, closed = !!groupsClosed[key], on = xs.filter(x => x.enabled).length;
    tb.append(el('tr', {class: 'group-row'}, el('td', {colSpan: cols}, el('div', {class: 'grp-head'},
      el('button', {class: 'grp-toggle', textContent: (closed ? '▸ ' : '▾ ') + g, 'aria-expanded': String(!closed), onclick: () => {
        if (closed) delete groupsClosed[key]; else groupsClosed[key] = 1;
        try { localStorage.setItem('pvegw.closedGroups', JSON.stringify(groupsClosed)); } catch (e) { /* private mode */ }
        kind === 'rules' ? render() : renderDomains(); }}),
      el('span', {class: 'muted small', textContent: xs.length + ' ' + noun + (xs.length === 1 ? '' : 's') + (on < xs.length ? ' · ' + (xs.length - on) + ' off' : '')}),
      el('button', {class: 'link', textContent: '+ Add', title: 'add a ' + noun + ' to this group', onclick: () => kind === 'rules' ? openDlg(null, g) : openDomDlg(null, g)}),
      g === 'default' ? null : el('button', {class: 'link', textContent: 'Rename', onclick: () => renameGroup(kind, g)}),
      g === 'default' ? null : el('button', {class: 'link', textContent: 'Ungroup', title: 'move these ' + noun + 's to the default group', onclick: () => renameGroup(kind, g, 'default')})))));
    if (!closed) for (const x of xs) tb.append(rowFn(x));
  }
}
async function renameGroup(kind, from, to) {
  if (to === undefined) {
    to = prompt(tr('New name for group "' + from + '" (empty = default)'), from);
    if (to === null || to.trim() === from) return;
  }
  to = to.trim() || 'default';
  const n = (kind === 'rules' ? S.rules : S.domains).filter(x => (x.group || 'default') === from).length;
  if (!await ask(to === 'default' ? 'Ungroup "' + from + '"?' : 'Rename group "' + from + '" to "' + to + '"?',
    'Moves ' + n + ' ' + (kind === 'rules' ? 'rule' : 'domain') + (n === 1 ? '' : 's') + (to === 'default' ? ' to the default group' : '') +
    '. Only how they are listed changes - nothing is re-applied.', to === 'default' ? 'Ungroup' : 'Rename')) return;
  const flashFn = kind === 'rules' ? flash : domFlash;
  try { await api('POST', '/api/groups', {kind, from, to}); flashFn('Group saved'); } catch (e) { flashFn(e.message, true); }
  load().catch(() => {});
}
function fillGroups(list, items) { $(list).replaceChildren(...groupNames(items).map(g => el('option', {value: g}))); }

function ruleRow(r) {
    const c = S.counters[r.id];
    return el('tr', {class: r.enabled ? '' : 'off'},
      el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: r.enabled, disabled: r.locked, title: r.locked ? 'locked - unlock to change' : r.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, 'rule "' + (r.name || r.ext_port) + '"')) save(r.id, Object.assign({}, r, {enabled: e.target.checked})).catch(() => {}); }})),
      el('td', {}, r.name || '—', r.locked ? el('span', {class: 'lock-mark', textContent: ' 🔒', title: 'locked'}) : null),
      el('td', {}, el('span', {class: 'tag', textContent: r.proto === 'both' ? 'tcp+udp' : r.proto})),
      el('td', {class: 'mono', textContent: r.ext_port}),
      el('td', {class: 'arrow', textContent: '→'}),
      el('td', {class: 'mono', textContent: r.ip + ':' + (r.int_port || r.ext_port) + ({all: ' ⇄', private: ' ⇄', proxy: ' ⓟ'}[r.client_ip] || ''),
        title: {all: 'masquerade on', private: 'masquerade private sources only', proxy: 'PROXY protocol'}[r.client_ip] || ''}),
      el('td', {class: 'mono', textContent: r.source || 'any'}),
      el('td', {class: 'mono', textContent: r.iface || 'any'}),
      el('td', {class: 'num', textContent: c ? c[0] + ' · ' + fmtBytes(c[1]) : '—', title: 'new connections · bytes'}),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Test', onclick: () => runTest(r)}),
        lockBtn('rules', r, 'rule "' + (r.name || r.ext_port) + '"'),
        el('button', {class: 'link', textContent: 'Edit', disabled: r.locked, title: r.locked ? 'locked - unlock to change' : '', onclick: () => openDlg(r)}),
        el('button', {class: 'link del', textContent: 'Delete', disabled: r.locked, title: r.locked ? 'locked - unlock to change' : '', onclick: () => del(r)})));
}

// ---- lock: a locked rule / domain can't be edited, switched or deleted until it is unlocked (checked on the server too)
function lockBtn(kind, x, what) {
  return el('button', {class: 'link lock-btn' + (x.locked ? ' on' : ''), textContent: x.locked ? '🔒' : '🔓',
    'aria-label': x.locked ? 'Unlock' : 'Lock',
    title: x.locked ? 'Locked - click to unlock' : 'Lock: protect against edits, switching off and deleting', onclick: async () => {
      if (!await ask((x.locked ? 'Unlock ' : 'Lock ') + what + '?', x.locked ? 'It can be edited, switched off and deleted again.' :
        'It can no longer be edited, switched off, deleted or moved to another group until you unlock it.', x.locked ? 'Unlock' : 'Lock', x.locked)) return;
      const f = kind === 'rules' ? flash : domFlash;
      try { await api('POST', '/api/' + kind + '/' + x.id + '/lock', {locked: !x.locked}); f(x.locked ? 'Unlocked' : 'Locked'); } catch (e) { f(e.message, true); }
      load().catch(() => {});
    }});
}

async function save(id, data) {
  try {
    await api(id ? 'PUT' : 'POST', id ? '/api/rules/' + id : '/api/rules', data);
    flash('Saved and applied'); await load(); return true;
  } catch (e) { flash(e.message, true); await load().catch(() => {}); throw e; }
}

async function del(r) {
  if (!await ask('Delete rule "' + (r.name || r.ext_port) + '"?', 'Host port ' + r.ext_port + ' stops forwarding to ' + r.ip + '.', 'Delete', true)) return;
  try { await api('DELETE', '/api/rules/' + r.id); flash('Deleted'); await load(); } catch (e) { flash(e.message, true); }
}

async function fillGuests(sel = $('#ruleForm').guest) {
  if (!guests) {
    try { guests = (await api('GET', '/api/guests')).guests; } catch (e) { guests = []; }
    setTimeout(() => guests = null, 30000);
  }
  sel.replaceChildren(el('option', {value: '', textContent: guests.length ? '— pick a guest to fill its IP —' : '— no guests found —'}));
  for (const g of guests) {
    const label = g.vmid + ' ' + (g.name || '') + ' (' + (g.type === 'lxc' ? 'CT' : 'VM') + (g.status !== 'running' ? ', ' + g.status : '') + ')';
    const src = {agent: '', lxc: '', arp: ' · from ARP', ipam: ' · SDN IPAM', 'cloud-init': ' · cloud-init', config: ' · config'}[g.source] || '';
    if (!g.ips.length) sel.append(el('option', {value: '?' + g.vmid, title: g.hint || '',  // selectable: you type the IP
      textContent: label + ' — IP unknown, type it' + (g.hint && g.status === 'running' ? ' (' + (/agent/.test(g.hint) ? 'no guest agent' : g.hint) + ')' : '')}));
    for (const ip of g.ips) sel.append(el('option', {value: ip, textContent: label + ' — ' + ip + src}));
  }
}

function openDlg(r, group) {
  editing = r ? r.id : null;
  const f = $('#ruleForm');
  $('#dlgTitle').textContent = r ? 'Edit rule' : 'Add rule';
  $('#formErr').textContent = ''; $('#streamInstall').hidden = true;
  f.querySelector('.ip-hint').hidden = true;
  const iface = f.iface; iface.replaceChildren(el('option', {value: '', textContent: 'any'}));
  for (const i of S.ifaces) iface.append(el('option', {value: i, textContent: netLabel(i)}));
  r = r || {proto: 'tcp', enabled: true};
  for (const k of ['name', 'proto', 'ext_port', 'ip', 'int_port', 'source', 'iface']) f[k].value = r[k] || '';
  fillGroups('#ruleGroups', S.rules); f.group.value = r.id ? (r.group === 'default' ? '' : r.group || '') : group && group !== 'default' ? group : '';
  if (r.iface && !S.ifaces.includes(r.iface)) iface.append(el('option', {value: r.iface, textContent: r.iface, selected: true}));
  f.client_ip.value = r.client_ip || (r.masq ? 'all' : 'keep'); f.enabled.checked = r.enabled !== false;
  ciHint(f);
  $('#dlg').showModal();
  (r.id ? f.name : f.ext_port).focus();
  fillGuests();
}

// What the guest sees as the source with each client IP mode
const CI_HINTS = {
  keep: "The guest sees the real client IP. Its default gateway must be this host, and other guests can't reach it via the public IP.",
  private: "Internet clients keep their real IP (the guest's gateway must be this host). Private sources - other guests, LAN, VPN - are masqueraded, so they can reach it via the public IP too.",
  all: "The guest sees this host's IP instead of the client's. Works when the guest's gateway is not this host.",
  proxy: "nginx on this host forwards the connection and sends the client IP in a PROXY protocol v1 header. Works with any gateway, but the guest's service must accept PROXY protocol (nginx: listen ... proxy_protocol; HAProxy: accept-proxy). TCP only, needs nginx.",
};
function ciHint(f) { f.querySelector('.ci-hint').textContent = CI_HINTS[f.client_ip.value] || ''; }
$('#ruleForm').client_ip.addEventListener('change', () => ciHint($('#ruleForm')));

// Picking a guest fills its IP; for a guest whose IP wasn't detected, focus the field and say why.
function pickGuest(f, setName) {
  const v = f.guest.value, hint = f.querySelector('.ip-hint');
  hint.hidden = !v.startsWith('?');
  if (!v) return;
  if (setName && !f.name.value) f.name.value = f.guest.selectedOptions[0].textContent.split(' (')[0].replace(/^\d+ /, '').slice(0, 40);
  if (!v.startsWith('?')) { f.ip.value = v; return; }
  const g = (guests || []).find(x => x.vmid === +v.slice(1)) || {};
  f.ip.value = ''; f.ip.focus();
  const why = (g.hint || '').replace(/ \(or type the IP\)$/, '');
  hint.textContent = 'IP of ' + (g.name || 'this guest') + ' not detected' + (why ? ': ' + why : '') +
    '. Type it in the IP field - inside the guest, `ip -4 addr` shows it.';
}
$('#ruleForm').guest.addEventListener('change', () => pickGuest($('#ruleForm'), true));

$('#ruleForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, d = {};
  for (const k of ['name', 'proto', 'ext_port', 'ip', 'int_port', 'source', 'iface', 'group']) d[k] = f[k].value.trim();
  d.client_ip = f.client_ip.value; d.enabled = f.enabled.checked;
  $('#streamInstall').hidden = true;
  if (!saveConfirmed && !await ask((editing ? 'Save changes to rule ' : 'Create rule ') + '"' + (d.name || d.ext_port) + '"?',
    (d.proto === 'both' ? 'TCP+UDP' : d.proto.toUpperCase()) + ' ' + d.ext_port + ' → ' + d.ip + (d.int_port ? ':' + d.int_port : '') +
    (d.enabled ? '. iptables is updated right away.' : ' (disabled).') + ' Group: ' + (d.group || 'default') + '.', editing ? 'Save' : 'Create')) return;
  try {
    await api(editing ? 'PUT' : 'POST', editing ? '/api/rules/' + editing : '/api/rules', d);
    $('#dlg').close(); flash('Saved and applied'); load();
  } catch (err) {
    $('#formErr').textContent = err.message;
    $('#streamInstall').hidden = !/libnginx-mod-stream/.test(err.message);  // PROXY protocol needs nginx's stream module
  }
});

// PROXY protocol rules need nginx's stream module (a separate package on Debian): install it, then save again.
let saveConfirmed = false;
$('#streamInstall').onclick = async () => {
  if (!await ask('Install the nginx stream module?', 'Runs: apt-get install libnginx-mod-stream. Then the rule is saved again.', 'Install')) return;
  const b = $('#streamInstall'); b.disabled = true; b.textContent = 'Installing…';
  try {
    await api('POST', '/api/nginx/stream-install', {});
    b.hidden = true; saveConfirmed = true;
    $('#ruleForm').requestSubmit();
  } catch (err) { $('#formErr').textContent = err.message; }
  finally { saveConfirmed = false; b.disabled = false; b.textContent = 'Install stream module'; }
};

$('#cancel').onclick = () => $('#dlg').close();
$('#addBtn').onclick = () => openDlg(null);
$('#reapply').onclick = async () => {
  try { await api('POST', '/api/apply'); flash('Rules re-applied'); load(); } catch (e) { flash(e.message, true); }
};
$('#logout').onclick = async () => { await api('POST', '/api/logout').catch(() => {}); showLogin(); };

let tfaId = null;
function resetTfa() { tfaId = null; $('#tfaRow').hidden = true; $('#loginForm').code.required = false; $('#loginForm').code.value = ''; }
$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, btn = f.querySelector('button');
  $('#loginErr').textContent = ''; btn.disabled = true;
  try {
    const r = await api('POST', '/api/login', tfaId ? {tfa_id: tfaId, code: f.code.value.trim()}
      : {username: f.username.value.trim(), password: f.password.value});
    if (r.tfa) {  // Proxmox account with two-factor: ask for the code
      tfaId = r.tfa; $('#tfaRow').hidden = false; f.code.required = true; f.code.focus();
    } else { resetTfa(); f.password.value = ''; await load(); }
  } catch (err) {
    $('#loginErr').textContent = err.message + (tfaId ? ' - enter your password again' : '');
    if (tfaId) resetTfa();
  }
  btn.disabled = false;
});

// ---- domains
function certChip(cert, job, label) {
  if (job && job.state === 'pending') return el('span', {class: 'chip warn', textContent: 'issuing…', title: job.msg});
  if (cert && cert.exists) return el('span', {class: 'chip ' + (cert.days < 14 ? 'warn' : 'ok'),
    textContent: label + ' · ' + cert.days + 'd', title: 'certificate expires in ' + cert.days + ' days (auto-renewed)'});
  if (job && job.state === 'error') return el('span', {class: 'chip bad', textContent: 'cert error', title: job.msg});
  return el('span', {class: 'chip bad', textContent: 'no certificate'});
}

function clickable(chip, d) {
  if (!/bad/.test(chip.className)) return chip;
  chip.style.cursor = 'pointer'; chip.title = (chip.title ? chip.title + '\n\n' : '') + 'Click to run the test and see why';
  chip.onclick = () => runTestUrl('Test: ' + d.domain + ' → ' + d.ip + ':' + d.port, '/api/domains/' + d.id + '/test');
  return chip;
}

function tlsCell(d) { return clickable(tlsCell0(d), d); }
function tlsCell0(d) {
  const st = (S.domain_status || {})[d.id] || {}, job = st.job, cert = st.cert;
  if (d.tls === 'none') return el('span', {class: 'tag', textContent: 'http only'});
  if (d.tls === 'wildcard') {
    if (!st.wildcard) return el('span', {class: 'chip bad', textContent: 'no wildcard', title: 'no enabled wildcard certificate covers this domain'});
    const c = certChip(cert, job, st.wildcard); return c;
  }
  if (job && job.state === 'pending') return el('span', {class: 'chip warn', textContent: 'issuing…'});
  if (cert && cert.exists) return el('span', {class: 'chip ' + (cert.days < 14 ? 'warn' : 'ok'),
    textContent: 'https · ' + cert.days + 'd', title: 'certificate expires in ' + cert.days + ' days (auto-renewed)'});
  if (job && job.state === 'error') return el('span', {class: 'chip bad', textContent: 'cert error', title: job.msg});
  return el('span', {class: 'chip bad', textContent: 'no certificate'});
}

function renderWildcards() {
  const tb = $('#wildcards'), ws = S.wildcards || [], prov = S.dns_providers || {};
  tb.replaceChildren();
  $('#wcEmpty').hidden = ws.length > 0;
  for (const w of ws) {
    const st = (S.wildcard_status || {})[w.id] || {};
    tb.append(el('tr', {class: w.enabled ? '' : 'off'},
      el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: w.enabled, title: w.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, 'wildcard *.' + w.zone)) saveWildcard(w.id, Object.assign({}, w, {enabled: e.target.checked})); }})),
      el('td', {class: 'names'}, el('span', {class: 'mono', textContent: '*.' + w.zone}), el('span', {class: 'alias', textContent: '+ ' + w.zone})),
      el('td', {textContent: (prov[w.provider] || {}).label || w.provider}),
      el('td', {}, certChip(st.cert, st.job, 'valid')),
      el('td', {class: 'muted small', textContent: (st.used_by || []).join(', ') || '—'}),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Issue', title: 'Request / renew now', onclick: () => wcCert(w)}),
        el('button', {class: 'link', textContent: 'Edit', onclick: () => openWcDlg(w)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: () => delWildcard(w)}))));
  }
}

function renderWebPorts() {
  const box = $('#webPorts'), ps = S.web_ports;
  if (!ps) { if (!(S.domains || []).length) box.hidden = true; return; }
  const bad = ps.filter(p => p.status === 'fail' || p.status === 'warn');
  box.hidden = false;
  box.replaceChildren(el('span', {class: 'muted small', textContent: 'Ports 80/443'}),
    el('span', {class: 'chip ' + (bad.length ? 'bad' : 'ok'), textContent: bad.length ? bad.length + ' problem' + (bad.length > 1 ? 's' : '')
      : 'handled by nginx on this host → proxied to guests'}),
    ...bad.map(p => el('p', {class: 'hint bad', textContent: p.name + ': ' + p.detail})));
}

function renderDomains() {
  renderWildcards();
  renderWebPorts();
  const tb = $('#domains'), ds = S.domains || [];
  tb.replaceChildren();
  $('#domEmpty').hidden = ds.length > 0;
  const ne = $('#nginxErr'); ne.hidden = !(S.nginx && S.nginx.last_error); ne.textContent = ne.hidden ? '' : S.nginx.last_error;
  renderGrouped(tb, 'domains', ds, 7, 'domain', domainRow);
}

function domainRow(d) {
    return el('tr', {class: d.enabled ? '' : 'off'},
      el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: d.enabled, disabled: d.locked, title: d.locked ? 'locked - unlock to change' : d.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, 'domain ' + d.domain)) saveDomain(d.id, Object.assign({}, d, {enabled: e.target.checked})); }})),
      el('td', {class: 'names'}, el('a', {href: (d.tls !== 'none' ? 'https://' : 'http://') + d.domain, target: '_blank', rel: 'noopener', textContent: d.domain}),
        d.locked ? el('span', {class: 'lock-mark', textContent: ' 🔒', title: 'locked'}) : null,
        ...d.aliases.map(a => el('span', {class: 'alias', textContent: d.alias_redirect ? '↳ ' + a + ' → 301' : a})),
        (d.cloudflare || d.hsts || (d.trusted_proxies && d.trusted_proxies.length)) ? el('span', {class: 'alias'},
          d.cloudflare ? el('span', {class: 'tag', textContent: 'cloudflare'}) : null, ' ',
          d.trusted_proxies && d.trusted_proxies.length ? el('span', {class: 'tag', title: 'client IP from ' + d.trusted_header + ' of ' + d.trusted_proxies.join(', '), textContent: 'behind proxy'}) : null, ' ',
          d.hsts ? el('span', {class: 'tag', textContent: 'hsts'}) : null) : null),
      el('td', {class: 'arrow', textContent: '→'}),
      el('td', {class: 'mono', textContent: (d.upstream_https ? 'https://' : 'http://') + d.ip + ':' + d.port}),
      el('td', {}, tlsCell(d)),
      el('td', {class: 'mono', textContent: d.source.length ? d.source.join(', ') : 'anyone'}),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Test', onclick: () => runTestUrl('Test: ' + d.domain + ' → ' + d.ip + ':' + d.port, '/api/domains/' + d.id + '/test')}),
        d.tls !== 'none' ? el('button', {class: 'link', textContent: 'Cert', disabled: d.locked,
          title: d.locked ? 'locked - unlock to request a certificate (automatic renewals still run)' : 'Request / renew certificate now', onclick: () => cert(d)}) : null,
        lockBtn('domains', d, 'domain ' + d.domain),
        el('button', {class: 'link', textContent: 'Edit', disabled: d.locked, title: d.locked ? 'locked - unlock to change' : '', onclick: () => openDomDlg(d)}),
        el('button', {class: 'link del', textContent: 'Delete', disabled: d.locked, title: d.locked ? 'locked - unlock to change' : '', onclick: () => delDomain(d)})));
}

function domFlash(t, isErr) {
  const m = $('#domMsg'); m.textContent = t; m.style.color = isErr ? 'var(--bad)' : 'var(--muted)';
  clearTimeout(domFlash.t); domFlash.t = setTimeout(() => m.textContent = '', isErr ? 10000 : 4000);
}

async function saveDomain(id, data) {
  try { await api(id ? 'PUT' : 'POST', id ? '/api/domains/' + id : '/api/domains', data); domFlash('Saved, nginx reloaded'); }
  catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}

async function delDomain(d) {
  if (!await ask('Delete domain ' + d.domain + '?', 'nginx stops serving it. Its certificate is kept.', 'Delete', true)) return;
  try { await api('DELETE', '/api/domains/' + d.id); domFlash('Deleted'); } catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}

async function cert(d) {
  try { await api('POST', '/api/domains/' + d.id + '/cert', {}); domFlash('Requesting certificate for ' + d.domain + '…'); }
  catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}

let editingDom = null;
function openDomDlg(d, group) {
  editingDom = d ? d.id : null;
  const f = $('#domForm');
  $('#domTitle').textContent = d ? 'Edit domain' : 'Add domain';
  $('#domErr').textContent = ''; f.querySelector('.ip-hint').hidden = true;
  d = d || {tls: 'letsencrypt', force_https: true, headers: true, enabled: true, port: 80, max_body: '100m', aliases: [], source: []};
  for (const k of ['alias_redirect', 'hsts', 'headers', 'cloudflare']) f[k].checked = !!d[k];
  f.domain.value = d.domain || ''; f.aliases.value = (d.aliases || []).join(' ');
  fillGroups('#domGroups', S.domains || []); f.group.value = d.id ? (d.group === 'default' ? '' : d.group || '') : group && group !== 'default' ? group : '';
  f.ip.value = d.ip || ''; f.port.value = d.port || 80; f.upstream_https.checked = !!d.upstream_https;
  f.tls.value = d.tls; f.force_https.checked = d.force_https !== false; f.max_body.value = d.max_body || '100m';
  f.source.value = (d.source || []).join(' '); f.enabled.checked = d.enabled !== false;
  f.ip_xff.value = d.ip_xff || 'append'; f.ip_real.checked = d.ip_real !== false; f.ip_header.value = d.ip_header || '';
  f.trusted_proxies.value = (d.trusted_proxies || []).join(' ');
  f.trusted_header.value = d.trusted_header && d.trusted_header !== 'X-Forwarded-For' ? d.trusted_header : ''; proxyFields();
  f.acme_email.value = S.acme_email || '';
  toggleLe();
  $('#domDlg').showModal();
  f.domain.focus();
  fillGuests(f.guest);
}
const coversName = (zone, n) => n === zone || (n.endsWith('.' + zone) && !n.slice(0, -zone.length - 1).includes('.'));
function toggleLe() {
  const f = $('#domForm'), tls = f.tls.value, hint = $('#wcHint');
  for (const x of document.querySelectorAll('#domForm .le-only')) x.hidden = tls !== 'letsencrypt';
  for (const x of document.querySelectorAll('#domForm .tls-on')) x.hidden = tls === 'none';
  hint.hidden = tls !== 'wildcard';
  if (tls !== 'wildcard') return;
  const names = [f.domain.value, ...f.aliases.value.split(/[\s,]+/)].map(x => x.trim().toLowerCase()).filter(Boolean);
  const w = (S.wildcards || []).find(w => w.enabled && names.length && names.every(n => coversName(w.zone, n)));
  hint.classList.toggle('bad', !w);
  hint.textContent = !names.length ? 'Enter the domain to find its wildcard certificate.'
    : w ? 'Uses the wildcard certificate *.' + w.zone + '.'
    : 'No wildcard certificate covers ' + names.join(', ') + ' - add one below the domains table first.';
}
$('#domForm').tls.addEventListener('change', toggleLe);
$('#domForm').domain.addEventListener('input', toggleLe);
$('#domForm').aliases.addEventListener('input', toggleLe);
$('#domForm').upstream_https.addEventListener('change', e => {
  const p = $('#domForm').port; if (e.target.checked && p.value === '80') p.value = '443'; else if (!e.target.checked && p.value === '443') p.value = '80';
});
$('#domForm').guest.addEventListener('change', () => pickGuest($('#domForm'), false));
function proxyFields() { for (const x of document.querySelectorAll('#domForm .proxy-only')) x.hidden = !$('#domForm').trusted_proxies.value.trim(); }
$('#domForm').trusted_proxies.addEventListener('input', proxyFields);
$('#domForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, d = {};
  for (const k of ['domain', 'aliases', 'ip', 'port', 'tls', 'max_body', 'source', 'acme_email', 'group']) d[k] = f[k].value.trim();
  d.upstream_https = f.upstream_https.checked; d.force_https = f.force_https.checked; d.enabled = f.enabled.checked;
  d.ip_xff = f.ip_xff.value; d.ip_real = f.ip_real.checked; d.ip_header = f.ip_header.value.trim();
  d.trusted_proxies = f.trusted_proxies.value.trim(); d.trusted_header = f.trusted_header.value.trim();
  for (const k of ['alias_redirect', 'hsts', 'headers', 'cloudflare']) d[k] = f[k].checked;
  if (!await ask((editingDom ? 'Save changes to ' : 'Add domain ') + d.domain + '?', d.domain + ' → ' + (d.upstream_https ? 'https://' : 'http://') +
    d.ip + ':' + d.port + '. nginx is reloaded' + (d.tls === 'letsencrypt' && d.enabled && !editingDom ? ' and a certificate is requested if needed.' : '.'), editingDom ? 'Save' : 'Add')) return;
  const btn = f.querySelector('button[type=submit]'); btn.disabled = true;
  try {
    const r = await api(editingDom ? 'PUT' : 'POST', editingDom ? '/api/domains/' + editingDom : '/api/domains', d);
    $('#domDlg').close();
    domFlash(r.cert ? 'Saved - requesting certificate in the background…' : 'Saved, nginx reloaded');
    load().catch(() => {});
  } catch (err) { $('#domErr').textContent = err.message; }
  btn.disabled = false;
});
$('#domCancel').onclick = () => $('#domDlg').close();

let editingWc = null;
function wcFields() {
  const f = $('#wcForm'), p = (S.dns_providers || {})[f.provider.value] || {fields: []}, box = $('#wcFields');
  $('#wcHelp').textContent = (p.help ? p.help + '. ' : '') + 'Needs: apt install ' + p.package;
  box.replaceChildren(...p.fields.map(fd => el('label', {}, fd.label,
    el('input', {name: 'cred_' + fd.key, type: fd.secret ? 'password' : 'text', autocomplete: 'off', spellcheck: false,
      value: editingWc && editingWc.provider === f.provider.value && !fd.secret ? '' : (fd.default || ''),
      placeholder: editingWc && editingWc.provider === f.provider.value ? 'saved - leave empty to keep' : (fd.default || '')}))));
}
function openWcDlg(w) {
  editingWc = w || null;
  const f = $('#wcForm');
  $('#wcTitle').textContent = w ? 'Edit wildcard *.' + w.zone : 'Add wildcard certificate';
  $('#wcErr').textContent = '';
  f.provider.replaceChildren(...Object.entries(S.dns_providers || {}).map(([k, p]) => el('option', {value: k, textContent: p.label})));
  f.zone.value = w ? w.zone : ''; f.zone.disabled = !!w;
  f.provider.value = w ? w.provider : 'cloudflare';
  f.propagation.value = w && w.propagation ? w.propagation : '';
  f.acme_email.value = S.acme_email || ''; f.enabled.checked = w ? w.enabled : true;
  wcCovers(); wcFields();
  $('#wcDlg').showModal();
  (w ? f.provider : f.zone).focus();
}
function wcCovers() {
  const z = $('#wcForm').zone.value.trim().toLowerCase().replace(/^\*\./, '') || 'example.com';
  $('#wcCovers').textContent = z + ' and *.' + z;
}
$('#wcForm').zone.addEventListener('input', wcCovers);
$('#wcForm').provider.addEventListener('change', wcFields);
$('#wcForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, creds = {};
  for (const i of $('#wcFields').querySelectorAll('input')) if (i.value.trim()) creds[i.name.slice(5)] = i.value.trim();
  const d = {zone: f.zone.value.trim(), provider: f.provider.value, propagation: f.propagation.value.trim() || 0,
    acme_email: f.acme_email.value.trim(), enabled: f.enabled.checked, credentials: creds};
  if (!await ask((editingWc ? 'Save wildcard *.' : 'Add wildcard *.') + d.zone + '?', d.enabled ? 'A certificate is requested through ' + d.provider + ' DNS.' : '',
    editingWc ? 'Save' : 'Add')) return;
  const btn = f.querySelector('button[type=submit]'); btn.disabled = true;
  try {
    await api(editingWc ? 'PUT' : 'POST', editingWc ? '/api/wildcards/' + editingWc.id : '/api/wildcards', d);
    $('#wcDlg').close(); domFlash(d.enabled ? 'Saved - requesting wildcard certificate (DNS check takes ~30s)…' : 'Saved');
    load().catch(() => {});
  } catch (err) { $('#wcErr').textContent = err.message; }
  btn.disabled = false;
});
$('#wcCancel').onclick = () => $('#wcDlg').close();
$('#addWcBtn').onclick = () => openWcDlg(null);
async function saveWildcard(id, w) {
  try { await api('PUT', '/api/wildcards/' + id, w); domFlash('Saved'); } catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}
async function delWildcard(w) {
  if (!await ask('Delete wildcard *.' + w.zone + '?', 'Its stored DNS credentials are removed (the certificate files are kept).', 'Delete', true)) return;
  try { await api('DELETE', '/api/wildcards/' + w.id); domFlash('Deleted'); } catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}
async function wcCert(w) {
  try { await api('POST', '/api/wildcards/' + w.id + '/cert', {}); domFlash('Requesting *.' + w.zone + ' (DNS check takes ~30s)…'); }
  catch (e) { domFlash(e.message, true); }
  load().catch(() => {});
}
$('#addDomBtn').onclick = () => openDomDlg(null);

// ---- checks list (debug tab + rule test)
function renderChecks(ul, items) {
  ul.replaceChildren(...items.map(c => el('li', {},
    el('span', {class: 'pill ' + c.status, textContent: c.status}),
    el('div', {}, el('div', {textContent: c.name}), c.detail ? el('div', {class: 'd', textContent: c.detail}) : null))));
}

async function runTestUrl(title, url) {
  testing = [title, url];
  $('#testTitle').textContent = title;
  $('#testSteps').replaceChildren(el('li', {class: 'spin', textContent: 'Running checks…'}));
  if (!$('#testDlg').open) $('#testDlg').showModal();
  try { renderChecks($('#testSteps'), (await api('POST', url, {})).steps); }
  catch (e) { renderChecks($('#testSteps'), [{status: 'fail', name: 'test failed', detail: e.message}]); }
}
const runTest = r => runTestUrl('Test: ' + (r.name || r.id) + '  (' + r.proto + '/' + r.ext_port + ' → ' + r.ip + ':' + (r.int_port || r.ext_port) + ')',
  '/api/rules/' + r.id + '/test');
$('#testAgain').onclick = () => testing && runTestUrl(...testing);
$('#testClose').onclick = () => $('#testDlg').close();

// ---- debug view
async function loadDebug() {
  const b = $('#dbgRefresh'); b.disabled = true; $('#dbgMsg').textContent = 'collecting…';
  load().catch(() => {});  // keep header badges current
  try {
    const d = await api('GET', '/api/debug');
    $('#dbgVerbose').checked = d.verbose;
    $('#mockBar').hidden = !d.mock;
    if (d.mock) $('#mockBtns').replaceChildren(...Object.entries(d.mock).map(([k, desc]) =>
      el('button', {class: 'ghost', textContent: k, title: desc, onclick: async () => {
        try { const r = await api('POST', '/api/mock', {scenario: k}); $('#dbgMsg').textContent = k + ': ' + r.message; }
        catch (e) { $('#dbgMsg').textContent = e.message; }
        setTimeout(loadDebug, 300);
      }})));
    renderChecks($('#checks'), d.checks);
    const open = new Set([...document.querySelectorAll('details.sec[open]')].map(x => x.dataset.t));
    $('#sections').replaceChildren(...d.sections.map(sec => {
      const det = el('details', {class: 'sec card', open: open.size ? open.has(sec.title) : !!sec.open},
        el('summary', {textContent: sec.title}), el('pre', {textContent: sec.text}));
      det.dataset.t = sec.title;
      return det;
    }));
    const log = document.querySelector('details.sec pre'); if (log) log.scrollTop = log.scrollHeight;
    const n = k => d.checks.filter(c => c.status === k).length;
    $('#dbgMsg').textContent = d.generated + ' · ' + n('fail') + ' failed, ' + n('warn') + ' warnings';
  } catch (e) { $('#dbgMsg').textContent = e.message; }
  b.disabled = false;
}

async function reportText() {
  const r = await fetch('/api/debug/report', {credentials: 'same-origin'});
  if (!r.ok) throw new Error('report failed: ' + r.status);
  return r.text();
}
$('#dbgRefresh').onclick = loadDebug;
$('#dbgCopy').onclick = async () => {
  try { await navigator.clipboard.writeText(await reportText()); $('#dbgMsg').textContent = 'Report copied to clipboard'; }
  catch (e) { $('#dbgMsg').textContent = 'Copy failed (' + e.message + '), use Download'; }
};
$('#dbgDownload').onclick = async () => {
  try {
    const url = URL.createObjectURL(new Blob([await reportText()], {type: 'text/plain'}));
    const a = el('a', {href: url, download: 'pve-gateway-debug-' + new Date().toISOString().slice(0, 19).replace(/:/g, '') + '.txt'});
    document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (e) { $('#dbgMsg').textContent = e.message; }
};
$('#dbgVerbose').onchange = async e => {
  try { await api('POST', '/api/debug', {verbose: e.target.checked}); loadDebug(); }
  catch (err) { e.target.checked = !e.target.checked; $('#dbgMsg').textContent = err.message; }
};

// ---- monitoring
let MONS = {monitors: [], status: {}, alerts: {}}, editingMon = null;
const since = t => { if (!t) return '—'; const m = Math.round((Date.now() / 1000 - t) / 60);
  return m < 1 ? 'just now' : m < 60 ? m + ' min' : m < 1440 ? Math.round(m / 60) + ' h' : Math.round(m / 1440) + ' d'; };
async function loadMonitor() {
  try { MONS = await api('GET', '/api/monitors'); renderMonitor(); } catch (e) { $('#monMsg').textContent = e.message; }
}
function renderMonitor() {
  const tb = $('#monitors'); tb.replaceChildren();
  $('#monEmpty').hidden = MONS.monitors.length > 0;
  for (const m of MONS.monitors) {
    const st = MONS.status[m.id] || {status: 'unknown'};
    const s = !m.enabled ? 'unknown' : st.status !== 'down' && st.fails > 0 ? 'failing' : st.status;
    tb.append(el('tr', {class: m.enabled ? '' : 'off'},
      el('td', {}, el('span', {class: 'pill ' + s, textContent: m.enabled ? (st.running ? '…' : s) : 'off', title: st.detail || ''})),
      el('td', {class: 'names'}, m.name || '—', el('span', {class: 'alias', textContent: m.type.toUpperCase() + ' · every ' + m.interval + 's'})),
      el('td', {class: 'mono', textContent: m.target, title: st.detail || ''}),
      el('td', {}, el('div', {class: 'bars', title: 'last checks, oldest left'}, ...(st.history || []).map(h =>
        el('i', {class: h[1] ? '' : 'no', title: new Date(h[0] * 1000).toLocaleTimeString() + ' · ' + (h[1] ? h[2] + ' ms' : 'failed')})))),
      el('td', {class: 'num', textContent: st.ms != null ? Math.round(st.ms) + ' ms' : '—'}),
      el('td', {class: 'num', textContent: st.uptime != null ? st.uptime + ' %' : '—',
        title: st.cert_days != null ? 'certificate expires in ' + st.cert_days + ' days' : ''}),
      el('td', {class: 'small', textContent: since(st.since) + (st.cert_days != null && st.cert_days < 21 ? ' · cert ' + st.cert_days + 'd' : '')}),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Run', onclick: async () => {
          try { await api('POST', '/api/monitors/' + m.id + '/run', {}); } catch (e) { $('#monMsg').textContent = e.message; }
          loadMonitor(); }}),
        el('button', {class: 'link', textContent: 'Edit', onclick: () => openMonDlg(m)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: async () => {
          if (!await ask('Delete check "' + (m.name || m.target) + '"?', 'Its history is removed too.', 'Delete', true)) return;
          await api('DELETE', '/api/monitors/' + m.id).catch(e => $('#monMsg').textContent = e.message); loadMonitor(); }}))));
  }
  const a = MONS.alerts || {};
  if (!document.activeElement || !document.activeElement.closest('#alertsCard')) {
    $('#alEmail').value = a.email || ''; $('#alHook').value = a.webhook || ''; $('#alTgToken').value = a.telegram_token || '';
    $('#alTgChat').value = a.telegram_chat || ''; $('#alFails').value = a.fail_after || 2; $('#alCert').value = a.cert_days || 14;
  }
}
function monTypeChanged() {
  const f = $('#monForm'), t = f.type.value;
  for (const x of document.querySelectorAll('#monForm .http-only')) x.hidden = t !== 'http';
  f.target.placeholder = {http: 'https://cloud.example.com/health', tcp: '10.10.10.11:5432', ping: '10.10.10.11'}[t];
}
function openMonDlg(m) {
  editingMon = m ? m.id : null;
  const f = $('#monForm');
  $('#monTitle').textContent = m ? 'Edit check' : 'Add check'; $('#monErr').textContent = '';
  m = m || {type: 'http', interval: 60, timeout: 5, expect: '200-399', verify_tls: true, alert: true, enabled: true};
  for (const k of ['name', 'type', 'target', 'interval', 'timeout', 'expect']) f[k].value = m[k] != null ? m[k] : '';
  for (const k of ['verify_tls', 'alert', 'enabled']) f[k].checked = !!m[k];
  monTypeChanged(); $('#monDlg').showModal(); f.target.focus();
}
$('#monForm').type.addEventListener('change', monTypeChanged);
$('#monForm').addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target, d = {};
  for (const k of ['name', 'type', 'target', 'interval', 'timeout', 'expect']) d[k] = f[k].value.trim();
  for (const k of ['verify_tls', 'alert', 'enabled']) d[k] = f[k].checked;
  if (!await ask((editingMon ? 'Save check "' : 'Add check "') + (d.name || d.target) + '"?', d.type.toUpperCase() + ' ' + d.target + ' every ' + (d.interval || 60) + ' s.',
    editingMon ? 'Save' : 'Add')) return;
  try { await api(editingMon ? 'PUT' : 'POST', editingMon ? '/api/monitors/' + editingMon : '/api/monitors', d); $('#monDlg').close(); loadMonitor(); }
  catch (err) { $('#monErr').textContent = err.message; }
});
$('#monCancel').onclick = () => $('#monDlg').close();
$('#addMonBtn').onclick = () => openMonDlg(null);
$('#suggestMon').onclick = async () => {
  if (!await ask('Add checks for your domains and ports?', 'One check is created for each domain and port rule that has none yet.', 'Add')) return;
  try { const r = await api('POST', '/api/monitors/suggest', {}); $('#monMsg').textContent = r.added ? 'Added ' + r.added + ' check(s)' : 'Every domain and port rule already has a check'; }
  catch (e) { $('#monMsg').textContent = e.message; }
  setTimeout(loadMonitor, 1200);
};
$('#alSave').onclick = async () => {
  $('#alErr').textContent = '';
  if (!await ask('Save alert settings?', 'Alerts are sent to the channels you filled in.')) return;
  try {
    await api('PUT', '/api/alerts', {email: $('#alEmail').value, webhook: $('#alHook').value, telegram_token: $('#alTgToken').value,
      telegram_chat: $('#alTgChat').value, fail_after: $('#alFails').value, cert_days: $('#alCert').value});
    $('#alMsg').textContent = 'Saved'; setTimeout(() => $('#alMsg').textContent = '', 3000); document.activeElement.blur(); loadMonitor();
  } catch (e) { $('#alErr').textContent = e.message; }
};
$('#alTest').onclick = async () => {
  try { await api('POST', '/api/alerts/test', {}); $('#alMsg').textContent = 'Test alert sent - check your e-mail / chat (and the Debug log if nothing arrives)'; }
  catch (e) { $('#alErr').textContent = e.message; }
};
$('#scanPorts').onchange = e => $('#scanCustomRow').hidden = e.target.value !== 'custom';
async function fillScanTargets() {
  const opts = (S.networks || []).map(n => [n.ip, n.iface + ' (this host)']);
  try { for (const g of (await api('GET', '/api/guests')).guests) for (const ip of g.ips) opts.push([ip, g.vmid + ' ' + g.name]); } catch (e) {}
  $('#scanTargets').replaceChildren(...opts.map(([v, l]) => el('option', {value: v, label: l})));
  if (!$('#scanTarget').value && opts.length) $('#scanTarget').value = opts[0][0];
}
$('#scanBtn').onclick = async () => {
  const b = $('#scanBtn'); $('#scanErr').textContent = '';
  const ports = $('#scanPorts').value === 'custom' ? $('#scanCustom').value : $('#scanPorts').value;
  b.disabled = true;
  try {
    let sc = await api('POST', '/api/scan', {target: $('#scanTarget').value.trim(), ports});
    while (sc.state === 'running') {
      $('#scanMsg').textContent = 'Scanning ' + sc.target + '… ' + sc.done + ' / ' + sc.total;
      await new Promise(r => setTimeout(r, 600));
      sc = await api('GET', '/api/scan/' + sc.id);
    }
    $('#scanMsg').textContent = sc.target + ': ' + sc.open.length + ' open of ' + sc.total + ' scanned';
    $('#scanTable').hidden = false;
    $('#scanRows').replaceChildren(...sc.open.map(o => el('tr', {},
      el('td', {class: 'num mono', textContent: o.port}), el('td', {textContent: o.service || '—'}),
      el('td', {}, el('span', {class: 'pill ' + o.risk, textContent: o.risk, title: {high: 'should not be reachable from the internet',
        admin: 'admin access - restrict who can reach it', low: ''}[o.risk]})))));
  } catch (e) { $('#scanErr').textContent = e.message; }
  b.disabled = false;
};

// ---- VPN: WireGuard
let WG = null, wgTEdit = null, wgPEdit = null, wgPTunnel = null, wgCName = 'peer';
// WireGuard interfaces on the host that are not in the pve-gateway list (lost by version 1.15 or older, or hand-made)
const WG_ORIGIN = {'pve-gateway': 'created by pve-gateway', legacy: 'created by an older pve-gateway',
  foreign: 'created outside pve-gateway', 'no-config': 'no config file'};
function renderWgUnknown() {
  const list = WG.unknown || [], box = $('#wgUnknown');
  box.hidden = !list.length;
  if (!list.length) return;
  box.replaceChildren(
    el('h3', {textContent: 'WireGuard interfaces not in this list'}),
    el('p', {class: 'muted small', textContent: 'Version 1.15 and older lost a running tunnel from its list when the service restarted - the interface kept running. Adopt brings it back without restarting it; peers keep working, and device configs can be downloaded again where their keys are still stored.'}),
    el('div', {class: 'scroll'}, el('table', {},
      el('thead', {}, el('tr', {}, ...['Interface', 'State', 'Address', 'Port', 'Peers', 'Origin', ''].map(h => el('th', {textContent: h})))),
      el('tbody', {}, ...list.map(o => el('tr', {},
        el('td', {class: 'mono', textContent: o.name}),
        el('td', {}, el('span', {class: 'chip ' + (o.up ? 'ok' : ''), textContent: o.up ? 'up' : 'down'})),
        el('td', {class: 'mono', textContent: o.address || '—'}),
        el('td', {class: 'mono', textContent: o.port || '—'}),
        el('td', {class: 'num', textContent: o.peers}),
        el('td', {class: 'small', textContent: WG_ORIGIN[o.origin] || o.origin}),
        el('td', {class: 'num'}, o.adoptable ? el('button', {class: 'link', textContent: 'Adopt', onclick: () => adoptWg(o)})
          : el('span', {class: 'muted small', textContent: 'left alone'}))))))));
}
async function adoptWg(o) {
  let pv;
  try { pv = await api('POST', '/api/wireguard/adopt?dry_run=1', {name: o.name}); } catch (e) { flash(e.message, true); return; }
  if (!await ask('Adopt ' + o.name + '?', 'pve-gateway takes the tunnel back into its list as it runs now (no restart). A safety backup is taken first.', 'Adopt', false, previewBox(pv))) return;
  try { const r = await api('POST', '/api/wireguard/adopt', {name: o.name});
    flash('Adopted ' + r.tunnel + ': ' + r.peers + ' peer(s), ' + r.keys + ' with stored keys'); }
  catch (e) { flash(e.message, true); }
  loadVpn();
}
async function loadVpn() {
  try { WG = await api('GET', '/api/wireguard'); renderVpn(); } catch (e) { $('#wgMsg').textContent = e.message; }
}
function renderVpn() {
  const job = WG.job || {};
  $('#wgState').replaceChildren(el('span', {class: 'chip ' + (WG.installed ? 'ok' : 'bad'), textContent: WG.installed ? 'installed' : 'not installed'}));
  $('#wgInstall').hidden = WG.installed; $('#wgInstall').disabled = job.state === 'pending';
  $('#wgNewTunnel').hidden = !WG.installed;
  $('#wgRecoverRow').hidden = $('#wgRecoverHint').hidden = !WG.tunnels.length; $('#wgAutoRecover').checked = WG.auto_recover;
  $('#wgMsg').textContent = job.state === 'pending' || job.state === 'error' ? job.msg : !WG.installed ? 'WireGuard gives you secure access to this host and its guests from anywhere.' :
    !WG.tunnels.length ? 'No tunnel yet - click + New tunnel (the defaults are fine for most setups).' : '';
  renderWgUnknown();
  $('#wgTunnels').replaceChildren(...WG.tunnels.map(t => {
    const st = t.status || {peers: {}};
    return el('div', {class: 'card form-card', style: 'margin-bottom:14px;max-width:none'},
      el('div', {class: 'sub-head', style: 'margin:0'}, el('h2', {textContent: t.name}),
        el('span', {class: 'chip ' + (st.up ? 'ok' : t.enabled ? 'bad' : 'warn'), textContent: st.up ? 'up' : t.enabled ? 'down' : 'disabled'}),
        el('span', {class: 'mono small', textContent: t.address + ' · UDP ' + t.port + (t.nat ? ' · NAT' : '')}),
        el('span', {class: 'spacer'}),
        el('button', {class: 'ghost', textContent: '+ Device', onclick: () => openWgPeer(t, null, 'device')}),
        el('button', {class: 'ghost', textContent: '+ Site', onclick: () => openWgPeer(t, null, 'site')}),
        el('button', {class: 'link', textContent: 'Edit', onclick: () => openWgTunnel(t)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: async () => {
          if (!await ask('Delete tunnel ' + t.name + '?', 'Its ' + t.peers.length + ' peer(s) disconnect, and all their keys are deleted.', 'Delete', true)) return;
          await api('DELETE', '/api/wireguard/tunnels/' + t.id).catch(e => $('#wgMsg').textContent = e.message); loadVpn(); }})),
      el('p', {class: 'hint'}, 'Server public key: ', el('span', {class: 'mono', textContent: t.public_key}), ' ',
        el('button', {class: 'link', textContent: 'copy', onclick: () => navigator.clipboard.writeText(t.public_key)})),
      wgHealth(t),
      el('div', {class: 'scroll'}, el('table', {},
        el('thead', {}, el('tr', {}, ...['', 'Peer', 'VPN address', 'Endpoint', 'Last handshake', 'Received / sent', ''].map(h => el('th', {textContent: h})))),
        el('tbody', {}, ...t.peers.map(p => {
          const ps = st.peers[p.public_key] || {};
          const s = !p.enabled ? 'unknown' : ps.online ? 'up' : 'down';
          return el('tr', {class: p.enabled ? '' : 'off'},
            el('td', {}, el('span', {class: 'pill ' + s, textContent: !p.enabled ? 'off' : ps.online ? 'online' : 'offline'})),
            el('td', {class: 'names'}, p.name, el('span', {class: 'alias', textContent: p.kind === 'site' ? 'site / router' : 'device'})),
            el('td', {class: 'mono', textContent: p.address.replace('/32', '') + (p.allowed_ips.length ? ' + ' + p.allowed_ips.join(', ') : '')}),
            el('td', {class: 'mono small', textContent: ps.endpoint || p.endpoint || '—'}),
            el('td', {class: 'small', textContent: ps.handshake ? since(ps.handshake).replace(/^(\d.*)$/, '$1 ago') : 'never'}),
            el('td', {class: 'num small', textContent: ps.rx || ps.tx ? fmtBytes(ps.rx) + ' / ' + fmtBytes(ps.tx) : '—'}),
            el('td', {class: 'num'},
              p.kind === 'device' && p.has_key ? el('button', {class: 'link', textContent: 'Config', onclick: () => showWgConfig(t, p)}) : null,
              el('button', {class: 'link', textContent: 'Edit', onclick: () => openWgPeer(t, p)}),
              el('button', {class: 'link del', textContent: 'Delete', onclick: async () => {
                if (!await ask('Remove ' + p.name + '?', 'It can no longer connect, and its keys are deleted.', 'Remove', true)) return;
                await api('DELETE', '/api/wireguard/tunnels/' + t.id + '/peers/' + p.id).catch(e => $('#wgMsg').textContent = e.message); loadVpn(); }})));
        }))),
        t.peers.length ? null : el('p', {class: 'muted pad', textContent: 'No peers yet - add a device (phone, laptop) or a site (another router).'})));
  }));
}
// config file, interface, port, routes, systemd, last apply: open by itself when something is wrong
function wgHealth(t) {
  const items = t.health || [], bad = items.filter(h => h.status === 'fail' || h.status === 'warn').length;
  const ul = el('ul', {class: 'checks'}); renderChecks(ul, items);
  return el('details', {class: 'wg-health', open: bad > 0},
    el('summary', {class: 'small' + (bad ? ' err' : ' muted'), textContent: bad ? 'Health: ' + bad + ' problem(s)' : 'Health: all checks pass'}), ul);
}
$('#wgAutoRecover').onchange = async e => {
  if (!await askToggle(e, 'automatic recovery of WireGuard tunnels')) return;
  try { await api('PUT', '/api/wireguard/settings', {auto_recover: e.target.checked}); flash('Saved'); }
  catch (err) { e.target.checked = !e.target.checked; $('#wgMsg').textContent = err.message; }
};
function openWgTunnel(t) {
  wgTEdit = t ? t.id : null; const f = $('#wgTForm'), d = t || WG.defaults;
  $('#wgTTitle').textContent = t ? 'Edit tunnel ' + t.name : 'New tunnel'; $('#wgTErr').textContent = '';
  f.name.value = d.name; f.name.disabled = !!t; f.port.value = d.port; f.address.value = d.address; f.endpoint.value = d.endpoint || '';
  f.client_routes.value = (d.client_routes || []).join('\n'); f.dns.value = (d.dns || []).join(', ');
  f.nat.checked = t ? t.nat : true; f.enabled.checked = t ? t.enabled : true; $('#wgTDlg').showModal();
}
$('#wgTForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target;
  const d = {name: f.name.value.trim(), port: f.port.value, address: f.address.value.trim(), endpoint: f.endpoint.value.trim(),
    client_routes: f.client_routes.value, dns: f.dns.value, nat: f.nat.checked, enabled: f.enabled.checked};
  if (!await ask((wgTEdit ? 'Save tunnel ' : 'Create tunnel ') + d.name + '?', d.address + ', UDP ' + d.port + (d.enabled ? '. Only an address change restarts the tunnel; other changes are applied while it runs.' : ' (disabled).'),
    wgTEdit ? 'Save' : 'Create')) return;
  try { await api(wgTEdit ? 'PUT' : 'POST', '/api/wireguard/tunnels' + (wgTEdit ? '/' + wgTEdit : ''), d); $('#wgTDlg').close(); loadVpn(); }
  catch (err) { $('#wgTErr').textContent = err.message; }
});
function wgKindChanged() { for (const x of document.querySelectorAll('#wgPForm .site-only')) x.hidden = $('#wgPForm').kind.value !== 'site'; }
function openWgPeer(t, p, kind) {
  wgPTunnel = t; wgPEdit = p ? p.id : null; const f = $('#wgPForm');
  $('#wgPTitle').textContent = p ? 'Edit ' + p.name : kind === 'site' ? 'Add site' : 'Add device'; $('#wgPErr').textContent = '';
  p = p || {kind, name: '', address: '', public_key: '', allowed_ips: [], endpoint: '', keepalive: kind === 'site' ? 25 : 0, psk: true, enabled: true};
  f.name.value = p.name; f.kind.value = p.kind; f.kind.disabled = !!wgPEdit; f.address.value = p.address.replace('/32', '');
  f.public_key.value = p.kind === 'site' ? p.public_key : ''; f.public_key.disabled = !!wgPEdit && p.kind !== 'site';
  f.allowed_ips.value = p.allowed_ips.join(', '); f.endpoint.value = p.endpoint; f.keepalive.value = p.keepalive || '';
  f.psk.checked = p.psk; f.psk.disabled = !!wgPEdit; f.enabled.checked = p.enabled;
  wgKindChanged(); $('#wgPDlg').showModal(); f.name.focus();
}
$('#wgPForm').kind.addEventListener('change', wgKindChanged);
$('#wgPForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target;
  const d = {name: f.name.value.trim(), kind: f.kind.value, address: f.address.value.trim(), public_key: f.public_key.value.trim(),
    allowed_ips: f.allowed_ips.value, endpoint: f.endpoint.value.trim(), keepalive: f.keepalive.value, psk: f.psk.checked, enabled: f.enabled.checked};
  if (!await ask((wgPEdit ? 'Save ' : 'Add ') + (d.kind === 'site' ? 'site ' : 'device ') + d.name + '?',
    wgPEdit ? 'The tunnel is updated in place.' : d.kind === 'device' ? 'Keys are generated and you get its configuration.' : 'It can connect with its own key.', wgPEdit ? 'Save' : 'Add')) return;
  try {
    const r = await api(wgPEdit ? 'PUT' : 'POST', '/api/wireguard/tunnels/' + wgPTunnel.id + '/peers' + (wgPEdit ? '/' + wgPEdit : ''), d);
    $('#wgPDlg').close(); await loadVpn();
    if (r.config) showWgConfigText(d.name, r.config);
  } catch (err) { $('#wgPErr').textContent = err.message; }
});
async function showWgConfig(t, p) {
  try { const r = await fetch('/api/wireguard/tunnels/' + t.id + '/peers/' + p.id + '/config', {credentials: 'same-origin'});
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    showWgConfigText(p.name, await r.text()); } catch (e) { $('#wgMsg').textContent = e.message; }
}
function showWgConfigText(name, text) {
  wgCName = name.replace(/[^A-Za-z0-9_.-]+/g, '-') || 'peer';
  $('#wgCTitle').textContent = 'Client configuration - ' + name; $('#wgCText').value = text; $('#wgCDlg').showModal();
}
$('#wgCCopy').onclick = () => navigator.clipboard.writeText($('#wgCText').value).then(() => $('#wgCCopy').textContent = 'Copied', () => {});
$('#wgCDown').onclick = () => {
  const url = URL.createObjectURL(new Blob([$('#wgCText').value], {type: 'text/plain'}));
  const a = el('a', {href: url, download: wgCName + '.conf'}); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
};
$('#wgCClose').onclick = () => { $('#wgCText').value = ''; $('#wgCCopy').textContent = 'Copy'; $('#wgCDlg').close(); };
$('#wgTCancel').onclick = () => $('#wgTDlg').close();
$('#wgPCancel').onclick = () => $('#wgPDlg').close();
$('#wgNewTunnel').onclick = () => openWgTunnel(null);
$('#wgInstall').onclick = async () => { if (!await ask('Install WireGuard?', 'Runs: apt-get install wireguard-tools', 'Install')) return; await api('POST', '/api/wireguard/install', {}).catch(e => $('#wgMsg').textContent = e.message); loadVpn(); };

// ---- Network: Proxmox SDN (zones, VNets, subnets with DHCP, IPAM, DNS)
let SDN = null, sdnZEdit = null, sdnSEdit = null, sdnSVnet = null, sdnErr = '';
const sdnState = s => s ? el('span', {class: 'chip warn', textContent: s, title: 'not applied yet - click Apply SDN changes'}) : null;
// ---- DNS server (Network tab)
let DNS = null, dnsDirty = false;
async function loadDns() {
  try { DNS = await api('GET', '/api/dns'); renderDns(); } catch (e) { $('#dnsErr').textContent = e.message; }
}
function dnsBridgeBoxes(box, checked, onlyIn) {
  const brs = [...new Set(DNS.bridges.map(b => b.iface))].filter(b => !onlyIn || onlyIn.includes(b));
  box.replaceChildren(...brs.map(b => el('label', {class: 'check'}, el('input', {type: 'checkbox', value: b, checked: checked.includes(b),
    onchange: () => { dnsDirty = true; dnsMark(); if (box.id === 'dnsBridges') dnsRedirectBoxes(false); }}),
    el('span', {class: 'no-tr', textContent: b + ' (' + DNS.bridges.filter(x => x.iface === b).map(x => x.ip).join(', ') + ')' + (DNS.bridges.some(x => x.iface === b && x.wan) ? ' · WAN' : '')}))));
  if (!brs.length) box.replaceChildren(el('span', {class: 'muted small', textContent: 'no bridge with an IPv4 address'}));
}
const dnsChecked = id => [...document.querySelectorAll('#' + id + ' input:checked')].map(i => i.value);
function dnsRedirectBoxes(fromSettings) {
  const cur = fromSettings ? DNS.settings.redirect : dnsChecked('dnsRedirect');
  dnsBridgeBoxes($('#dnsRedirect'), cur.filter(b => dnsChecked('dnsBridges').includes(b)), dnsChecked('dnsBridges'));
  $('#dnsWanRow').hidden = !dnsChecked('dnsBridges').some(b => DNS.bridges.some(x => x.iface === b && x.wan));
}
function dnsMark() { $('#dnsDirty').textContent = dnsDirty ? 'unsaved changes' : ''; }
function renderDns() {
  const d = DNS.settings, st = DNS.status;
  const chip = {active: ['ok', 'running'], off: ['', 'off'], failed: ['bad', 'failed'], inactive: ['bad', 'stopped']}[st.state] || ['bad', st.state];
  $('#dnsState').replaceChildren(el('span', {class: 'chip ' + chip[0], textContent: chip[1]}),
    ...st.listen.map(x => el('span', {class: 'chip mono', textContent: x.ip + ':53'})));
  const items = [];
  if (!DNS.dnsmasq) items.push({status: d.enabled ? 'fail' : 'info', name: 'dnsmasq is not installed', detail: (DNS.job || {}).state === 'pending' ? DNS.job.msg : 'Click Install dnsmasq (the default dnsmasq service is turned off).'});
  for (const u of DNS.port53.filter(u => ['0.0.0.0', '*', '::'].includes(u.addr) && u.proc !== 'dnsmasq'))
    items.push({status: 'warn', name: u.proc + ' listens on port 53 on all addresses', detail: 'The DNS server can not start while it does - stop it first.'});
  if (st.journal) items.push({status: 'fail', name: 'The DNS server is not running', detail: st.journal});
  const seen = new Set(); const uniq = items.filter(i => !seen.has(i.name) && seen.add(i.name));
  $('#dnsChecks').hidden = !uniq.length; renderChecks($('#dnsChecks'), uniq);
  $('#dnsInstall').hidden = DNS.dnsmasq;
  if (dnsDirty) return;  // keep what the admin is typing (the tab refreshes every few seconds)
  $('#dnsEnabled').checked = d.enabled; $('#dnsUpstream').value = d.upstream.join(', '); $('#dnsUpstream').placeholder = DNS.resolvers.join(', ');
  $('#dnsCache').value = d.cache_size; $('#dnsDomain').value = d.domain; $('#dnsDhcpNames').checked = d.dhcp_names;
  $('#dnsForwards').value = d.forwards.map(f => f.domain + ' = ' + f.servers.join(', ')).join('\n');
  $('#dnsHosts').value = d.hosts.map(h => h.name + ' ' + h.ip).join('\n');
  $('#dnsLog').checked = d.log_queries; $('#dnsAllowWan').checked = d.allow_wan;
  dnsBridgeBoxes($('#dnsBridges'), d.bridges); dnsRedirectBoxes(true); dnsMark();
}
for (const id of ['dnsEnabled', 'dnsUpstream', 'dnsCache', 'dnsDomain', 'dnsDhcpNames', 'dnsForwards', 'dnsHosts', 'dnsLog', 'dnsAllowWan'])
  $('#' + id).addEventListener('input', () => { dnsDirty = true; dnsMark(); });
$('#dnsRedirect').addEventListener('change', () => { dnsDirty = true; dnsMark(); });
function dnsForm() {
  const lines = id => $('#' + id).value.split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'));
  return {enabled: $('#dnsEnabled').checked, bridges: dnsChecked('dnsBridges'), redirect: dnsChecked('dnsRedirect'),
    upstream: $('#dnsUpstream').value.split(/[\s,]+/).filter(Boolean), cache_size: +$('#dnsCache').value || 0,
    domain: $('#dnsDomain').value.trim(), dhcp_names: $('#dnsDhcpNames').checked, log_queries: $('#dnsLog').checked,
    allow_wan: $('#dnsAllowWan').checked,
    forwards: lines('dnsForwards').map(l => { const [dom, srv] = l.split('='); return {domain: (dom || '').trim(), servers: (srv || '').split(/[\s,]+/).filter(Boolean)}; }),
    hosts: lines('dnsHosts').map(l => { const [name, ip] = l.split(/\s+/); return {name, ip}; })};
}
$('#dnsSave').onclick = async () => {
  $('#dnsErr').textContent = ''; const data = dnsForm();
  let pv;
  try { pv = await api('PUT', '/api/dns?dry_run=1', data); } catch (e) { $('#dnsErr').textContent = e.message; return; }
  if (!await ask(data.enabled ? 'Apply the DNS server settings?' : 'Turn the DNS server off?', 'It takes effect now.', 'Apply', !data.enabled, previewBox(pv))) return;
  try { DNS = Object.assign(DNS, await api('PUT', '/api/dns', data)); dnsDirty = false; flash('Saved'); } catch (e) { $('#dnsErr').textContent = e.message; return; }
  loadDns();
};
$('#dnsInstall').onclick = async () => {
  if (!await ask('Install dnsmasq?', 'Runs: apt-get install dnsmasq (the default dnsmasq service is turned off; pve-gateway runs one per bridge).', 'Install')) return;
  try { await api('POST', '/api/sdn/install', {}); } catch (e) { flash(e.message, true); }
  setTimeout(loadDns, 2500);
};
$('#dnsTest').onclick = async () => {
  const name = $('#dnsTestName').value.trim(); if (!name) return;
  $('#dnsTestOut').textContent = '…';
  try { const r = await api('POST', '/api/dns/test', {name});
    $('#dnsTestOut').textContent = r.server + ': ' + (r.answers.length ? r.answers.join(', ') : r.result) + ' (' + r.ms + ' ms)'; }
  catch (e) { $('#dnsTestOut').textContent = e.message; }
};
$('#dnsTestName').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); $('#dnsTest').click(); } });
$('#dhcpDnsSelf').onclick = () => { const f = $('#dhcpForm'), ip = DNS && DNS.status.listen.find(x => x.bridge === f.bridge.value); if (ip) f.dns.value = ip.ip; };

// ---- extra bridge addresses (Network tab)
let BIP = null, bipEditing = null;
async function loadBip() {
  try { BIP = await api('GET', '/api/bridge-ips'); renderBip(); $('#bipErr').textContent = ''; } catch (e) { $('#bipErr').textContent = e.message; }
}
function renderBip() {
  const on = BIP.entries.filter(b => b.enabled);
  $('#bipState').replaceChildren(on.length ? el('span', {class: 'chip ok', textContent: on.length + ' active'}) : el('span', {class: 'chip', textContent: 'none'}));
  $('#bipBox').hidden = !BIP.entries.length;
  const items = [];
  if (BIP.entries.length && !BIP.persist.writes) items.push({status: 'info', name: 'Not written to ' + BIP.persist.file, detail: BIP.persist.why});
  $('#bipChecks').hidden = !items.length; renderChecks($('#bipChecks'), items);
  $('#bipRows').replaceChildren(...BIP.entries.map(b => {
    const s = BIP.status[b.id] || {};
    return el('tr', {class: b.enabled ? '' : 'off'},
      el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: b.enabled, title: b.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, b.cidr + ' on ' + b.bridge)) saveBip(b.id, Object.assign({}, b, {enabled: e.target.checked}), true); }})),
      el('td', {class: 'mono', textContent: b.bridge}),
      el('td', {class: 'mono'}, el('b', {textContent: b.cidr}), b.cidr.split('/')[0] === BIP.via ? el('span', {class: 'chip warn', title: 'you opened this page through this address', textContent: 'this page'}) : null),
      el('td', {class: 'names'}, el('span', {class: 'no-tr', textContent: b.label || '—'}), b.comment ? el('span', {class: 'alias no-tr', textContent: b.comment}) : null),
      el('td', {}, !b.enabled ? null : el('span', {class: 'chip ' + (s.runtime ? 'ok' : 'bad'), textContent: s.runtime ? 'active' : 'missing'}),
        b.enabled && BIP.persist.writes ? el('span', {class: 'chip ' + (s.persistent ? '' : 'warn'), title: s.persistent ? 'listed by ifquery' : 'not listed by ifquery - pve-gateway re-adds it at start',
          textContent: s.persistent ? 'kept after reboot' : 'not in ifquery'}) : null,
        (s.users || []).length ? el('span', {class: 'chip', title: s.users.join('; '), textContent: 'in use'}) : null),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Edit', onclick: () => openBip(b)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: () => saveBip(b.id, null)})));
  }));
}
function openBip(b) {
  bipEditing = b; const f = $('#bipForm'); $('#bipFErr').textContent = '';
  $('#bipTitle').textContent = b ? 'Edit bridge address' : 'New bridge address';
  f.bridge.replaceChildren(...BIP.ifaces.map(i => { const nets = BIP.networks.filter(n => n.iface === i);
    return el('option', {value: i, textContent: i + (nets.length ? ' — ' + nets.map(n => n.cidr).join(', ') : '') + (nets.some(n => n.wan) ? ' · WAN' : '')}); }));
  f.bridge.value = b ? b.bridge : (BIP.ifaces.find(i => i.startsWith('vmbr') && !BIP.networks.some(n => n.iface === i && n.wan)) || BIP.ifaces[0]);
  f.cidr.value = b ? b.cidr : ''; f.label.value = b ? b.label : ''; f.comment.value = b ? b.comment : '';
  f.enabled.checked = b ? b.enabled : true; f.force.checked = false;
  $('#bipDlg').showModal();
}
async function saveBip(id, data, isToggle) {
  const url = id ? '/api/bridge-ips/' + id : '/api/bridge-ips', method = data === null ? 'DELETE' : id ? 'PUT' : 'POST';
  const fail = e => { if ($('#bipDlg').open) $('#bipFErr').textContent = e.message; else flash(e.message, true); loadBip(); return false; };
  let pv;
  try { pv = await api(method, url + '?dry_run=1', data || undefined); } catch (e) { return fail(e); }
  const text = (pv.confirm || []).includes('bridge_ips') ? 'It takes effect now. Confirm within 60 s, or the previous addresses come back.' : 'It takes effect now.';
  if (!await ask(data === null ? 'Remove this address from the bridge?' : 'Apply the bridge address?', text, data === null ? 'Remove' : 'Apply', data === null, previewBox(pv))) { loadBip(); return false; }
  try { await api(method, url, data || undefined); flash('Saved'); } catch (e) { return fail(e); }
  loadBip(); loadPending(); return true;
}
$('#bipAdd').onclick = () => openBip(null);
$('#bipForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target;
  const data = {bridge: f.bridge.value, cidr: f.cidr.value.trim(), label: f.label.value.trim(), comment: f.comment.value.trim(),
    enabled: f.enabled.checked, force: f.force.checked};
  if (await saveBip(bipEditing && bipEditing.id, data)) $('#bipDlg').close();
});

// ---- native DHCP (Network tab)
let DHCP = null, dhcpEditing = null, dhcpRNet = null, dhcpREditing = null;
const DHCP_FILTER = {}, DHCP_PROBE = {};
async function loadDhcp() {
  try { DHCP = await api('GET', '/api/dhcp'); renderDhcp(); $('#dhcpErr').textContent = ''; } catch (e) { $('#dhcpErr').textContent = e.message; }
  if (DHCP && DHCP.job && DHCP.job.state === 'pending' && view === 'network') setTimeout(loadDhcp, 1500);
}
const ip2n = ip => ip.split('.').reduce((a, x) => a * 256 + +x, 0);
const n2ip = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.');
function fmtLeft(t) {
  const s = t - Date.now() / 1000;
  return s <= 0 ? '' : s < 3600 ? Math.ceil(s / 60) + ' min' : s < 172800 ? Math.round(s / 3600) + ' h' : Math.round(s / 86400) + ' d';
}
function renderDhcp() {
  const d = DHCP, job = d.job || {};
  const on = d.networks.filter(n => n.enabled);
  $('#dhcpState').replaceChildren(on.length ? el('span', {class: 'chip ok', textContent: on.length + ' active'}) : el('span', {class: 'chip', textContent: 'none'}));
  $('#dhcpInstall').hidden = d.dnsmasq; $('#dhcpInstall').disabled = job.state === 'pending';
  const items = [];
  if (!d.dnsmasq) items.push({status: on.length ? 'fail' : 'info', name: 'dnsmasq is not installed', detail: job.state === 'pending' ? job.msg : 'Click Install dnsmasq (the default dnsmasq service is turned off; pve-gateway runs one per bridge).'});
  for (const u of d.port67.filter(u => !u.dev && u.proc !== 'dnsmasq'))
    items.push({status: 'warn', name: u.proc + ' listens on UDP 67 on all interfaces', detail: 'Native DHCP can not start while it does - stop it first.'});
  $('#dhcpChecks').hidden = !items.length; renderChecks($('#dhcpChecks'), items);
  const act = document.activeElement, nid = act && act.dataset && act.dataset.nid;  // keep typing in a search box
  $('#dhcpNets').replaceChildren(...d.networks.map(dhcpCard));
  const box = nid && $('#dhcpNets').querySelector('input[data-nid="' + nid + '"]');
  if (box) { box.focus(); box.setSelectionRange(box.value.length, box.value.length); }
}
function dhcpCard(n) {
  const st = DHCP.status[n.id] || {leases: []}, res = n.reservations;
  const leaseBy = {}; for (const l of st.leases) if (!leaseBy[l.mac] || l.state === 'active') leaseBy[l.mac] = l;
  const nicBy = {}; for (const x of DHCP.nics) nicBy[x.mac] = x;
  const rows = res.map(r => ({kind: 'reserved', ip: r.ip, mac: r.mac, hostname: r.hostname, name: r.name, r, l: leaseBy[r.mac]}))
    .concat(st.leases.filter(l => !res.some(r => r.mac === l.mac)).map(l => ({kind: l.state === 'active' ? 'lease' : 'expired', ip: l.ip, mac: l.mac, hostname: l.hostname, l})));
  rows.sort((a, b) => ip2n(a.ip) - ip2n(b.ip));
  const q = (DHCP_FILTER[n.id] || '').toLowerCase();
  const guestOf = row => { const g = nicBy[row.mac]; return g ? (g.name || '') + ' · ' + g.vmid + ' ' + g.nic : ''; };
  const shown = rows.filter(row => !q || [row.ip, row.mac, row.hostname, row.name || '', guestOf(row)].join(' ').toLowerCase().includes(q));
  const chip = {active: ['ok', 'running'], off: ['', 'off'], failed: ['bad', 'failed'], inactive: ['bad', 'stopped']}[st.state] || ['bad', st.state];
  const probe = DHCP_PROBE[n.id];
  const tbody = el('tbody', {}, ...shown.map(row => {
    const g = nicBy[row.mac], l = row.l, online = l && l.state === 'active';
    return el('tr', {class: row.kind === 'expired' ? 'off' : ''},
      el('td', {class: 'mono', textContent: row.ip}),
      el('td', {class: 'mono small', textContent: row.mac}),
      el('td', {class: 'names'}, el('span', {class: 'no-tr', textContent: row.hostname || '—'}), row.name ? el('span', {class: 'alias no-tr', textContent: row.name}) : null),
      el('td', {class: 'small no-tr', textContent: g ? (g.name || '') + ' (' + g.vmid + ', ' + g.nic + ')' : ''}),
      el('td', {}, row.kind === 'reserved' ? el('span', {class: 'chip ok', textContent: 'reserved'}) : row.kind === 'lease' ? el('span', {class: 'chip', textContent: 'lease'}) : el('span', {class: 'chip', textContent: 'expired'}),
        online && row.kind === 'reserved' && l.ip !== row.ip ? el('span', {class: 'chip warn', title: 'the guest still uses its old lease until it renews', textContent: 'now ' + l.ip}) : null),
      el('td', {class: 'small', textContent: online ? (l.expires ? fmtLeft(l.expires) : 'never') : row.kind === 'expired' && l.last ? new Date(l.last * 1000).toLocaleDateString() : ''}),
      el('td', {class: 'num'},
        row.kind === 'reserved' ? el('button', {class: 'link', textContent: 'Edit', onclick: () => openDhcpRes(n, row.r)}) : el('button', {class: 'link', textContent: 'Reserve', onclick: () => openDhcpRes(n, null, row)}),
        online ? el('button', {class: 'link', textContent: 'Release', onclick: () => releaseLease(n, l)}) : null,
        row.kind === 'reserved' ? el('button', {class: 'link del', textContent: 'Delete', onclick: () => saveDhcp('/api/dhcp/' + n.id + '/reservations/' + row.r.id, null, 'Delete the reservation of ' + row.ip + '?')}) : null));
  }));
  const search = el('input', {placeholder: 'search IP, MAC, hostname, VM', spellcheck: false, value: DHCP_FILTER[n.id] || '', style: 'width:240px',
    oninput: e => { DHCP_FILTER[n.id] = e.target.value; renderDhcp(); }});
  search.dataset.nid = n.id;
  const card = el('div', {class: 'card dhcp-card'},
    el('div', {class: 'sub-head dhcp-head'},
      el('input', {type: 'checkbox', class: 'switch', checked: n.enabled, title: n.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, 'DHCP on ' + n.bridge)) saveDhcp('/api/dhcp/' + n.id, Object.assign({}, n, {enabled: e.target.checked}), null, true); }}),
      el('b', {class: 'mono', textContent: n.bridge}),
      el('span', {class: 'mono small', textContent: n.start + ' – ' + n.end}),
      el('span', {class: 'chip ' + chip[0], textContent: chip[1]}),
      n.known_only ? el('span', {class: 'chip warn', textContent: 'reserved MACs only'}) : null,
      st.pool ? el('span', {class: 'muted small', textContent: st.used + ' / ' + st.pool + ' leased'}) : null,
      el('span', {class: 'spacer'}),
      el('button', {class: 'link', textContent: 'Check for other DHCP servers', onclick: () => probeDhcp(n)}),
      el('button', {class: 'link', textContent: 'Edit', onclick: () => openDhcp(n)}),
      el('button', {class: 'link del', textContent: 'Delete', onclick: () => saveDhcp('/api/dhcp/' + n.id, null, 'Stop DHCP on ' + n.bridge + ' and delete its settings?')})),
    el('p', {class: 'meta no-tr', textContent: 'gateway ' + (n.gateway || '—') + ' · DNS ' + (n.dns.join(', ') || '—') + ' · ' + n.lease_time + (n.domain ? ' · ' + n.domain : '') + (n.exclusions.length ? ' · excl. ' + n.exclusions.join(', ') : '') + (n.comment ? ' · ' + n.comment : '')}),
    st.journal ? el('pre', {class: 'small', textContent: st.journal}) : null,
    probe ? el('p', {class: probe.err ? 'err' : 'small'}, probe.err || (probe.offers.length ? null : 'No DHCP server answered.'),
      ...(probe.offers || []).map(o => el('span', {class: 'chip ' + (o.this_host ? 'ok' : 'bad'), title: 'offered ' + o.offer,
        textContent: o.server + (o.this_host ? ' (this host)' : ' (another server!)')}))) : null,
    el('div', {class: 'sub-head dhcp-tools'}, search, el('span', {class: 'spacer'}), exportMenu(n),
      el('button', {class: 'ghost', textContent: 'Import…', onclick: () => openImport(n)}),
      el('button', {class: 'ghost', textContent: '+ Reservation', onclick: () => openDhcpRes(n, null)})),
    el('div', {class: 'scroll'}, el('table', {},
      el('thead', {}, el('tr', {}, ...['IP', 'MAC', 'Hostname', 'Guest', 'Status', 'Expires', ''].map(h => el('th', {textContent: h})))),
      tbody)),
    !rows.length ? el('p', {class: 'muted small', textContent: 'No leases or reservations yet.'}) : null);
  return card;
}
// import / export of reservations
let IMP = {net: null, text: '', preview: null};
const IMP_CHIP = {add: 'ok', update: 'warn', unchanged: '', conflict: 'bad', skip: ''};
function openImport(n) {
  IMP = {net: n, text: '', preview: null}; const f = $('#dhcpImpForm');
  f.reset(); $('#dhcpImpTitle').textContent = 'Import reservations · ' + n.bridge;
  $('#dhcpImpSum').textContent = ''; $('#dhcpImpErr').textContent = ''; $('#dhcpImpBox').hidden = true; $('#dhcpImpGo').disabled = true;
  $('#dhcpImpDlg').showModal();
}
function impBody(mode, rows) {
  const f = $('#dhcpImpForm');
  return {text: IMP.text, format: f.format.value, only_active: f.only_active.checked, keep_existing: f.keep_existing.checked,
    reserve_all: f.reserve_all.checked, mode, rows};
}
async function impPreview() {
  $('#dhcpImpErr').textContent = ''; $('#dhcpImpGo').disabled = true;
  if (!IMP.text) return;
  try { IMP.preview = await api('POST', '/api/dhcp/' + IMP.net.id + '/import', impBody('preview')); }
  catch (e) { IMP.preview = null; $('#dhcpImpBox').hidden = true; $('#dhcpImpSum').textContent = ''; $('#dhcpImpErr').textContent = e.message; return; }
  renderImport();
}
function renderImport() {
  const p = IMP.preview, c = p.counts;
  $('#dhcpImpSum').replaceChildren(el('span', {textContent: 'Format: ' + p.format}),
    ...['add', 'update', 'unchanged', 'conflict', 'skip'].filter(k => c[k]).map(k => el('span', {class: 'imp-count'},
      el('span', {class: 'chip ' + (IMP_CHIP[k] || ''), textContent: k}), el('b', {textContent: c[k]}))));
  $('#dhcpImpBox').hidden = !p.rows.length;
  $('#dhcpImpRows').replaceChildren(...p.rows.map(r => el('tr', {class: ['conflict', 'skip', 'unchanged'].includes(r.action) ? 'off' : ''},
    el('td', {}, el('input', {type: 'checkbox', checked: r.selected, disabled: !['add', 'update'].includes(r.action), onchange: e => { r.selected = e.target.checked; impCount(); }})),
    el('td', {class: 'num muted', textContent: r.n}),
    el('td', {class: 'mono', textContent: r.ip}),
    el('td', {class: 'mono small', textContent: r.mac}),
    el('td', {class: 'no-tr', textContent: r.hostname}),
    el('td', {class: 'small no-tr', textContent: [r.name, r.guest].filter(Boolean).join(' · ')}),
    el('td', {}, el('span', {class: 'chip ' + (IMP_CHIP[r.action] || ''), textContent: r.action})),
    el('td', {class: 'small'}, ...[r.reason, r.note, r.note2].filter(Boolean).map(t => el('div', {textContent: t}))))));
  impCount();
}
function impCount() {
  const n = IMP.preview ? IMP.preview.rows.filter(r => r.selected).length : 0;
  $('#dhcpImpGo').disabled = !n; $('#dhcpImpGo').textContent = n ? 'Import ' + n : 'Import';
}
$('#dhcpImpForm').file.addEventListener('change', e => {
  const file = e.target.files[0]; IMP.text = ''; IMP.preview = null;
  if (!file) return;
  if (file.size > 2 * 1048576) { $('#dhcpImpErr').textContent = 'the file is too large (max 2 MB)'; return; }
  const rd = new FileReader();
  rd.onload = () => { IMP.text = String(rd.result || ''); impPreview(); };
  rd.readAsText(file);
});
for (const k of ['format', 'only_active', 'keep_existing', 'reserve_all']) $('#dhcpImpForm')[k].addEventListener('change', impPreview);
$('#dhcpImpForm').addEventListener('submit', async e => {
  e.preventDefault();
  const rows = IMP.preview.rows.filter(r => r.selected).map(r => r.n);
  if (!await ask('Import ' + rows.length + ' reservation(s) into ' + IMP.net.bridge + '?', 'A safety backup is taken first (Settings > Backups). dnsmasq reloads its reservations; nothing else changes.', 'Import')) return;
  try { const r = await api('POST', '/api/dhcp/' + IMP.net.id + '/import', impBody('apply', rows));
    flash('Imported: ' + r.added + ' new, ' + r.updated + ' changed'); $('#dhcpImpDlg').close(); }
  catch (err) { $('#dhcpImpErr').textContent = err.message; }
  loadDhcp();
});
function exportMenu(n) {
  return el('select', {class: 'export-sel', title: 'Download the reservations', onchange: e => {
    const [fmt, leases] = e.target.value.split(':'); e.target.value = '';
    if (!fmt) return;
    const a = el('a', {href: '/api/dhcp/' + n.id + '/export?format=' + fmt + (leases ? '&leases=1' : ''), download: ''});
    document.body.append(a); a.click(); a.remove(); }},
    el('option', {value: '', textContent: 'Export…'}),
    el('option', {value: 'csv', textContent: 'CSV'}), el('option', {value: 'csv:1', textContent: 'CSV with leases'}),
    el('option', {value: 'json', textContent: 'JSON'}), el('option', {value: 'json:1', textContent: 'JSON with leases'}),
    el('option', {value: 'dnsmasq', textContent: 'dnsmasq (dhcp-host=)'}));
}

async function saveDhcp(url, data, question, isToggle) {
  const method = data === null ? 'DELETE' : /\/[0-9a-f]+$/.test(url) ? 'PUT' : 'POST';
  const dlg = [...document.querySelectorAll('#dhcpDlg, #dhcpRDlg')].find(x => x.open), errEl = dlg && dlg.querySelector('.err');
  const fail = e => { if (errEl) errEl.textContent = e.message; else flash(e.message, true); loadDhcp(); return false; };
  let pv;
  try { pv = await api(method, url + '?dry_run=1', data || undefined); } catch (e) { return fail(e); }
  if (!isToggle && !await ask(question || 'Apply the DHCP change?', 'It takes effect now.', data === null ? 'Delete' : 'Apply', data === null, previewBox(pv))) { loadDhcp(); return false; }
  try { await api(method, url, data || undefined); flash('Saved'); } catch (e) { return fail(e); }
  loadDhcp(); return true;
}
function openDhcp(n) {
  dhcpEditing = n; const f = $('#dhcpForm'); $('#dhcpFErr').textContent = '';
  $('#dhcpTitle').textContent = n ? 'DHCP on ' + n.bridge : 'DHCP on a bridge';
  const used = DHCP.networks.filter(x => !n || x.id !== n.id).map(x => x.bridge);
  const brs = [...new Set(DHCP.bridges.map(b => b.iface))].filter(b => !used.includes(b));
  f.bridge.replaceChildren(...brs.map(b => { const nets = DHCP.bridges.filter(x => x.iface === b);
    return el('option', {value: b, disabled: nets.some(x => x.sdn), textContent: b + ' — ' + nets.map(x => x.cidr).join(', ') + (nets.some(x => x.wan) ? ' · WAN' : '') + (nets.some(x => x.sdn) ? ' · SDN DHCP' : '')}); }));
  f.bridge.disabled = !!n;
  if (n) f.bridge.value = n.bridge; else { const lan = brs.find(b => !DHCP.wan.includes(b) && !DHCP.bridges.some(x => x.iface === b && x.sdn)); if (lan) f.bridge.value = lan; }
  for (const k of ['start', 'end', 'gateway', 'lease_time', 'domain', 'comment']) f[k].value = n ? n[k] || '' : '';
  f.dns.value = n ? n.dns.join(', ') : ''; f.dns.placeholder = DHCP.resolvers.join(', ');
  f.exclusions.value = n ? n.exclusions.join('\n') : '';
  f.known_only.checked = n ? n.known_only : false; f.allow_wan.checked = n ? n.allow_wan : false; f.enabled.checked = n ? n.enabled : true;
  if (!n) dhcpSuggest(); dhcpWan(); $('#dhcpDlg').showModal();
}
function dhcpSuggest() {  // a /24 gets .100-.200; smaller networks most of their addresses
  const f = $('#dhcpForm'), b = DHCP.bridges.find(x => x.iface === f.bridge.value);
  if (!b) return;
  const [ip, bits] = b.cidr.split('/'), size = 2 ** (32 - +bits), net = ip2n(ip) - ip2n(ip) % size;
  const a = size >= 256 ? net + 100 : net + Math.ceil(size / 2), z = size >= 256 ? net + 200 : net + size - 2;
  f.start.value = n2ip(a); f.end.value = n2ip(z); f.gateway.placeholder = ip;
}
function dhcpWan() {
  const f = $('#dhcpForm'); f.querySelector('.dhcp-wan').hidden = !DHCP.wan.includes(f.bridge.value);
  $('#dhcpDnsSelf').hidden = !(DNS && DNS.status.listen.some(x => x.bridge === f.bridge.value));
}
$('#dhcpForm').bridge.addEventListener('change', () => { dhcpSuggest(); dhcpWan(); });
$('#dhcpForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target;
  const data = {bridge: f.bridge.value, start: f.start.value.trim(), end: f.end.value.trim(), gateway: f.gateway.value.trim(),
    dns: f.dns.value.split(/[\s,]+/).filter(Boolean), lease_time: f.lease_time.value.trim() || '12h', domain: f.domain.value.trim(),
    exclusions: f.exclusions.value.split(/[\s,]+/).filter(Boolean), comment: f.comment.value.trim(),
    known_only: f.known_only.checked, allow_wan: f.allow_wan.checked, enabled: f.enabled.checked};
  if (await saveDhcp(dhcpEditing ? '/api/dhcp/' + dhcpEditing.id : '/api/dhcp', data, (dhcpEditing ? 'Save DHCP on ' : 'Start DHCP on ') + data.bridge + '?')) $('#dhcpDlg').close();
});
function openDhcpRes(n, r, from) {
  dhcpRNet = n; dhcpREditing = r; const f = $('#dhcpRForm'); $('#dhcpRErr').textContent = '';
  $('#dhcpRTitle').textContent = (r ? 'Edit reservation' : 'New reservation') + ' · ' + n.bridge;
  const list = DHCP.nics.filter(x => x.bridge === n.bridge);
  f.guest.replaceChildren(el('option', {value: '', textContent: list.length ? 'type the MAC yourself' : 'no guest on this bridge - type the MAC'}),
    ...list.map((x, i) => el('option', {value: i, textContent: (x.name || x.vmid) + ' · ' + x.vmid + ' ' + x.nic + ' (' + x.mac + ')'})));
  const src = r || from || {};
  f.mac.value = src.mac || ''; f.ip.value = src.ip || ''; f.hostname.value = src.hostname || ''; f.name.value = (r && r.name) || '';
  const g = list.findIndex(x => x.mac === f.mac.value); f.guest.value = g >= 0 ? g : '';
  f.guest.onchange = () => { const x = list[f.guest.value]; if (x) { f.mac.value = x.mac; if (!f.name.value) f.name.value = x.name || '';
    if (!f.hostname.value) f.hostname.value = (x.name || '').toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '').slice(0, 63); } };
  $('#dhcpRDlg').showModal();
}
$('#dhcpRForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target, n = dhcpRNet;
  const g = DHCP.nics.find(x => x.mac === f.mac.value.trim().toLowerCase().replace(/-/g, ':') && x.bridge === n.bridge);
  const data = {mac: f.mac.value.trim(), ip: f.ip.value.trim(), hostname: f.hostname.value.trim(), name: f.name.value.trim(),
    vmid: g ? g.vmid : (dhcpREditing && dhcpREditing.vmid) || '', nic: g ? g.nic : (dhcpREditing && dhcpREditing.nic) || ''};
  const url = '/api/dhcp/' + n.id + '/reservations' + (dhcpREditing ? '/' + dhcpREditing.id : '');
  if (await saveDhcp(url, data, 'Reserve ' + data.ip + ' for ' + data.mac + '?')) $('#dhcpRDlg').close();
});
async function releaseLease(n, l) {
  if (!await ask('Release the lease of ' + l.ip + '?', 'The address is only freed on the server: the guest keeps using it until it renews. Use it for devices that are gone.', 'Release', true)) return;
  try { await api('POST', '/api/dhcp/' + n.id + '/release', {ip: l.ip, mac: l.mac}); flash('Released'); } catch (e) { flash(e.message, true); }
  loadDhcp();
}
async function probeDhcp(n) {
  if (!await ask('Check for other DHCP servers on ' + n.bridge + '?', 'Sends one DHCP request from this host on the bridge and lists every server that answers, pve-gateway included. Takes 3 seconds; nothing is changed.', 'Check')) return;
  DHCP_PROBE[n.id] = {offers: [], err: ''}; flash('Checking…');
  try { DHCP_PROBE[n.id] = await api('POST', '/api/dhcp/' + n.id + '/probe', {}); } catch (e) { DHCP_PROBE[n.id] = {offers: [], err: e.message}; }
  renderDhcp();
}
$('#dhcpAdd').onclick = () => openDhcp(null);
$('#dhcpInstall').onclick = async () => {
  if (!await ask('Install dnsmasq?', 'Runs: apt-get install dnsmasq (the default dnsmasq service is turned off; pve-gateway runs one per bridge).', 'Install')) return;
  try { await api('POST', '/api/sdn/install', {}); } catch (e) { flash(e.message, true); }
  loadDhcp();
};

// ---- outbound NAT (Network tab)
let NAT = null, natEditing = null;
async function loadNat() {
  try { NAT = await api('GET', '/api/nat'); renderNat(); $('#natErr').textContent = ''; } catch (e) { $('#natErr').textContent = e.message; }
}
function natIfaceLabel(i) {
  const ips = NAT.networks.filter(n => n.iface === i);
  return i + (ips.length ? ' — ' + ips.map(n => n.ip).join(', ') : '') + (ips.some(n => n.wan) ? ' · WAN' : '');
}
function renderNat() {
  const on = NAT.rules.filter(n => n.enabled);
  $('#natState').replaceChildren(on.length ? el('span', {class: 'chip ok', textContent: on.length + ' active'}) : el('span', {class: 'chip', textContent: 'none'}));
  $('#natBox').hidden = !NAT.rules.length;
  const items = [];
  if (on.length && !NAT.ip_forward) items.push({status: 'fail', name: 'net.ipv4.ip_forward is off', detail: 'Guests can not reach the internet through this host - click Re-apply on the Ports tab.'});
  for (const c of NAT.conflicts) items.push({status: 'warn', name: 'Other NAT rule for ' + c.name, detail: c.rule + ' - matches the same traffic; the pve-gateway rule runs first, remove the other one if it is not needed'});
  $('#natChecks').hidden = !items.length; renderChecks($('#natChecks'), items);
  $('#natRows').replaceChildren(...NAT.rules.map(n => {
    const c = NAT.counters[n.id];
    return el('tr', {class: n.enabled ? '' : 'off'},
      el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: n.enabled, title: n.enabled ? 'Disable' : 'Enable',
        onchange: async e => { if (await askToggle(e, 'outbound NAT ' + (n.name || n.source))) saveNat(n.id, Object.assign({}, n, {enabled: e.target.checked})); }})),
      el('td', {class: 'names'}, el('b', {class: 'no-tr', textContent: n.name || '—'}), n.comment ? el('span', {class: 'alias no-tr', textContent: n.comment}) : null),
      el('td', {class: 'mono', textContent: n.source}),
      el('td', {class: 'mono', textContent: n.out_iface}),
      el('td', {}, n.mode === 'snat' ? el('span', {class: 'mono', textContent: 'SNAT ' + n.snat_ip}) : el('span', {textContent: 'Masquerade'})),
      el('td', {class: 'num small', textContent: c ? c[0] + ' · ' + fmtBytes(c[1]) : '—'}),
      el('td', {class: 'num'},
        el('button', {class: 'link', textContent: 'Edit', onclick: () => openNat(n)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: () => saveNat(n.id, null)})));
  }));
}
function natSnatIps() {
  const f = $('#natForm'), cur = f.snat_ip.value || (natEditing && natEditing.snat_ip);
  f.snat_ip.replaceChildren(...NAT.networks.filter(n => n.iface === f.out_iface.value).map(n => el('option', {value: n.ip, textContent: n.ip})));
  if (cur && [...f.snat_ip.options].some(o => o.value === cur)) f.snat_ip.value = cur;
  f.querySelector('.snat-only').hidden = f.mode.value !== 'snat';
}
function openNat(n) {
  natEditing = n; const f = $('#natForm'); $('#natFErr').textContent = '';
  $('#natTitle').textContent = n ? 'Edit NAT rule' : 'New NAT rule';
  f.out_iface.replaceChildren(...NAT.ifaces.map(i => el('option', {value: i, textContent: natIfaceLabel(i)})));
  const wan = (NAT.networks.find(x => x.wan) || {}).iface;
  $('#natNets').replaceChildren(...NAT.networks.filter(x => !x.wan).map(x => el('option', {value: x.network, label: x.iface})));
  f.name.value = n ? n.name : ''; f.source.value = n ? n.source : ''; f.out_iface.value = n ? n.out_iface : wan || NAT.ifaces[0] || '';
  f.mode.value = n ? n.mode : 'masquerade'; f.comment.value = n ? n.comment : ''; f.enabled.checked = n ? n.enabled : true;
  f.snat_ip.value = ''; natSnatIps(); $('#natDlg').showModal();
}
async function saveNat(id, data) {
  const url = id ? '/api/nat/' + id : '/api/nat', method = data === null ? 'DELETE' : id ? 'PUT' : 'POST';
  let pv;
  try { pv = await api(method, url + '?dry_run=1', data || undefined); }
  catch (e) { if ($('#natDlg').open) $('#natFErr').textContent = e.message; else flash(e.message, true); loadNat(); return false; }
  const extra = previewBox(pv);
  for (const c of pv.conflicts || []) extra.append(el('p', {class: 'small warn-text', textContent: 'Other NAT rule for the same traffic: ' + c.rule}));
  const title = data === null ? 'Delete this NAT rule?' : 'Apply the NAT rule?';
  const text = (pv.confirm || []).includes('nat') ? 'It takes effect now. Confirm within 60 s, or the previous NAT rules come back.' : 'It takes effect now.';
  if (!await ask(title, text, data === null ? 'Delete' : 'Apply', data === null, extra)) { loadNat(); return false; }
  try { await api(method, url, data || undefined); flash('Saved'); }
  catch (e) { if ($('#natDlg').open) $('#natFErr').textContent = e.message; else flash(e.message, true); loadNat(); return false; }
  loadNat(); loadPending(); return true;
}
$('#natAdd').onclick = () => openNat(null);
$('#natForm').out_iface.addEventListener('change', natSnatIps);
$('#natForm').mode.addEventListener('change', natSnatIps);
$('#natForm').addEventListener('submit', async e => {
  e.preventDefault(); const f = e.target;
  const data = {name: f.name.value.trim(), source: f.source.value.trim(), out_iface: f.out_iface.value, mode: f.mode.value,
    snat_ip: f.mode.value === 'snat' ? f.snat_ip.value : '', comment: f.comment.value.trim(), enabled: f.enabled.checked};
  if (await saveNat(natEditing && natEditing.id, data)) $('#natDlg').close();
});

async function loadNetwork() {
  loadNat();
  loadBip();
  loadDns();
  loadDhcp();
  try { SDN = await api('GET', '/api/sdn'); renderNetwork(); } catch (e) { $('#sdnMsg').textContent = e.message; }
  if (SDN && SDN.job && SDN.job.state === 'pending' && view === 'network') setTimeout(loadNetwork, 1000);  // apply / install running
}
function renderNetwork() {
  const s = SDN, job = s.job || {};
  $('#sdnState').replaceChildren(el('span', {class: 'chip ' + (s.available ? 'ok' : 'bad'),
    textContent: s.available ? 'Proxmox SDN' + (s.version ? ' · PVE ' + s.version : '') : 'SDN not available'}));
  $('#sdnNewZone').hidden = !s.available;
  $('#sdnInstall').hidden = !s.available || s.dnsmasq; $('#sdnInstall').disabled = job.state === 'pending';
  $('#sdnPending').hidden = !s.pending; $('#sdnApply').disabled = job.state === 'pending';
  $('#sdnMsg').className = sdnErr ? 'err' : 'muted small';
  $('#sdnMsg').textContent = sdnErr || (!s.available || s.error) ? sdnErr || s.error : job.state === 'pending' || job.state === 'error' || (job.state === 'ok' && Date.now() / 1000 - job.t < 15) ? job.msg :
    !s.zones.length ? 'No zone yet - click + Zone, then add a VNet and a subnet with a DHCP range.' : '';
  const req = [];
  if (s.available && !s.dhcp_ok) req.push({status: 'warn', name: 'DHCP needs Proxmox VE 8.1 or newer', detail: 'This host runs ' + (s.version || 'an older version') + '. Zones and VNets work; DHCP ranges do not.'});
  if (s.available && !s.dnsmasq) req.push({status: s.zones.some(z => z.dhcp) ? 'fail' : 'warn', name: 'dnsmasq is not installed', detail: 'Proxmox uses it for SDN DHCP - click Install dnsmasq (or run: apt install dnsmasq && systemctl disable --now dnsmasq).'});
  if (s.available && !s.sourced) req.push({status: 'fail', name: '/etc/network/interfaces does not include interfaces.d', detail: 'Add this line at the end, or SDN bridges never come up:\nsource /etc/network/interfaces.d/*'});
  $('#sdnReq').hidden = !req.length; renderChecks($('#sdnReq'), req);
  const nicsOn = v => s.nics.filter(n => n.bridge === v);
  $('#sdnZones').replaceChildren(...s.zones.map(z => {
    const vnets = s.vnets.filter(v => v.zone === z.zone || (v.state === 'deleted' && !v.zone && z.state === 'deleted'));
    const rows = [];
    for (const v of vnets) {
      const g = nicsOn(v.vnet);
      rows.push(el('tr', {class: v.state === 'deleted' ? 'off' : ''},
        el('td', {class: 'names'}, el('b', {class: 'mono', textContent: v.vnet}), v.alias ? el('span', {class: 'alias', textContent: v.alias}) : null, sdnState(v.state)),
        el('td', {colSpan: 4, class: 'small', textContent: g.length ? 'Guests: ' + g.map(n => (n.name || n.vmid) + ' (' + n.nic + ')').join(', ') : v.state === 'deleted' ? '' : 'no guest uses it yet'}),
        el('td', {class: 'num'}, v.state === 'deleted' || z.type !== 'simple' ? null : el('button', {class: 'link', textContent: '+ Subnet', onclick: () => openSdnSubnet(v, null)}),
          v.state === 'deleted' ? null : el('button', {class: 'link', textContent: 'Edit', onclick: () => editSdnVnet(v)}),
          v.state === 'deleted' ? null : el('button', {class: 'link del', textContent: 'Delete', onclick: () => sdnDo('DELETE', '/api/sdn/vnets/' + v.vnet, null, 'Delete VNet ' + v.vnet + '?', 'Pending in Proxmox until you click Apply SDN changes.', 'Delete', true)}))));
      for (const sb of v.subnets) rows.push(el('tr', {class: 'sub' + (sb.state === 'deleted' ? ' off' : '')},
        el('td', {class: 'mono', textContent: '└ ' + sb.cidr}, sdnState(sb.state)),
        el('td', {class: 'mono', textContent: sb.gateway || '—'}),
        el('td', {class: 'mono small', textContent: sb.dhcp_range.length ? sb.dhcp_range.map(r => r.join(' – ')).join(', ') : z.dhcp ? 'no range (static only)' : '—'}),
        el('td', {class: 'mono small', textContent: sb.dns_server || '—'}),
        el('td', {}, sb.snat ? el('span', {class: 'tag', textContent: 'snat'}) : null),
        el('td', {class: 'num'}, sb.state === 'deleted' ? null : el('button', {class: 'link', textContent: 'Edit', onclick: () => openSdnSubnet(v, sb)}),
          sb.state === 'deleted' ? null : el('button', {class: 'link del', textContent: 'Delete', onclick: () => sdnDo('DELETE', '/api/sdn/vnets/' + v.vnet + '/subnets/' + sb.id, null, 'Delete subnet ' + sb.cidr + '?', 'Pending in Proxmox until you click Apply SDN changes.', 'Delete', true)}))));
    }
    return el('div', {class: 'card form-card', style: 'margin-bottom:14px;max-width:none'},
      el('div', {class: 'sub-head', style: 'margin:0'}, el('h2', {textContent: 'Zone ' + z.zone}),
        el('span', {class: 'tag', textContent: z.type || '?'}),
        el('span', {class: 'chip ' + (z.dhcp ? 'ok' : 'warn'), textContent: z.dhcp ? 'DHCP' : 'no DHCP'}),
        z.dns ? el('span', {class: 'chip ok', textContent: 'DNS ' + z.dns + (z.dnszone ? ' · ' + z.dnszone : '')}) : null,
        sdnState(z.state), el('span', {class: 'spacer'}),
        z.state === 'deleted' || z.type !== 'simple' ? null : el('button', {class: 'ghost', textContent: '+ VNet', onclick: () => openSdnVnet(z.zone)}),
        z.state === 'deleted' ? null : el('button', {class: 'link', textContent: 'Edit', onclick: () => openSdnZone(z)}),
        z.state === 'deleted' ? null : el('button', {class: 'link del', textContent: 'Delete', onclick: () => sdnDo('DELETE', '/api/sdn/zones/' + z.zone, null, 'Delete zone ' + z.zone + '?', 'Pending in Proxmox until you click Apply SDN changes.', 'Delete', true)})),
      z.type && z.type !== 'simple' ? el('p', {class: 'hint', textContent: 'A ' + z.type + ' zone - VNets and subnets are shown here, but create them in the Proxmox UI (they need VLAN/VXLAN settings).'}) : null,
      rows.length ? el('div', {class: 'scroll'}, el('table', {},
        el('thead', {}, el('tr', {}, ...['VNet / subnet', 'Gateway', 'DHCP range', 'DNS for clients', '', ''].map(h => el('th', {textContent: h})))),
        el('tbody', {}, ...rows))) : el('p', {class: 'muted pad', textContent: z.state === 'deleted' ? '' : 'No VNet yet - click + VNet.'}));
  }));
  $('#sdnIpamBox').hidden = !s.available || !s.vnets.length;
  const guest = id => s.nics.find(n => n.vmid === id);
  $('#sdnIpam').replaceChildren(...s.ipam.slice().sort((a, b) => a.vnet.localeCompare(b.vnet) || ipNum(a.ip) - ipNum(b.ip)).map(e => {
    const g = e.vmid ? guest(e.vmid) : null;
    return el('tr', {},
      el('td', {class: 'mono', textContent: e.ip}), el('td', {class: 'mono', textContent: e.vnet}),
      el('td', {class: 'mono small', textContent: e.mac || '—'}),
      el('td', {class: 'names'}, e.gateway ? 'this host' : g ? (g.name || '') + ' (' + e.vmid + ')' : e.vmid ? String(e.vmid) : '—',
        e.hostname ? el('span', {class: 'alias', textContent: e.hostname}) : null),
      el('td', {}, el('span', {class: 'tag', textContent: e.gateway ? 'gateway' : e.vmid ? 'guest' : 'reserved'})),
      el('td', {class: 'num'}, e.gateway ? null : el('button', {class: 'link del', textContent: 'Delete', onclick: () =>
        sdnDo('DELETE', '/api/sdn/vnets/' + e.vnet + '/ips/' + e.ip, null, 'Remove ' + e.ip + ' from the IPAM?', 'A guest that still uses it keeps it until its lease ends.', 'Remove', true)})));
  }));
}
function ipNum(ip) { return ip.split('.').reduce((a, x) => a * 256 + (+x || 0), 0); }
async function sdnDo(method, url, body, title, text, ok, danger) {
  if (title && !await ask(title, text, ok, danger)) return;
  sdnErr = '';
  try { await api(method, url, body || {}); } catch (e) { sdnErr = e.message; }
  loadNetwork();
}
async function sdnSubmit(e, dlg, errEl, method, url, data, title, text) {
  e.preventDefault();
  if (!await ask(title, text, method === 'POST' ? 'Create' : 'Save')) return;
  try { await api(method, url, data); $(dlg).close(); sdnErr = ''; loadNetwork(); } catch (err) { $(errEl).textContent = err.message; }
}
function plugins(sel, cur) {
  sel.replaceChildren(el('option', {value: '', textContent: SDN.dns.length ? 'none' : 'none (no DNS plugin in Proxmox)'}),
    ...SDN.dns.map(d => el('option', {value: d.dns, textContent: d.dns + ' (' + d.type + ')'})));
  sel.value = cur || '';
}
function openSdnZone(z) {
  sdnZEdit = z ? z.zone : null; const f = $('#sdnZForm');
  $('#sdnZTitle').textContent = z ? 'Edit zone ' + z.zone : 'New zone'; $('#sdnZErr').textContent = '';
  f.zone.value = z ? z.zone : ''; f.zone.disabled = !!z; f.dhcp.checked = z ? !!z.dhcp : SDN.dhcp_ok;
  plugins(f.dns, z && z.dns); plugins(f.reversedns, z && z.reversedns); f.dnszone.value = z ? z.dnszone : '';
  $('#sdnZDlg').showModal();
}
$('#sdnZForm').addEventListener('submit', e => { const f = e.target;
  sdnSubmit(e, '#sdnZDlg', '#sdnZErr', sdnZEdit ? 'PUT' : 'POST', '/api/sdn/zones' + (sdnZEdit ? '/' + sdnZEdit : ''),
    {zone: f.zone.value.trim(), dhcp: f.dhcp.checked, dns: f.dns.value, reversedns: f.reversedns.value, dnszone: f.dnszone.value.trim()},
    (sdnZEdit ? 'Save zone ' : 'Create zone ') + (sdnZEdit || f.zone.value.trim()) + '?', (f.dhcp.checked ? 'DHCP on. ' : 'DHCP off. ') + 'Pending in Proxmox until you click Apply SDN changes.'); });
function openSdnVnet(zone) {
  const f = $('#sdnVForm'); $('#sdnVErr').textContent = '';
  f.zone.replaceChildren(...SDN.zones.filter(z => z.type === 'simple' && z.state !== 'deleted').map(z => el('option', {value: z.zone, textContent: z.zone})));
  f.zone.value = zone; f.vnet.value = ''; f.alias.value = ''; $('#sdnVDlg').showModal(); f.vnet.focus();
}
$('#sdnVForm').addEventListener('submit', e => { const f = e.target;
  sdnSubmit(e, '#sdnVDlg', '#sdnVErr', 'POST', '/api/sdn/vnets', {vnet: f.vnet.value.trim(), zone: f.zone.value, alias: f.alias.value.trim()},
    'Create VNet ' + f.vnet.value.trim() + ' in zone ' + f.zone.value + '?', 'It becomes a bridge on this host. Pending in Proxmox until you click Apply SDN changes.'); });
function editSdnVnet(v) {
  const alias = prompt(tr('Description of VNet ' + v.vnet), v.alias || '');
  if (alias !== null) sdnDo('PUT', '/api/sdn/vnets/' + v.vnet, {alias}, 'Rename VNet ' + v.vnet + '?', 'Description: ' + (alias || '(none)'));
}
function openSdnSubnet(v, sb) {
  sdnSVnet = v; sdnSEdit = sb ? sb.id : null; const f = $('#sdnSForm');
  const z = SDN.zones.find(x => x.zone === v.zone) || {};
  $('#sdnSTitle').textContent = sb ? 'Edit subnet ' + sb.cidr : 'New subnet on ' + v.vnet; $('#sdnSErr').textContent = '';
  f.cidr.value = sb ? sb.cidr : ''; f.cidr.disabled = !!sb; f.gateway.value = sb ? sb.gateway : '';
  f.dhcp_range.value = sb ? sb.dhcp_range.map(r => r.join('-')).join('\n') : ''; f.dns_server.value = sb ? sb.dns_server : '';
  f.snat.checked = sb ? sb.snat : true;
  for (const x of document.querySelectorAll('#sdnSForm .dhcp-only')) x.hidden = !z.dhcp;
  $('#sdnSDlg').showModal();
}
$('#sdnSForm').cidr.addEventListener('change', e => {  // suggest gateway .1 and a DHCP range in the upper half
  const f = $('#sdnSForm'), m = e.target.value.trim().match(/^(\d+\.\d+\.\d+)\.\d+\/24$/);
  if (m && !f.gateway.value) f.gateway.value = m[1] + '.1';
  if (m && !f.dhcp_range.value && !f.dhcp_range.closest('label').hidden) f.dhcp_range.value = m[1] + '.100-' + m[1] + '.200';
});
$('#sdnSForm').addEventListener('submit', e => { const f = e.target;
  sdnSubmit(e, '#sdnSDlg', '#sdnSErr', sdnSEdit ? 'PUT' : 'POST', '/api/sdn/vnets/' + sdnSVnet.vnet + '/subnets' + (sdnSEdit ? '/' + sdnSEdit : ''),
    {cidr: f.cidr.value.trim(), gateway: f.gateway.value.trim(), dhcp_range: f.dhcp_range.value.split(/[\n,]+/).map(x => x.trim()).filter(Boolean),
     dns_server: f.dns_server.value.trim(), snat: f.snat.checked},
    (sdnSEdit ? 'Save subnet ' : 'Create subnet ') + (f.cidr.value.trim()) + ' on ' + sdnSVnet.vnet + '?',
    'Gateway ' + (f.gateway.value.trim() || 'first address') + (f.snat.checked ? ', SNAT on' : '') + '. Pending in Proxmox until you click Apply SDN changes.'); });
function sdnNics() {
  const f = $('#sdnIForm'), list = SDN.nics.filter(n => n.bridge === f.vnet.value);
  f.nic.replaceChildren(el('option', {value: '', textContent: list.length ? 'type the MAC yourself' : 'no guest on this VNet - type the MAC'}),
    ...list.map((n, i) => el('option', {value: i, textContent: (n.name || n.vmid) + ' ' + n.nic + ' (' + n.mac + ')'})));
  f.nic.onchange = () => { const n = list[f.nic.value]; if (n) { f.mac.value = n.mac; f.vmid.value = n.vmid; } };
}
$('#sdnNewIp').onclick = () => {
  const f = $('#sdnIForm'); $('#sdnIErr').textContent = '';
  f.vnet.replaceChildren(...SDN.vnets.filter(v => v.state !== 'deleted' && v.subnets.length).map(v => el('option', {value: v.vnet, textContent: v.vnet + ' (' + v.subnets.map(x => x.cidr).join(', ') + ')'})));
  f.mac.value = ''; f.ip.value = ''; f.vmid.value = ''; sdnNics(); $('#sdnIDlg').showModal();
};
$('#sdnIForm').vnet.addEventListener('change', sdnNics);
$('#sdnIForm').addEventListener('submit', e => { const f = e.target;
  sdnSubmit(e, '#sdnIDlg', '#sdnIErr', 'POST', '/api/sdn/vnets/' + f.vnet.value + '/ips', {ip: f.ip.value.trim(), mac: f.mac.value.trim(), vmid: f.vmid.value.trim()},
    'Reserve ' + f.ip.value.trim() + ' for ' + (f.mac.value.trim() || 'this MAC') + '?', 'Saved in the Proxmox IPAM right away.'); });
$('#sdnNewZone').onclick = () => openSdnZone(null);
$('#sdnApply').onclick = () => sdnDo('POST', '/api/sdn/apply', null, 'Apply SDN changes?', 'Proxmox reloads the SDN networks; guests on changed VNets may lose connectivity for a moment.', 'Apply');
$('#sdnInstall').onclick = () => sdnDo('POST', '/api/sdn/install', null, 'Install dnsmasq?', 'Runs: apt-get install dnsmasq (the default dnsmasq service is turned off; Proxmox runs one per zone).', 'Install');
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => b.closest('dialog').close();

// ---- backups (Settings)
let BK = null, bkName = null;
const BK_TYPES = {manual: 'manual', daily: 'daily', 'pre-restore': 'before restore', 'pre-change': 'before a change', upload: 'uploaded'};
async function loadBackups() {
  try { BK = await api('GET', '/api/backups'); renderBackups(); } catch (e) { $('#bkErr').textContent = e.message; }
}
function renderBackups() {
  $('#bkDir').textContent = BK.dir; $('#bkDaily').checked = BK.daily; $('#bkEmpty').hidden = BK.backups.length > 0;
  $('#bkRows').replaceChildren(...BK.backups.map(b => {
    const c = b.counts || {};
    return el('tr', {},
      el('td', {class: 'small', textContent: new Date(b.created * 1000).toLocaleString()}),
      el('td', {}, el('span', {class: 'tag', textContent: BK_TYPES[b.reason] || b.reason})),
      el('td', {class: 'mono small', textContent: b.version ? 'v' + b.version : '—'}),
      el('td', {class: 'small'}, b.broken ? el('span', {class: 'chip bad', textContent: 'unreadable'}) :
        (c.rules || 0) + ' rules, ' + (c.domains || 0) + ' domains, ' + (c.tunnels || 0) + ' tunnels',
        b.secrets ? el('span', {class: 'chip warn', textContent: 'secrets'}) : null,
        b.certs ? el('span', {class: 'chip ok', textContent: 'certificates'}) : null),
      el('td', {class: 'num small', textContent: fmtBytes(b.size)}),
      el('td', {class: 'num'},
        el('a', {class: 'link-btn', href: '/api/backups/' + encodeURIComponent(b.name) + '/download', download: b.name, textContent: 'Download'}),
        b.broken ? null : el('button', {class: 'link', textContent: 'Restore', onclick: () => openRestore(b.name)}),
        el('button', {class: 'link del', textContent: 'Delete', onclick: async () => {
          if (!await ask('Delete backup?', b.name, 'Delete', true)) return;
          try { await api('DELETE', '/api/backups/' + encodeURIComponent(b.name)); } catch (e) { $('#bkErr').textContent = e.message; }
          loadBackups(); }})));
  }));
}
$('#bkCreate').onclick = async () => {
  const secrets = $('#bkSecrets').checked, certs = $('#bkCerts').checked;
  if (!await ask('Create a backup now?', secrets ? 'It includes secrets (DNS credentials, WireGuard keys, alert tokens) - keep downloaded copies private.' :
    'Without secrets: after a restore, enter DNS credentials again; WireGuard tunnels need their keys from this host.', 'Create')) return;
  $('#bkErr').textContent = '';
  try { const r = await api('POST', '/api/backups', {secrets, certs}); $('#bkMsg').textContent = 'Backup created: ' + r.name; }
  catch (e) { $('#bkErr').textContent = e.message; }
  loadBackups();
};
$('#bkDaily').onchange = async e => {
  if (!await askToggle(e, 'daily automatic backups')) return;
  try { await api('PUT', '/api/backups/settings', {daily: e.target.checked}); } catch (err) { e.target.checked = !e.target.checked; $('#bkErr').textContent = err.message; }
};
$('#bkUploadBtn').onclick = () => $('#bkFile').click();
$('#bkFile').onchange = async e => {
  const f = e.target.files[0]; e.target.value = '';
  if (!f) return;
  $('#bkErr').textContent = ''; $('#bkMsg').textContent = 'Uploading ' + f.name + '…';
  try {
    const r = await fetch('/api/backups/upload', {method: 'POST', credentials: 'same-origin', headers: {'X-PVEGW': '1', 'Content-Type': 'application/gzip'}, body: f});
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    $('#bkMsg').textContent = 'Uploaded as ' + j.name; await loadBackups(); openRestore(j.name);
  } catch (err) { $('#bkMsg').textContent = ''; $('#bkErr').textContent = err.message; }
};
async function openRestore(name) {
  bkName = name; $('#bkDErr').textContent = '';
  let info;
  try { info = await api('GET', '/api/backups/' + encodeURIComponent(name)); } catch (e) { $('#bkErr').textContent = e.message; return; }
  const m = info.manifest || {};
  $('#bkInfo').textContent = name + ' · v' + (m.version || '?') + ' · ' + (m.host || '?') + ' · ' + new Date((m.created || 0) * 1000).toLocaleString();
  const state = k => k === 'firewall' ? (info.parts[k].enabled ? 'on' : 'off') : k === 'fail2ban' ? (info.parts[k].managed ? 'managed' : 'not managed') : '';
  $('#bkParts').replaceChildren(...Object.entries(info.parts).map(([k, p]) => el('label', {class: 'check'},
    el('input', {type: 'checkbox', name: 'part', value: k, checked: k !== 'firewall' && k !== 'access'}),
    el('span', {class: 'part-label', textContent: p.label}),
    p.count != null ? el('span', {class: 'muted', textContent: ' · ' + p.count}) : null,
    state(k) ? el('span', {class: 'tag part-state', textContent: state(k)}) : null)));
  $('#bkNote').replaceChildren(  // one text node per sentence, so each is translated on its own
    info.has_secrets ? '' : 'This backup has no secrets: DNS credentials and WireGuard keys already on this host are kept, missing ones must be entered again.',
    info.certs.length ? ' ' : '', info.certs.length ? 'Certificates in it: ' + info.certs.join(', ') + ' (only restored where this host has none).' : '',
    ' ', 'A restored, enabled firewall must be confirmed within 60 s, like any firewall change.');
  $('#bkDlg').showModal();
}
$('#bkForm').addEventListener('submit', async e => {
  e.preventDefault();
  const parts = [...e.target.querySelectorAll('input[name=part]:checked')].map(x => x.value);
  if (!parts.length) { $('#bkDErr').textContent = 'Choose what to restore.'; return; }
  const labels = parts.map(p => e.target.querySelector('input[value="' + p + '"]').parentElement.querySelector('.part-label').textContent);
  if (!await ask('Restore from this backup?', labels.join(', ') + '. The current state is saved first, so you can undo it.', 'Restore', true)) return;
  try {
    const r = await api('POST', '/api/backups/' + encodeURIComponent(bkName) + '/restore', {parts});
    $('#bkDlg').close();
    $('#bkMsg').replaceChildren('Restored. To undo, restore "' + r.safety + '".',
      ...(r.certs.length ? [' ', 'Certificates restored: ' + r.certs.join(', ') + '.'] : []), ...r.warnings.flatMap(w => [' · ', w]));
    loadBackups(); load().catch(() => {});
    loadPending();
    if (r.firewall_pending) location.hash = '#security';
  } catch (err) { $('#bkDErr').textContent = err.message; }
});

// ---- security: firewall (edits go to a draft; Apply activates it with a 60 s keep/revert window)
let FW = null, FWD = null, fwEditing = null;
async function loadFirewall(force) {
  try {
    const r = await api('GET', '/api/firewall');
    const dirty = FWD && JSON.stringify(FWD) !== JSON.stringify(FW && FW.settings);
    FW = r; if (force || !dirty) FWD = JSON.parse(JSON.stringify(r.settings));
    renderFirewall();
  } catch (e) { $('#fwErr').textContent = e.message; }
}
function renderFirewall() {
  const d = FWD, dirty = JSON.stringify(FWD) !== JSON.stringify(FW.settings);
  $('#fwState').replaceChildren(el('span', {class: 'chip ' + (FW.settings.enabled ? 'ok' : 'warn'),
    textContent: FW.settings.enabled ? 'on · ' + (FW.settings.backend === 'pve' ? 'Proxmox firewall' : 'pve-gateway') + ' · policy ' + FW.settings.policy : 'off'}));
  $('#fwDirty').textContent = dirty ? 'unsaved changes' : ''; $('#fwApply').disabled = !dirty;
  $('#fwBackend').value = d.backend; $('#fwPolicy').value = d.policy; $('#fwEnabled').checked = d.enabled; $('#fwPing').checked = d.allow_ping;
  $('#fwSafety').textContent = 'Always open while enabled (so you are never locked out): ' +
    FW.safety.map(x => x.why.replace('safety: ', '') + (x.ports.length ? ' (' + x.proto + ' ' + x.ports.join(',') + ')' : '')).join(', ') +
    '. Already open connections are kept.' + (d.backend === 'custom' && FW.pve_enabled ? ' The Proxmox firewall is enabled too - pve-gateway\'s rules run first.' : '');
  $('#fwTemplate').replaceChildren(el('option', {value: '', textContent: 'Add from template…'}),
    ...Object.entries(FW.templates).map(([k, v]) => el('option', {value: k, textContent: v})),
    el('option', {value: 'risky-lan', textContent: 'Risky ports open right now → LAN only'}));
  $('#fwEmpty').hidden = d.rules.length > 0;
  const move = (i, k) => { const r = d.rules.splice(i, 1)[0]; d.rules.splice(i + k, 0, r); renderFirewall(); };
  $('#fwRules').replaceChildren(...d.rules.map((r, i) => el('tr', {class: r.enabled ? '' : 'off'},
    el('td', {class: 'muted', textContent: i + 1}),
    el('td', {}, el('input', {type: 'checkbox', class: 'switch', checked: r.enabled, onchange: e => { r.enabled = e.target.checked; renderFirewall(); }})),
    el('td', {}, el('span', {class: 'pill ' + (r.action === 'ACCEPT' ? 'up' : 'down'), textContent: r.action})),
    el('td', {}, el('span', {class: 'tag', textContent: r.proto})),
    el('td', {class: 'mono', textContent: r.ports.join(',') || '—'}),
    el('td', {class: 'mono', textContent: r.source || 'anyone'}),
    el('td', {textContent: r.comment || ''}),
    el('td', {class: 'num'},
      el('button', {class: 'link', textContent: '↑', title: 'move up', disabled: i === 0, onclick: () => move(i, -1)}),
      el('button', {class: 'link', textContent: '↓', title: 'move down', disabled: i === d.rules.length - 1, onclick: () => move(i, 1)}),
      el('button', {class: 'link', textContent: 'Edit', onclick: () => openFwDlg(i)}),
      el('button', {class: 'link del', textContent: 'Delete', onclick: () => { d.rules.splice(i, 1); renderFirewall(); }})))));
  $('#fwOtherWrap').hidden = !(FW.other_rules || []).length;
  $('#fwOther').replaceChildren(...(FW.other_rules || []).map(r => el('tr', {class: r.enable ? '' : 'off'},
    el('td', {class: 'muted', textContent: r.pos}), el('td', {textContent: r.action + (r.macro ? ' (' + r.macro + ')' : '')}),
    el('td', {textContent: r.proto || '—'}), el('td', {class: 'mono', textContent: r.dport || '—'}),
    el('td', {class: 'mono', textContent: r.source || 'anyone'}), el('td', {textContent: r.comment || ''}))));
}
for (const [id, key, prop] of [['#fwBackend', 'backend', 'value'], ['#fwPolicy', 'policy', 'value'], ['#fwEnabled', 'enabled', 'checked'], ['#fwPing', 'allow_ping', 'checked']])
  $(id).addEventListener('change', e => { FWD[key] = e.target[prop]; renderFirewall(); });
function fwProtoChanged() { $('#fwForm').querySelector('.fw-ports').hidden = !['tcp', 'udp'].includes($('#fwForm').proto.value); }
function openFwDlg(i) {
  fwEditing = i; const f = $('#fwForm'), r = i == null ? {action: 'ACCEPT', proto: 'tcp', ports: [], source: '', comment: '', enabled: true} : FWD.rules[i];
  $('#fwTitle').textContent = i == null ? 'Add rule' : 'Edit rule'; $('#fwFormErr').textContent = '';
  f.action.value = r.action; f.proto.value = r.proto; f.ports.value = r.ports.join(','); f.source.value = r.source; f.comment.value = r.comment; f.enabled.checked = r.enabled;
  fwProtoChanged(); $('#fwDlg').showModal();
}
$('#fwForm').proto.addEventListener('change', fwProtoChanged);
$('#fwForm').addEventListener('submit', e => {
  e.preventDefault();
  const f = e.target, r = {id: fwEditing != null ? FWD.rules[fwEditing].id : undefined, action: f.action.value, proto: f.proto.value,
    ports: ['tcp', 'udp'].includes(f.proto.value) ? f.ports.value.split(/[\s,]+/).filter(Boolean) : [], source: f.source.value.trim(),
    comment: f.comment.value.trim(), enabled: f.enabled.checked};
  if (['tcp', 'udp'].includes(r.proto) && !r.ports.length) { $('#fwFormErr').textContent = 'give the port(s)'; return; }
  if (fwEditing != null) FWD.rules[fwEditing] = r; else FWD.rules.push(r);
  $('#fwDlg').close(); renderFirewall();
});
$('#fwCancel').onclick = () => $('#fwDlg').close();
$('#fwAdd').onclick = () => openFwDlg(null);
$('#fwTemplate').onchange = async e => {
  if (!e.target.value) return;
  try { const r = await api('GET', '/api/firewall/template/' + e.target.value);
    FWD.rules.push(...r.rules.map(x => Object.assign({enabled: true}, x, {ports: x.ports ? String(x.ports).split(',') : []}))); }
  catch (err) { $('#fwErr').textContent = err.message; }
  e.target.value = ''; renderFirewall();
};
$('#fwApply').onclick = async () => {
  $('#fwErr').textContent = '';
  let pv = null;
  try { pv = await api('PUT', '/api/firewall?dry_run=1', FWD); } catch (e) { $('#fwErr').textContent = e.message; return; }
  if (!await ask('Apply the firewall changes?', 'They take effect now. Confirm within 60 s that you can still reach this page, or the previous firewall comes back.', 'Apply', false, previewBox(pv))) return;
  try { FW = Object.assign(await api('PUT', '/api/firewall', FWD), {}); FWD = JSON.parse(JSON.stringify(FW.settings)); renderFirewall(); }
  catch (e) { $('#fwErr').textContent = e.message; }
  loadPending();
};

// ---- security: fail2ban
let F2B = null;
async function loadSecurity() {
  try { F2B = await api('GET', '/api/fail2ban'); renderF2b(); } catch (e) { $('#f2bMsg').textContent = e.message; }
}
function renderF2b() {
  const f = F2B, st = $('#f2bState');
  st.replaceChildren(el('span', {class: 'chip ' + (f.running ? 'ok' : f.installed ? 'warn' : 'bad'),
    textContent: f.running ? 'running · ' + f.version : f.installed ? 'installed, not running' : 'not installed'}));
  const job = f.job || {};
  $('#f2bInstall').hidden = f.installed; $('#f2bInstall').disabled = job.state === 'pending';
  $('#f2bMsg').textContent = job.state === 'pending' ? job.msg : job.state === 'error' ? job.msg : f.installed ? '' :
    'fail2ban bans IPs that keep failing to log in (SSH, Proxmox, pve-gateway) or probe for files.';
  $('#f2bMsg').style.color = job.state === 'error' ? 'var(--bad)' : '';
  for (const id of ['#f2bJailsCard', '#f2bBanBar', '#f2bSettings']) $(id).hidden = !f.installed;
  $('#f2bUnbanAll').hidden = !f.jails.some(j => j.ips.length);
  $('#f2bJails').replaceChildren(...f.jails.map(j => el('tr', {},
    el('td', {class: 'names'}, el('b', {textContent: j.name}), el('span', {class: 'alias', textContent: f.jail_info[j.name] || ''})),
    el('td', {class: 'num', textContent: j.failed + ' / ' + j.failed_total}),
    el('td', {class: 'num', textContent: j.banned + ' / ' + j.banned_total}),
    el('td', {class: 'num'}, j.ips.length ? el('button', {class: 'link', textContent: 'show ' + j.ips.length + ' banned',
      onclick: () => { $('#f2bFilter').value = j.name; renderBanned(); $('#f2bFilter').focus(); }}) : null))));
  renderBanned();
  $('#f2bBanJail').replaceChildren(...f.jails.map(j => el('option', {value: j.name, textContent: j.name})));
  if (document.activeElement && document.activeElement.closest('#f2bSettings')) return;  // don't overwrite while typing
  const c = f.settings;
  $('#f2bManaged').checked = c.managed; $('#f2bFile').textContent = f.file;
  $('#f2bBantime').value = c.bantime; $('#f2bFindtime').value = c.findtime; $('#f2bMaxretry').value = c.maxretry;
  $('#f2bIgnore').value = c.ignoreip.join('\n'); $('#f2bMyIp').textContent = f.client_ip;
  $('#f2bJailToggles').replaceChildren(...Object.entries(f.jail_info).map(([j, d]) => el('label', {class: 'check'},
    el('input', {type: 'checkbox', name: 'jail', value: j, checked: !!c.jails[j]}), el('span', {}, el('b', {textContent: j}), ' - ' + d))));
  for (const x of $('#f2bFields').querySelectorAll('input,textarea,button')) x.disabled = !c.managed;
}
function ipNet(ip) {  // a rough "where is it from" without lookups: private/doc ranges or the /24 (/48 for IPv6)
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return 'private network';
  if (/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(ip)) return 'documentation range';
  return ip.includes(':') ? ip.split(':').slice(0, 3).join(':') + '::/48' : ip.split('.').slice(0, 3).join('.') + '.0/24';
}
function renderBanned() {
  const f = F2B; if (!f) return;
  const all = f.jails.flatMap(j => j.ips.map(ip => ({ip, jail: j.name})));
  const q = $('#f2bFilter').value.trim().toLowerCase();
  const rows = all.filter(b => !q || b.ip.includes(q) || b.jail.toLowerCase().includes(q))
    .sort((a, b) => a.ip.localeCompare(b.ip, undefined, {numeric: true}));
  const net = {}; for (const b of all) net[ipNet(b.ip)] = (net[ipNet(b.ip)] || 0) + 1;
  $('#f2bBannedHead').hidden = $('#f2bBannedCard').hidden = !f.installed;
  $('#f2bBannedCount').textContent = '(' + (q ? rows.length + ' of ' : '') + all.length + ')';
  $('#f2bBannedEmpty').hidden = rows.length > 0;
  const shown = rows.slice(0, 300);
  $('#f2bBannedMore').hidden = rows.length <= 300; $('#f2bBannedMore').textContent = 'Showing 300 of ' + rows.length + ' - use the filter.';
  $('#f2bBanned').replaceChildren(...shown.map(b => el('tr', {},
    el('td', {class: 'mono', textContent: b.ip}),
    el('td', {}, el('span', {class: 'tag', textContent: b.jail})),
    el('td', {class: 'small muted', textContent: ipNet(b.ip) + (net[ipNet(b.ip)] > 1 ? ' · ' + net[ipNet(b.ip)] + ' banned from it' : '')}),
    el('td', {class: 'num'}, el('button', {class: 'link', textContent: 'Unban', onclick: async () => { if (await ask('Unban ' + b.ip + '?', 'From jail ' + b.jail + '.', 'Unban')) f2bAct('unban', {jail: b.jail, ip: b.ip}); }})))));
}
$('#f2bFilter').addEventListener('input', renderBanned);
$('#f2bCopy').onclick = () => {
  const txt = F2B.jails.flatMap(j => j.ips.map(ip => ip + '\t' + j.name)).join('\n');
  navigator.clipboard.writeText(txt).then(() => { $('#f2bCopy').textContent = 'Copied'; setTimeout(() => $('#f2bCopy').textContent = 'Copy list', 2000); }, () => {});
};
async function f2bAct(what, body) {
  $('#f2bActErr').textContent = '';
  try { await api('POST', '/api/fail2ban/' + what, body || {}); } catch (e) { $('#f2bActErr').textContent = e.message; }
  loadSecurity();
}
$('#f2bManaged').onchange = e => { for (const x of $('#f2bFields').querySelectorAll('input,textarea,button')) x.disabled = !e.target.checked; };
$('#f2bAddMe').onclick = () => { const t = $('#f2bIgnore'), ip = $('#f2bMyIp').textContent;
  if (!t.value.split(/[\s,]+/).includes(ip)) t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + ip; };
$('#f2bSave').onclick = async () => {
  $('#f2bErr').textContent = '';
  if (!await ask('Apply fail2ban settings?', 'fail2ban is reloaded with the new jails and limits.', 'Apply')) return;
  const jails = {}; for (const c of document.querySelectorAll('#f2bJailToggles input')) jails[c.value] = c.checked;
  try {
    await api('PUT', '/api/fail2ban', {managed: $('#f2bManaged').checked, bantime: $('#f2bBantime').value, findtime: $('#f2bFindtime').value,
      maxretry: $('#f2bMaxretry').value, ignoreip: $('#f2bIgnore').value, jails});
    $('#f2bSaved').textContent = 'Applied'; setTimeout(() => $('#f2bSaved').textContent = '', 3000); document.activeElement.blur(); loadSecurity();
  } catch (e) { $('#f2bErr').textContent = e.message; }
};
$('#f2bInstall').onclick = async () => { if (await ask('Install fail2ban?', 'Runs: apt-get install fail2ban', 'Install')) f2bAct('install'); };
$('#f2bUnbanAll').onclick = async () => { if (await ask('Unban every banned IP?', 'In all jails.', 'Unban all', true)) f2bAct('unban-all'); };
$('#f2bBan').onclick = async () => { const ip = $('#f2bBanIp').value.trim(), jail = $('#f2bBanJail').value;
  if (await ask('Ban ' + (ip || 'this IP') + '?', 'In jail ' + jail + '. It can no longer reach the services that jail protects.', 'Ban', true)) f2bAct('ban', {jail, ip}); };

// ---- updates
const ago = t => { const m = Math.round((Date.now() / 1000 - t) / 60); return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : Math.round(m / 60) + ' h ago'; };
function renderUpdate(u) {
  $('#updStatus').textContent = 'Installed v' + u.current + (u.latest ? ' · latest v' + u.latest + ' (' + u.ref + ')' : '') +
    (u.checked ? ' · checked ' + ago(u.checked) : ' · not checked yet') + (u.latest && !u.available ? ' · up to date' : '');
  $('#updErr').textContent = u.error || '';
  $('#updRun').hidden = !u.available; $('#updRun').textContent = 'Update to v' + u.latest; $('#updRun').disabled = false;
  $('#updLink').href = u.url;
  $('#updChanges').replaceChildren(...(u.changes || []).map(c =>
    el('div', {}, el('b', {textContent: 'v' + c.title}), el('pre', {textContent: c.notes}))));
}
async function loadUpdate(fresh) {
  $('#updCheck').disabled = true;
  try { renderUpdate(await api(fresh ? 'POST' : 'GET', fresh ? '/api/update/check' : '/api/update', fresh ? {} : undefined)); }
  catch (e) { $('#updErr').textContent = e.message; }
  $('#updCheck').disabled = false;
}
async function waitForRestart(ver) {
  clearInterval(timer); timer = null;
  const until = Date.now() + 180000;
  while (Date.now() < until) {
    await new Promise(r => setTimeout(r, 3000));
    try {
      const r = await fetch('/api/state', {credentials: 'same-origin'});
      if (r.status === 401) return location.reload();  // restarted (sessions live in memory): sign in again
      if (r.ok && (await r.json()).version === ver) return location.reload();
    } catch (e) { /* restarting */ }
  }
  $('#updErr').textContent = 'The update did not finish within 3 minutes - on the host run: journalctl -u pve-gateway-update';
}
$('#updCheck').onclick = () => loadUpdate(true);
// nginx settings for the domains: each switch is applied right away (nginx -t first)
for (const [id, key, what] of [['#http2', 'nginx_http2', 'HTTP/2 for domains'], ['#srvTokens', 'nginx_server_tokens', 'the nginx version in responses'],
  ['#sessTickets', 'nginx_session_tickets', 'TLS session tickets']]) {
  $(id).onchange = async e => {
    $('#nginxErr').textContent = '';
    if (!await askToggle(e, what)) return;
    try { await api('PUT', '/api/settings', {[key]: e.target.checked}); flash('Saved and applied'); }
    catch (err) { e.target.checked = !e.target.checked; $('#nginxErr').textContent = err.message; }
  };
}
$('#autoUpd').onchange = async e => {
  if (!await askToggle(e, 'automatic updates')) return;
  try { await api('PUT', '/api/settings', {auto_update: e.target.checked}); }
  catch (err) { e.target.checked = !e.target.checked; $('#updErr').textContent = err.message; }
};
$('#updRun').onclick = async () => {
  const b = $('#updRun');
  if (!await ask(b.textContent + ' now?', 'pve-gateway restarts for a few seconds; port rules and domains keep working.', b.textContent)) return;
  b.disabled = true; $('#updErr').textContent = ''; $('#updStatus').textContent = 'Downloading…';
  try {
    const r = await api('POST', '/api/update', {});
    if (r.mock) { $('#updStatus').textContent = 'Mock mode: v' + r.version + ' was downloaded and checked; a real host would install it now.'; b.disabled = false; return; }
    $('#updStatus').textContent = 'Installing v' + r.version + '… the page reloads when pve-gateway is back (you will need to sign in again).';
    waitForRestart(r.version);
  } catch (e) { $('#updErr').textContent = e.message; b.disabled = false; }
};

// ---- settings
async function loadSettings() {
  loadUpdate(false);
  loadBackups();
  try {
    const d = await api('GET', '/api/settings');
    $('#uiAllow').value = d.ui_allow.join('\n'); $('#uiHosts').value = d.allowed_hosts.join('\n');
    $('#uiUsers').value = d.allowed_users.join('\n'); $('#usersRow').hidden = d.auth !== 'pve';
    $('#autoUpd').checked = d.auto_update; $('#http2').checked = d.nginx_http2;
    $('#srvTokens').checked = d.nginx_server_tokens; $('#sessTickets').checked = d.nginx_session_tickets;
    $('#http2Shared').hidden = !d.http2_shared;
    $('#http2Shared').textContent = 'With nginx ' + d.nginx_version + ' the setting is shared by every site on port 443: if another site still has "listen 443 ssl http2", HTTP/2 stays on.';
    $('#myIp').textContent = d.client_ip; $('#uiPort').textContent = location.port || (location.protocol === 'https:' ? 443 : 80);
    $('#ownHosts').textContent = 'Always allowed: any IP address, ' + d.own_hosts.join(', ') + '.';
    $('#setErr').textContent = '';
  } catch (e) { $('#setErr').textContent = e.message; }
}
$('#addMyIp').onclick = () => {
  const t = $('#uiAllow'), ip = $('#myIp').textContent;
  if (!t.value.split(/[\s,]+/).includes(ip)) t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + ip;
};
$('#saveSettings').onclick = async () => {
  $('#setErr').textContent = '';
  if (!await ask('Save web UI access settings?', 'Only the listed IPs / networks and host names can open this page afterwards.')) return;
  try {
    const body = {ui_allow: $('#uiAllow').value, allowed_hosts: $('#uiHosts').value};
    if (!$('#usersRow').hidden) body.allowed_users = $('#uiUsers').value;
    await api('PUT', '/api/settings', body);
    $('#setMsg').textContent = 'Saved'; setTimeout(() => $('#setMsg').textContent = '', 3000);
    loadSettings(); load().catch(() => {});
  } catch (e) { $('#setErr').textContent = e.message; }
};

function setView() {
  view = {'#debug': 'debug', '#domains': 'domains', '#settings': 'settings', '#monitor': 'monitor', '#security': 'security', '#vpn': 'vpn', '#network': 'network'}[location.hash] || 'rules';
  for (const a of document.querySelectorAll('.tabs a')) a.classList.toggle('on', a.dataset.view === view);
  for (const v of ['rules', 'domains', 'monitor', 'security', 'vpn', 'network', 'settings', 'debug']) $('#view-' + v).hidden = view !== v;
  if (view === 'vpn' && !$('#app').hidden) loadVpn();
  if (view === 'network' && !$('#app').hidden) loadNetwork();
  if (view === 'security' && !$('#app').hidden) { loadSecurity(); loadFirewall(); }
  if (view === 'monitor' && !$('#app').hidden) { loadMonitor(); fillScanTargets(); }
  if (view === 'settings' && !$('#app').hidden) loadSettings();
  if ($('#app').hidden) return;
  if (view === 'debug') loadDebug(); else load().catch(() => {});
}
window.addEventListener('hashchange', setView);

load().catch(() => {});
"""

# App logo / favicon: a gate (gateway) with three servers (guests) inside. Same file as docs/logo.svg.
LOGO_SVG = r"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#E57000"/><path d="M14 52V30a18 18 0 0 1 36 0v22" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round"/><g fill="#fff"><rect x="23" y="27" width="18" height="6.5" rx="2"/><rect x="23" y="36" width="18" height="6.5" rx="2"/><rect x="23" y="45" width="18" height="6.5" rx="2"/></g><g fill="#E57000"><circle cx="36.5" cy="30.25" r="1.4"/><circle cx="36.5" cy="39.25" r="1.4"/><circle cx="36.5" cy="48.25" r="1.4"/></g></svg>"""

STATIC = {
    "/": ("text/html", INDEX_HTML),
    "/app.css": ("text/css", APP_CSS),
    "/app.js": ("application/javascript", APP_JS),
    "/favicon.svg": ("image/svg+xml", LOGO_SVG),
    "/i18n.js": ("application/javascript; charset=utf-8", i18n_js()),
}


# --------------------------------------------------------------------------- main

def start_mock(here):
    global MOCK
    import importlib.util
    path = os.path.join(here, "dev", "mock.py")
    if not os.path.exists(path):
        sys.exit("--mock needs %s (it is only in the source tree, not installed on hosts)" % path)
    spec = importlib.util.spec_from_file_location("pve_gateway_mock", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    MOCK = mod.Mock(CONF_DIR, socket.gethostname().split(".")[0])


def main():
    global DRY_RUN, CONF_DIR, VERBOSE
    ap = argparse.ArgumentParser(
        description="pve-gateway: port forwarding and domains for Proxmox VE guests",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""commands:
  serve            run the web UI (default)
  status           rules, hit counters and hook status
  test [NAME...]   reachability test per rule or domain (id, name, host port or domain; default: all)
  debug            full diagnostic report (paste this when asking for help)
  show             print the generated iptables-restore payload
  apply            re-apply saved rules
  flush            remove all forwarding rules and chains (config is kept)
  passwd           set a local login instead of Proxmox accounts
  update [check]   check GitHub for a new version and install it ("check" = only check)
  monitors         run every health check once and show the results
  scan IP [PORTS]  TCP port scan from this host (PORTS: common | 22,80,8000-8100); own/private IPs only
  ui-allow [IP...]  limit the web UI to these IPs/networks ("any" = everyone); no args = show
  ui-host [NAME..] hostnames the UI may be opened by besides IPs ("none" = clear); no args = show
  domains          list domains, wildcard certificates and expiry
  cert NAME        request / renew a certificate now (domain, or *.zone for a wildcard)
  backup [FILE]    save a backup (config + secrets; --no-secrets, --certs) to FILE or the local backup dir
  backup list      list local backups (<config dir>/backups)
  restore NAME|FILE all|PART...
                   restore from a local backup or a file; PART: %s
                   (firewall only when named - it is applied without the keep-or-revert window)
  mock SCENARIO    (--mock only) break the simulated host: %s

local development (macOS etc.):
  ./pve-gateway.py --mock         simulated Proxmox host, http://127.0.0.1:8099, login admin / admin""" % (
            ", ".join(BACKUP_PARTS), "reset, unhook, ip-forward-off, forward-drop, pvefw-first, foreign-dnat, traffic"))
    ap.add_argument("cmd", nargs="?", default="serve",
                    choices=["serve", "status", "test", "debug", "show", "apply", "flush", "passwd", "mock",
                             "domains", "cert", "ui-allow", "ui-host", "update", "monitors", "scan", "backup", "restore"])
    ap.add_argument("rules", nargs="*", help=argparse.SUPPRESS)
    ap.add_argument("-v", "--verbose", action="store_true", help="log every iptables command and HTTP request")
    ap.add_argument("--version", action="version", version="pve-gateway " + VERSION)
    ap.add_argument("--dry-run", action="store_true", help="log iptables changes instead of running them")
    ap.add_argument("--mock", action="store_true", help="simulate a Proxmox host (for local development, uses dev/mock.py)")
    ap.add_argument("--config-dir", help="default: %s (with --mock: ./.dev)" % CONF_DIR)
    ap.add_argument("--port", type=int, help="override listen port")
    ap.add_argument("--no-secrets", action="store_true", help="backup: leave out DNS credentials, WireGuard keys, tokens")
    ap.add_argument("--certs", action="store_true", help="backup: include the Let's Encrypt certificates of the domains")
    a = ap.parse_args()
    DRY_RUN, VERBOSE = a.dry_run and not a.mock, a.verbose
    here = os.path.dirname(os.path.abspath(__file__))
    CONF_DIR = a.config_dir or (os.path.join(here, ".dev") if a.mock else CONF_DIR)

    if a.mock:
        start_mock(here)
    elif a.cmd == "mock":
        sys.exit("the 'mock' command needs --mock")
    elif not DRY_RUN and hasattr(os, "geteuid") and os.geteuid() != 0 and a.cmd != "show":
        sys.exit("must run as root (needs iptables); use --dry-run to preview or --mock to simulate")

    fresh = not os.path.exists(conf_file())
    cfg = load_config()
    if MOCK and fresh:
        for r in MOCK.sample_rules():
            cfg["rules"].append(validate_rule(r, cfg["rules"], cfg))
        for w in MOCK.sample_wildcards():
            wc = validate_wildcard(w, cfg["wildcards"])
            write_creds(wc, build_creds(wc, w["credentials"]))
            cfg["wildcards"].append(wc)
        for d in MOCK.sample_domains():
            cfg["domains"].append(validate_domain(d, cfg["domains"], cfg))
        for m in MOCK.sample_monitors():
            cfg["monitors"].append(validate_monitor(m, cfg["monitors"]))
        t = validate_wg_tunnel(wg_defaults(cfg), [], cfg)
        priv, t["public_key"] = wg_genkey()
        wg_secret(t["id"] + ".key", priv)
        for name, kind, extra in (("laptop", "device", {}), ("phone", "device", {}),
                                  ("office router", "site", {"public_key": wg_genkey()[1], "allowed_ips": "192.168.77.0/24",
                                                             "endpoint": "office.example.com:51820"})):
            peer = validate_wg_peer(dict(name=name, kind=kind, **extra), t)
            if kind == "device":
                pk, peer["public_key"] = wg_genkey()
                wg_secret(peer["id"] + ".key", pk)
            t["peers"].append(peer)
        cfg["wireguard"]["tunnels"].append(t)
        cfg["acme_email"] = "admin@example.com"
    if a.port:
        cfg["port"] = a.port
    if MOCK:
        cfg["listen"] = "127.0.0.1"
        if not cfg.get("pass_hash"):
            cfg["local_user"], cfg["pass_hash"] = "admin", hash_password("admin")
        if fresh or not os.path.exists(conf_file()):
            save_config(cfg)
    STATE["cfg"] = cfg

    if a.cmd == "show":
        sys.stdout.write(build_ruleset(cfg))
    elif a.cmd == "apply":
        sys.exit(1 if apply_rules() or apply_nginx() else 0)
    elif a.cmd == "monitors":
        if not cfg["monitors"]:
            print("no health checks (add them in the web UI: Monitor tab)")
        for m in cfg["monitors"]:
            ok, ms, detail, days = run_monitor(m)
            print("%-5s %-28s %-5s %-40s %6.0f ms  %s%s" % ("UP" if ok else "DOWN", (m["name"] or "-")[:28], m["type"],
                  m["target"][:40], ms, detail, "  cert %d days" % days if days is not None else ""))
    elif a.cmd == "scan":
        if not a.rules:
            sys.exit("usage: scan IP [common | 22,80,8000-8100]")
        try:
            sc = start_scan(a.rules[0], parse_port_list(a.rules[1] if len(a.rules) > 1 else "common"))
        except ApiError as e:
            sys.exit(str(e))
        while sc["state"] == "running":
            time.sleep(0.3)
        print("%s: %d open of %d scanned" % (sc["target"], len(sc["open"]), sc["total"]))
        for o in sc["open"]:
            print("  %5d/tcp  %-24s %s" % (o["port"], o["service"], o["risk"]))
    elif a.cmd == "backup":
        if a.rules[:1] == ["list"]:
            for b in list_backups():
                print("%-52s %7.1f KB  v%-7s %s%s" % (b["name"], b["size"] / 1024.0, b.get("version") or "?",
                      "secrets" if b.get("secrets") else "no secrets", ", %d cert(s)" % b["certs"] if b.get("certs") else ""))
            print("(in %s)" % backup_dir())
            return
        data, man = make_backup(cfg, secrets=not a.no_secrets, certs=a.certs)
        if a.rules:
            fd = os.open(a.rules[0], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            out = a.rules[0]
        else:
            out = os.path.join(backup_dir(), store_backup(data, "manual"))
        print("backup written: %s (%d bytes%s%s)" % (out, len(data), "" if man["secrets"] else ", without secrets",
                                                    ", certificates: " + ", ".join(man["certs"]) if man["certs"] else ""))
        if man["secrets"]:
            print("it contains secrets (DNS API credentials, WireGuard private keys) - keep it private")
    elif a.cmd == "restore":
        if len(a.rules) < 2:
            sys.exit("usage: pve-gateway restore NAME|FILE all|PART... (parts: %s)" % ", ".join(BACKUP_PARTS))
        src, parts = a.rules[0], a.rules[1:]
        if parts == ["all"]:
            parts = [p for p in BACKUP_PARTS if p != "firewall"]
        bad = [p for p in parts if p not in BACKUP_PARTS]
        if bad:
            sys.exit("unknown part %s (parts: %s)" % (", ".join(bad), ", ".join(BACKUP_PARTS)))
        try:
            if not BACKUP_NAME_RE.match(os.path.basename(src)) or not os.path.isfile(os.path.join(backup_dir(), os.path.basename(src))):
                with open(src, "rb") as f:
                    data = f.read()
                read_backup(data)
                src = store_backup(data, "upload")
            res = restore_backup(os.path.basename(src), parts, "cli", fw_window=False)
        except (ApiError, OSError) as e:
            sys.exit("restore failed: %s" % e)
        print("restored: %s (undo: pve-gateway restore %s all)" % (", ".join(parts), res["safety"]))
        for w in res["warnings"]:
            print("note: " + w)
        if not MOCK and not DRY_RUN and run(["systemctl", "try-restart", "pve-gateway"], check_only=True)[0] == 0:
            print("pve-gateway restarted")
    elif a.cmd == "update":
        info = check_update()
        if info["error"]:
            sys.exit(info["error"])
        print("installed %s, latest %s (%s)" % (info["current"], info["latest"], info["ref"]))
        for c in info["changes"]:
            print("\n## " + c["title"] + "\n" + c["notes"])
        if not info["available"]:
            print("up to date")
        elif a.rules[:1] != ["check"]:
            try:
                r = run_update()
            except ApiError as e:
                sys.exit(str(e))
            print("mock: %s downloaded and checked, nothing installed" % r["version"] if r.get("mock") else
                  "updating to %s - follow it with: journalctl -fu pve-gateway-update" % r["version"])
    elif a.cmd in ("ui-allow", "ui-host"):
        key = "ui_allow" if a.cmd == "ui-allow" else "allowed_hosts"
        if a.rules:
            clear = [x.lower() for x in a.rules] in (["any"], ["all"], ["none"])
            try:
                cfg[key] = [] if clear else (parse_networks if key == "ui_allow" else parse_hostnames)(a.rules)
            except ApiError as e:
                sys.exit(str(e))
            save_config(cfg)
            if not MOCK and not DRY_RUN and run(["systemctl", "try-restart", "pve-gateway"], check_only=True)[0] == 0:
                print("saved; pve-gateway restarted")
            else:
                print("saved; restart to apply: systemctl restart pve-gateway")
        if key == "ui_allow":
            print("web UI allowed from: " + (", ".join(cfg[key]) + " (and localhost)" if cfg[key] else "anyone"))
        else:
            print("allowed hostnames: " + ", ".join(sorted(own_hostnames()) + cfg[key]) + " (and any IP address)")
    elif a.cmd == "domains":
        if not cfg["domains"]:
            print("no domains (add them in the web UI)")
        fmt = "%-9s %-3s %-40s %-28s %s"
        if cfg["domains"]:
            print(fmt % ("ID", "ON", "DOMAIN", "UPSTREAM", "TLS"))
        for d in cfg["domains"]:
            tls = "http only"
            name = domain_cert(cfg, d)[0]
            if d["tls"] != "none":
                ci = cert_info(cfg, name)
                kind = "wildcard" if d["tls"] == "wildcard" else "LE"
                tls = ("%s: expires in %s days" % (kind, ci.get("days", "?")) if ci["exists"]
                       else "%s: no certificate yet" % kind if name else "wildcard: none covers it")
            print(fmt % (d["id"], "yes" if d["enabled"] else "no", " ".join(_names(d)),
                         "%s://%s:%d" % ("https" if d["upstream_https"] else "http", d["ip"], d["port"]), tls)
                  + ("   [%s]" % d["group"] if d["group"] != DEFAULT_GROUP else ""))
        if cfg["wildcards"]:
            print("\nWILDCARD CERTIFICATES")
            for w in cfg["wildcards"]:
                ci = cert_info(cfg, wc_cert_name(w))
                print("  %-9s %-3s *.%-30s %-14s %s" % (w["id"], "yes" if w["enabled"] else "no", w["zone"], w["provider"],
                      "expires in %s days" % ci.get("days", "?") if ci["exists"] else "not issued"))
    elif a.cmd == "cert":
        q = a.rules[0].lower() if a.rules else ""
        w = next((x for x in cfg["wildcards"] if q in (x["id"], x["zone"], "*." + x["zone"], wc_cert_name(x))), None)
        d = next((x for x in cfg["domains"] if q in (x["id"], x["domain"])), None)
        if w:
            key = w["id"]
            issue_wildcard(key)
        elif d:
            if d.get("locked"):
                sys.exit("domain %s is locked - unlock it first (automatic renewals still run)" % d["domain"])
            key = domain_cert(cfg, d)[1] or d["id"]
            issue_cert(d["id"], force=True)
        else:
            sys.exit("usage: cert DOMAIN|*.ZONE (one of: %s)" % ", ".join(
                [x["domain"] for x in cfg["domains"] if x["tls"] == "letsencrypt"] + ["*." + x["zone"] for x in cfg["wildcards"]]))
        time.sleep(0.1)
        while CERT_JOBS.get(key, {}).get("state") == "pending":
            time.sleep(0.5)
        job = CERT_JOBS.get(key) or {"state": "error", "msg": "disabled, HTTP only, or no wildcard covers it"}
        print("%s: %s" % (job["state"], job["msg"]))
        sys.exit(0 if job["state"] == "ok" else 1)
    elif a.cmd == "status":
        cnt = counters()
        print("hooks: %s   ip_forward: %s   rules: %d (%d enabled)%s" % (
            "active" if DRY_RUN or hooks_active() else "MISSING (run: pve-gateway apply)",
            "on" if ip_forward_on() else "OFF", len(cfg["rules"]), sum(r["enabled"] for r in cfg["rules"]),
            "   [dry-run]" if DRY_RUN else "   [mock]" if MOCK else ""))
        if cfg["rules"]:
            fmt = "%-9s %-3s %-6s %-12s %-31s %-18s %-8s %s"
            print("\n" + fmt % ("ID", "ON", "PROTO", "HOST PORT", "DESTINATION", "SOURCE", "IFACE", "HITS"))
            for r in cfg["rules"]:
                c = cnt.get(r["id"])
                print(fmt % (r["id"], "yes" if r["enabled"] else "no", r["proto"], r["ext_port"],
                             "%s:%s%s" % (r["ip"], r["int_port"] or r["ext_port"],
                                          {"all": " (masq)", "private": " (masq private)", "proxy": " (PROXY)"}.get(rule_client_ip(r), "")),
                             r["source"] or "any", r["iface"] or "any",
                             "%d pkts / %d B" % tuple(c) if c else "-") + ("   " + r["name"] if r["name"] else "")
                      + ("   [%s]" % r["group"] if r["group"] != DEFAULT_GROUP else ""))
    elif a.cmd == "test":
        sel = [r for r in cfg["rules"] if (r["id"] in a.rules or r["name"] in a.rules or r["ext_port"] in a.rules)
               or (not a.rules and r["enabled"])]
        dsel = [d for d in cfg["domains"] if (d["id"] in a.rules or set(_names(d)) & set(a.rules))
                or (not a.rules and d["enabled"])]
        if not sel and not dsel:
            sys.exit("nothing matched" + (" (give a rule id, name, host port or domain)" if a.rules else ""))
        failed = False
        for d in dsel:
            steps = test_domain(d)
            failed |= any(s["status"] == "fail" for s in steps)
            print("== %s -> %s:%d ==" % (" ".join(_names(d)), d["ip"], d["port"]))
            print(fmt_steps(steps) + "\n")
        for r in sel:
            steps = test_rule(r)
            failed |= any(s["status"] == "fail" for s in steps)
            print("== %s  %s/%s -> %s:%s ==" % (r["name"] or r["id"], r["proto"], r["ext_port"], r["ip"], r["int_port"] or r["ext_port"]))
            print(fmt_steps(steps) + "\n")
        sys.exit(1 if failed else 0)
    elif a.cmd == "debug":
        sys.stdout.write(report_text(diagnostics()))
    elif a.cmd == "mock":
        if not a.rules:
            sys.exit("usage: --mock mock SCENARIO\n" + "\n".join("  %-15s %s" % kv for kv in MOCK.scenarios().items()))
        try:
            print(MOCK.scenario(a.rules[0]))
        except ValueError as e:
            sys.exit(str(e))
    elif a.cmd == "flush":
        flush_rules()
        print("forwarding rules removed (config kept in %s)" % conf_file())
    elif a.cmd == "passwd":
        user = input("Local username [%s]: " % cfg.get("local_user", "admin")).strip() or cfg.get("local_user", "admin")
        pw = getpass.getpass("New password (empty = switch back to Proxmox login): ")
        if pw and pw != getpass.getpass("Repeat: "):
            sys.exit("passwords do not match")
        cfg["local_user"], cfg["pass_hash"] = user, hash_password(pw) if pw else ""
        save_config(cfg)
        print("saved; restart the service: systemctl restart pve-gateway")
    else:
        serve(cfg)


if __name__ == "__main__":
    main()
