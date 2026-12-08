#!/usr/bin/env python3
"""Regression test: dnsmasq reads pve-gateway's hosts files AFTER dropping root (1.22.1 bug: "cannot read
.../dhcp/<bridge>.hosts: Permission denied", "failed to load names from .../dns-server/hosts").

Runs the real dnsmasq with the config pve-gateway generates, on a throwaway dummy interface, and checks that:
  - the dnsmasq process really runs as the unprivileged service user (not root),
  - it loads the DHCP reservations and the DNS names at start and again after SIGHUP,
  - pve-gateway's own check (dnsmasq_read_error, runuser as that user) agrees,
  - the old layout (files in a 0700 directory) still fails - so this test can see the bug at all.

Needs a Linux test host (a test PVE or a Debian VM/container), root, dnsmasq and util-linux (runuser). Never run it on
production: it creates and deletes the interface pvegwt0 (10.254.254.1/24) and runs dnsmasq on it (DNS on port 5353).

    python3 dev/test_dnsmasq_privdrop.py
"""
import importlib.util
import os
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
IFACE, IP = "pvegwt0", "10.254.254.1"
FAILED = []


def check(ok, what):
    print("%s %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        FAILED.append(what)


def load_gateway():
    spec = importlib.util.spec_from_file_location("pvegw", os.path.join(HERE, "..", "pve-gateway.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def proc_uid(pid):
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith("Uid:"):
                return int(line.split()[1])  # real uid
    return None


def run_dnsmasq(conf, wait=2.0):
    """Start dnsmasq in the foreground (-k), return (process, its log so far)."""
    log = tempfile.NamedTemporaryFile(prefix="pvegwt-log-", delete=False)
    p = subprocess.Popen(["dnsmasq", "-k", "-C", conf, "--log-facility=-"], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(wait)
    return p, log.name


def read_log(path):
    with open(path) as f:
        return f.read()


def stop(p, logpath):
    p.terminate()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    os.remove(logpath)


def scenario(gw, base, legacy):
    """Write the files like pve-gateway does (or like 1.22.1 did: legacy=True) and run both instances."""
    gw.DNSMASQ_DIR = os.path.join(base, "etc-pvegw-dnsmasq")
    gw.CONF_DIR = os.path.join(base, "etc-pve-gateway")
    os.makedirs(gw.CONF_DIR, mode=0o700)
    os.chmod(gw.CONF_DIR, 0o700)
    if legacy:  # 1.22.1: everything inside the 0700 config dir
        gw.DNSMASQ_DIR = gw.CONF_DIR
        for sub in ("dhcp", "dns"):
            os.makedirs(os.path.join(gw.CONF_DIR, sub), mode=0o700)
    else:
        gw.dnsmasq_dir("dhcp")
        gw.dnsmasq_dir("dns")
    gw.DHCP_LEASE_DIR = os.path.join(base, "leases")
    os.makedirs(gw.DHCP_LEASE_DIR, exist_ok=True)

    n = {"id": "t1", "bridge": IFACE, "enabled": True, "subnet": "10.254.254.0/24", "start": "10.254.254.100",
         "end": "10.254.254.150", "netmask": "255.255.255.0", "gateway": IP, "dns": [IP], "lease_time": "1h",
         "domain": "", "known_only": False, "exclusions": [], "allow_wan": False,
         "reservations": [{"id": "r1", "mac": "bc:24:11:aa:bb:cc", "ip": "10.254.254.20", "hostname": "web", "name": ""}]}
    dhcp_hosts, dhcp_conf = gw.dhcp_hosts_path(IFACE), gw.dhcp_conf_path(IFACE)
    gw.atomic_write(dhcp_hosts, gw.build_hosts(n), 0o644)
    gw.atomic_write(dhcp_conf, gw.build_dnsmasq(n).replace("pid-file=/run/pvegw-dhcp-", "pid-file=/run/pvegwt-dhcp-"), 0o644)

    cfg = {"dns": dict(gw.DEFAULTS["dns"], enabled=True, bridges=[IFACE], upstream=["127.0.0.1#5399"],
                       hosts=[{"name": "nas", "ip": "10.254.254.5"}]), "dhcp": {"networks": [n]}}
    gw.dns_listen = lambda c, dns=None: [(IFACE, IP)]
    dns_hosts, dns_conf = gw.dns_hosts_path(), gw.dns_conf_path()
    gw.atomic_write(dns_hosts, gw.dns_hosts_text(cfg), 0o644)
    gw.atomic_write(dns_conf, gw.build_dns(cfg).replace("/run/pvegw-dns.pid", "/run/pvegwt-dns.pid") + "port=5353\n", 0o644)

    tag = "old layout (0700 dir)" if legacy else "new layout"
    user = gw.dnsmasq_user()
    uid = pwd.getpwnam(user).pw_uid
    for name, conf, hosts, ok_text, bad_text in (
            ("DHCP", dhcp_conf, dhcp_hosts, "read %s" % dhcp_hosts, "cannot read %s" % dhcp_hosts),
            ("DNS", dns_conf, dns_hosts, "read %s" % dns_hosts, "failed to load names from %s" % dns_hosts)):
        p, lp = run_dnsmasq(conf)
        try:
            alive = p.poll() is None
            check(alive, "%s, %s: dnsmasq is running" % (tag, name))
            if not alive:
                print(read_log(lp))
                continue
            check(proc_uid(p.pid) == uid, "%s, %s: dnsmasq dropped root and runs as %s (uid %d)" % (tag, name, user, uid))
            out = read_log(lp)
            if legacy:
                check(bad_text in out and "Permission denied" in out,
                      "%s, %s: the test sees the 1.22.1 bug (Permission denied)" % (tag, name))
                check(gw.dnsmasq_read_error(hosts) is not None, "%s, %s: dnsmasq_read_error reports it" % (tag, name))
                continue
            check(ok_text in out and bad_text not in out, "%s, %s: loaded at start" % (tag, name))
            p.send_signal(signal.SIGHUP)
            time.sleep(1.5)
            out = read_log(lp)
            check(out.count(ok_text) >= 2 and bad_text not in out, "%s, %s: loaded again after SIGHUP" % (tag, name))
            check(gw.dnsmasq_read_error(hosts) is None, "%s, %s: dnsmasq_read_error (runuser) agrees" % (tag, name))
            if FAILED:
                print(out)
        finally:
            stop(p, lp)


def main():
    if os.geteuid() != 0 or not sys.platform.startswith("linux"):
        sys.exit("run as root on a Linux test host (see the docstring)")
    for tool in ("dnsmasq", "runuser", "ip"):
        if not shutil.which(tool):
            sys.exit("%s is missing" % tool)
    gw = load_gateway()
    subprocess.run(["ip", "link", "del", IFACE], stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "link", "add", IFACE, "type", "dummy"], check=True)
    subprocess.run(["ip", "addr", "add", IP + "/24", "dev", IFACE], check=True)
    subprocess.run(["ip", "link", "set", IFACE, "up"], check=True)
    base = tempfile.mkdtemp(prefix="pvegwt-")
    os.chmod(base, 0o755)  # like /etc
    try:
        scenario(gw, os.path.join(base, "new"), legacy=False)
        scenario(gw, os.path.join(base, "old"), legacy=True)
    finally:
        subprocess.run(["ip", "link", "del", IFACE])
        shutil.rmtree(base, ignore_errors=True)
    print("\n%s" % ("all passed" if not FAILED else "%d failed" % len(FAILED)))
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
