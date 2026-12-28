#!/usr/bin/env python3
"""Investigatarr: security scanner for Unraid.

Reads the host filesystem (mounted read-only at HOST_ROOT) and scores the
server's security posture. Needs no Docker socket: container settings are
read straight from /var/lib/docker on the host.
"""
import glob
import csv
import hashlib
import hmac
import html
import json
import os
import re
import shutil
import sys
import threading
import time
import traceback
from datetime import datetime, timezone

HOST = os.environ.get("HOST_ROOT", "/host")
BOOT = os.environ.get("BOOT_ROOT", os.path.join(HOST, "boot"))
OUT = os.environ.get("OUTPUT_DIR", "/output")
RW_ROOT = os.environ.get("RW_ROOT", "/rw/mnt/user")
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
DOCKER_HOST = os.environ.get("DOCKER_HOST", "")  # tcp://127.0.0.1:2375 to go through a socket proxy
WEBUI_TOKEN = os.environ.get("WEBUI_TOKEN", "")  # optional password for the report page
WEBUI_BIND = os.environ.get("WEBUI_BIND", "") or "0.0.0.0"
WEBUI_HOSTS = os.environ.get("WEBUI_HOSTS", "")  # extra host names the page may be opened by
RESCAN_COOLDOWN = 30  # seconds between rescans started from the page
RECYCLE_DIR = ".investigatarr-recycle"
RECYCLE_DAYS = int(os.environ.get("RECYCLE_DAYS", "30") or 30)

PENALTY = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

findings = []
secrets = {}  # password value -> ["container:VAR", ...], filled by check_docker
containers_seen = []  # {"name", "running", "finished", "binds"}, filled by check_docker
cleanup = []  # clutter found by check_cleanup; listed in the report, never scored
cleanup_paths = {}  # cleanup key -> host paths it covers (kept out of the report)
lock = threading.RLock()
last_scan = {}


def add(check_id, severity, title, detail, fix):
    # key identifies a finding across scans so it can be dismissed. Two findings
    # with the same title (e.g. two qBittorrent installs) get the detail added,
    # so dismissing one never hides the other.
    key = "%s|%s" % (check_id, title)
    if any(f["key"] == key for f in findings):
        key = "%s|%s||%s" % (check_id, title, detail)
    findings.append({"id": check_id, "key": key, "severity": severity,
                     "title": title, "detail": detail, "fix": fix})


def hp(*parts):
    return os.path.join(HOST, *[p.lstrip("/") for p in parts])


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def read_cfg(path):
    """Parse Unraid's KEY="value" style config files."""
    text = read(path)
    if text is None:
        return None
    cfg = {}
    for line in text.splitlines():
        m = re.match(r'\s*([A-Za-z0-9_]+)\s*=\s*"?(.*?)"?\s*$', line)
        if m:
            cfg[m.group(1)] = m.group(2)
    return cfg


# ---------------------------------------------------------------- checks

# Latest patch on each Unraid release line that still gets fixes. Update this
# when Unraid ships a release (https://unraid.net/blog/releases).
UNRAID_RELEASES_CHECKED = "2026-12-28"
UNRAID_LATEST = {(7, 4): (7, 4, 1), (7, 3): (7, 3, 6), (7, 2): (7, 2, 9)}


def check_version():
    text = read(hp("etc/unraid-version"))
    if not text:
        add("os.version", "info", "Unraid version unknown",
            "Could not read /etc/unraid-version. Is the host root mounted at %s?" % HOST,
            "Mount the host root read-only at /host.")
        return None
    m = re.search(r'version="?([0-9][^"\s]*)', text)
    ver = m.group(1) if m else text.strip()
    nums = [int(x) for x in re.findall(r"\d+", ver)[:3]] + [0, 0, 0]
    major, minor, patch = nums[0], nums[1], nums[2]
    line = (major, minor)
    newest_line = max(UNRAID_LATEST)
    newest = "%d.%d.%d" % UNRAID_LATEST[newest_line]
    oldest_line = min(UNRAID_LATEST)
    upgrade = "Update via Tools > Update OS to %s (latest as of %s)." % (newest, UNRAID_RELEASES_CHECKED)
    if major < 7:
        add("os.version", "high", "Unraid %s is out of support" % ver,
            "Unraid 6.x no longer receives security fixes; 6.12 has had no release since 2024.",
            upgrade)
    elif line < oldest_line:
        add("os.version", "medium", "Unraid %s is an unsupported release line" % ver,
            "Only %s receive security fixes." % ", ".join(
                "%d.%d" % l for l in sorted(UNRAID_LATEST, reverse=True)),
            upgrade)
    elif line in UNRAID_LATEST and (major, minor, patch) < UNRAID_LATEST[line]:
        latest = "%d.%d.%d" % UNRAID_LATEST[line]
        add("os.version", "medium", "Unraid %s is missing security updates" % ver,
            "%s is the latest release on the %d.%d line and fixes known CVEs." % (latest, major, minor),
            "Update via Tools > Update OS to %s or later." % latest)
    elif line == oldest_line and line < newest_line:
        add("os.version", "low", "Unraid %s is on the oldest supported release line" % ver,
            "%d.%d only gets targeted fixes. %s has the newest kernel and package fixes." % (major, minor, newest),
            upgrade)
    return ver


def check_root_password():
    # Only root logs in with a shadow password. Service accounts such as
    # 'named' ship with an empty field but no usable login, so they are skipped.
    shadow = read(hp("etc/shadow"))
    if shadow is None:
        return
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) < 2:
            continue
        user, pw = parts[0], parts[1]
        if user == "root" and pw == "":
            add("auth.empty_password", "critical", "Root has no password",
                "Anyone reaching SSH or the web UI can log in as root.",
                "Set a strong root password under Users.")
        elif user == "root" and pw.startswith("$1$"):
            add("auth.weak_hash", "medium", "Root password uses MD5 hashing",
                "MD5-crypt hashes are fast to brute force if the flash drive leaks.",
                "Change the root password so it is re-hashed with SHA-512.")
    # Share users log in through Samba, so their password lives in smbpasswd.
    # The account flags field contains 'N' when the user has no password.
    for line in (read(os.path.join(BOOT, "config/smbpasswd")) or "").splitlines():
        parts = line.split(":")
        if len(parts) > 4 and "N" in parts[4].strip("[]"):
            add("auth.empty_password", "high", "User '%s' has no share password" % parts[0],
                "Anyone on the network can open this user's shares as them.",
                "Set a password for %s under Users." % parts[0])


def check_management_access():
    ident = read_cfg(os.path.join(BOOT, "config/ident.cfg")) or {}
    if ident.get("USE_TELNET", "no") == "yes":
        add("mgmt.telnet", "critical", "Telnet is enabled",
            "Telnet sends the root password in clear text.",
            "Settings > Management Access > Use TELNET: No.")
    ssl = ident.get("USE_SSL", "")
    if ssl in ("no", ""):
        add("mgmt.http", "medium", "Web UI is served over plain HTTP",
            "Logins to the web UI can be sniffed on the network.",
            "Settings > Management Access > Use SSL/TLS: Strict or Yes.")
    if ident.get("USE_UPNP", "no") == "yes":
        add("mgmt.upnp", "medium", "UPnP is enabled",
            "Containers and services can open ports on your router without asking.",
            "Settings > Management Access > Use UPnP: No, and forward ports by hand.")
    if ident.get("USE_SSH", "no") == "yes":
        sshd = read(hp("etc/ssh/sshd_config")) or ""

        def opt(name, default):
            m = re.findall(r"^\s*%s\s+(\S+)" % name, sshd, re.M | re.I)
            return m[0].lower() if m else default

        if opt("PasswordAuthentication", "yes") == "yes":
            add("ssh.password", "medium", "SSH accepts password logins",
                "Password logins over SSH can be brute forced.",
                "Add a key under Users > root > SSH authorized keys and set "
                "PasswordAuthentication no.")
        if ident.get("PORTSSH", "22") == "22" and ident.get("USE_UPNP") == "yes":
            add("ssh.upnp", "high", "SSH on port 22 with UPnP enabled",
                "SSH may be exposed to the internet by a UPnP rule.",
                "Disable UPnP or move SSH off the default port.")
    if ident.get("USE_FTP", "no") == "yes" or os.path.exists(os.path.join(BOOT, "config/vsftpd.user_list")):
        add("mgmt.ftp", "high", "FTP server is enabled",
            "FTP sends credentials and data in clear text.",
            "Settings > FTP Server: disable it, and use SFTP or SMB instead.")


def check_shares():
    smb = read_cfg(os.path.join(BOOT, "config/share.cfg")) or {}
    for path in sorted(glob.glob(os.path.join(BOOT, "config/shares/*.cfg"))):
        name = os.path.splitext(os.path.basename(path))[0]
        cfg = read_cfg(path) or {}
        if cfg.get("shareExport", "-") in ("e", "eh") or cfg.get("shareExport") == "yes":
            sec = cfg.get("shareSecurity", "public")
            if sec == "public":
                sev = "high" if name in ("appdata", "system", "domains", "isos") else "medium"
                add("smb.public", sev, "SMB share '%s' is public" % name,
                    "Anyone on the network can read and write this share without a password.",
                    "Shares > %s > SMB Security: Private or Secure." % name)
            elif sec == "secure":
                add("smb.secure", "low", "SMB share '%s' is readable by guests" % name,
                    "'Secure' lets anyone read the share; only listed users can write.",
                    "Set SMB Security to Private if the data is not meant for everyone.")
        nfs = cfg.get("shareExportNFS", "-")
        if nfs == "e" and cfg.get("shareSecurityNFS", "public") == "public":
            add("nfs.public", "high", "NFS share '%s' is public" % name,
                "NFS has no passwords; any host on the network can mount it.",
                "Set NFS Security to Private with an allowed-hosts rule, or disable NFS export.")
    smbconf = read(hp("etc/samba/smb.conf")) or ""
    if re.search(r"server min protocol\s*=\s*(NT1|LANMAN|CORE)", smbconf, re.I) or \
            smb.get("enableNetbios") == "yes":
        add("smb.v1", "medium", "SMBv1 / NetBIOS is enabled",
            "SMBv1 is the protocol abused by WannaCry and similar worms.",
            "Settings > SMB > Enable NetBIOS: No.")


def check_docker():
    base = hp("var/lib/docker/containers")
    dirs = glob.glob(os.path.join(base, "*"))
    if not dirs:
        add("docker.unreadable", "info", "No Docker containers found",
            "Either Docker is stopped or /var/lib/docker is not visible inside /host.",
            "Mount the host root with propagation rslave: -v /:/host:ro,rslave.")
        return 0
    count = 0
    for d in dirs:
        try:
            cfg = json.loads(read(os.path.join(d, "config.v2.json")) or "{}")
            hc = json.loads(read(os.path.join(d, "hostconfig.json")) or "{}")
        except ValueError:
            continue
        if not cfg:
            continue
        count += 1
        name = cfg.get("Name", d[-12:]).lstrip("/")
        containers_seen.append({"name": name, "running": cfg.get("State", {}).get("Running", False),
                                "finished": cfg.get("State", {}).get("FinishedAt", ""),
                                "binds": [b.split(":")[0] for b in hc.get("Binds") or []]})
        if "investigatarr" in name.lower():
            continue
        running = cfg.get("State", {}).get("Running", False)
        tag = "" if running else " (stopped)"
        if hc.get("Privileged"):
            add("docker.privileged", "high", "Container '%s' runs privileged%s" % (name, tag),
                "A privileged container can take over the whole host.",
                "Edit the container and turn Privileged off unless it truly needs it.")
        caps = set(hc.get("CapAdd") or [])
        risky = caps & {"SYS_ADMIN", "NET_ADMIN", "SYS_MODULE", "SYS_PTRACE", "ALL"}
        if risky and not hc.get("Privileged"):
            add("docker.caps", "medium", "Container '%s' adds %s%s" % (name, ", ".join(sorted(risky)), tag),
                "These capabilities grant near-root control of the host.",
                "Remove the --cap-add flags from Extra Parameters if not needed.")
        for bind in hc.get("Binds") or []:
            src = bind.split(":")[0]
            ro = bind.endswith(":ro") or ":ro," in bind
            image = (cfg.get("Config", {}).get("Image") or "").lower()
            if src in ("/var/run/docker.sock", "/run/docker.sock") and "socket-proxy" in image:
                add("docker.socket_proxy", "low", "Container '%s' is a Docker socket proxy%s" % (name, tag),
                    "A socket proxy is the safer way to share Docker, but it still holds the socket.",
                    "Allow only the API sections your apps need, and don't publish its port to the LAN.")
            elif src in ("/var/run/docker.sock", "/run/docker.sock"):
                add("docker.socket", "high", "Container '%s' has the Docker socket%s" % (name, tag),
                    "Docker socket access is equivalent to root on the host, even read-only.",
                    "Remove the mount, or put a socket proxy in front of it.")
            elif src in ("/", "/boot", "/etc", "/root") and not ro:
                add("docker.hostmount", "high", "Container '%s' mounts %s read-write%s" % (name, src, tag),
                    "The container can change host system files.",
                    "Mount it read-only or narrow the path.")
        if hc.get("NetworkMode") == "host":
            add("docker.hostnet", "low", "Container '%s' uses host networking%s" % (name, tag),
                "It shares the host's network stack and can bind any port.",
                "Use bridge or a custom network unless host mode is required.")
        user = cfg.get("Config", {}).get("User", "")
        env = cfg.get("Config", {}).get("Env") or []
        if running and user in ("", "0", "root") and not any(e.startswith(("PUID=", "PGID=")) for e in env):
            add("docker.root", "low", "Container '%s' runs as root" % name,
                "A compromise of this app gives root inside the container.",
                "Use an image that supports PUID/PGID (e.g. 99/100) or set --user.")
        for env_line in env:
            k, _, v = env_line.partition("=")
            if re.search(r"(PASS|SECRET|TOKEN|API_?KEY)", k, re.I) and len(v) >= 4:
                secrets.setdefault(v, []).append("%s:%s" % (name, k))
            if re.search(r"(PASS|SECRET|TOKEN|API_?KEY)", k, re.I) and v and v.lower() in (
                    "password", "changeme", "admin", "123456", "secret", "default"):
                add("docker.default_secret", "high", "Container '%s' uses a default %s" % (name, k),
                    "The value looks like a default credential.",
                    "Set a unique strong value.")
    return count


_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b64(data, groups, tail):
    out = []
    for a, b, c in groups:
        v = (data[a] << 16) | (data[b] << 8) | data[c]
        out.extend(_B64[(v >> s) & 63] for s in (0, 6, 12, 18))
    v = 0
    for i in tail:
        v = (v << 8) | data[i]
    n = (len(tail) * 8 + 5) // 6
    out.extend(_B64[(v >> (6 * k)) & 63] for k in range(n))
    return "".join(out)


def _md5_crypt(pw, salt):
    salt = salt[:8]
    alt = hashlib.md5(pw + salt + pw).digest()
    ctx = hashlib.md5(pw + b"$1$" + salt)
    for i in range(len(pw), 0, -16):
        ctx.update(alt[:min(16, i)])
    i = len(pw)
    while i:
        ctx.update(b"\0" if i & 1 else pw[:1])
        i >>= 1
    fin = ctx.digest()
    for i in range(1000):
        c = hashlib.md5()
        c.update(pw if i & 1 else fin)
        if i % 3:
            c.update(salt)
        if i % 7:
            c.update(pw)
        c.update(fin if i & 1 else pw)
        fin = c.digest()
    groups = [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)]
    return "$1$%s$%s" % (salt.decode(), _b64(fin, groups, [11]))


def _sha_crypt(pw, salt, rounds, prefix):
    """SHA-256/512 crypt as specified by Ulrich Drepper (glibc and musl)."""
    h = hashlib.sha512 if prefix == "6" else hashlib.sha256
    size = h().digest_size
    salt = salt[:16]
    b = h(pw + salt + pw).digest()
    a = h(pw + salt)
    for i in range(len(pw), 0, -size):
        a.update(b[:min(size, i)])
    i = len(pw)
    while i:
        a.update(b if i & 1 else pw)
        i >>= 1
    a = a.digest()
    dp = h(pw * len(pw)).digest()
    p = (dp * (len(pw) // size + 1))[:len(pw)]
    ds = h(salt * (16 + a[0])).digest()
    s = (ds * (len(salt) // size + 1))[:len(salt)]
    c = a
    for i in range(rounds):
        x = h(p if i & 1 else c)
        if i % 3:
            x.update(s)
        if i % 7:
            x.update(p)
        x.update(c if i & 1 else p)
        c = x.digest()
    if prefix == "6":
        groups = []
        a_, b_, c_ = 0, 21, 42
        for _ in range(21):
            groups.append((a_, b_, c_))
            a_, b_, c_ = (b_ + 1) % 63, (c_ + 1) % 63, (a_ + 1) % 63
        tail = [63]
    else:
        groups = []
        a_, b_, c_ = 0, 10, 20
        for _ in range(10):
            groups.append((a_, b_, c_))
            a_, b_, c_ = (c_ + 1) % 30, (a_ + 1) % 30, (b_ + 1) % 30
        tail = [31, 30]
    return _b64(c, groups, tail)


def _libc_crypt(pw, setting):
    """Fall back to the C library for schemes not done in Python (e.g. yescrypt)."""
    import ctypes
    import ctypes.util
    for name in (ctypes.util.find_library("crypt"), "libcrypt.so.1", "libcrypt.so.2", None):
        try:
            fn = ctypes.CDLL(name).crypt
        except (OSError, AttributeError):
            continue
        fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        fn.restype = ctypes.c_char_p
        out = fn(pw, setting.encode())
        return out.decode() if out else None
    return None


def crypt_matches(password, hashed):
    """True when password produces the crypt(3) hash 'hashed'.

    The stdlib crypt module is gone from Python 3.13, so the common Unix
    schemes ($1$, $5$, $6$) are computed here and anything else is handed
    to the C library when one is available.
    """
    pw = password.encode()
    m = re.match(r"^\$([156])\$(?:rounds=(\d+)\$)?([^$]*)\$", hashed)
    try:
        if m and m.group(1) == "1":
            out = _md5_crypt(pw, m.group(3).encode())
        elif m:
            rounds = min(max(int(m.group(2) or 5000), 1000), 999999999)
            out = hashed[:m.end()] + _sha_crypt(pw, m.group(3).encode(), rounds, m.group(1))
        else:
            out = _libc_crypt(pw, hashed)
    except Exception:
        return False
    return bool(out) and hmac.compare_digest(out, hashed)


def shared_by_design(var):
    """Env vars that hold a value which has to match another container's."""
    var = var.upper()
    if re.search(r"TOKEN|API_?KEY", var) and "PASS" not in var:
        return True  # API keys are copied between apps on purpose (e.g. the *arr stack)
    return bool(re.search(r"MYSQL|MARIADB|POSTGRES|PG_|DB_|DBPASS|DATABASE|REDIS|MONGO", var))


def check_password_reuse():
    """Spot one password used in several places.

    Container env secrets are plain text, so they are compared with each
    other and tested against the root hash. Samba NT hashes are unsalted,
    so identical hashes mean two users share a password.
    """
    for value, where in secrets.items():
        apps = sorted({w.split(":")[0] for w in where})
        # An API key copied from Sonarr into Prowlarr, or a database password
        # given to both the database and its app, is shared on purpose. Only
        # flag a value when at least one container uses it as a login password.
        if len(apps) > 1 and any(not shared_by_design(w.split(":", 1)[1]) for w in where):
            names = ", ".join(apps[:4]) + (" and %d more" % (len(apps) - 4) if len(apps) > 4 else "")
            add("pw.reuse.containers", "medium", "Same password used by %s" % names,
                "Used in %s. One leaked app config exposes the others." % ", ".join(where),
                "Give each container its own random password.")
    root_hash = None
    for line in (read(hp("etc/shadow")) or "").splitlines():
        parts = line.split(":")
        if parts[0] == "root" and len(parts) > 1 and parts[1].startswith("$"):
            root_hash = parts[1]
    if root_hash and secrets:
        for value, where in secrets.items():
            if crypt_matches(value, root_hash):
                add("pw.reuse.root", "critical", "Root password is reused in a container",
                    "Found in %s. Anyone who can read that container's settings or "
                    "appdata has your root password." % ", ".join(where),
                    "Change the root password, and keep it unique.")
    by_hash = {}
    for line in (read(os.path.join(BOOT, "config/smbpasswd")) or "").splitlines():
        parts = line.split(":")
        if len(parts) > 3 and re.fullmatch(r"[0-9A-Fa-f]{32}", parts[3]):
            by_hash.setdefault(parts[3].upper(), []).append(parts[0])
    for users in by_hash.values():
        if len(users) > 1:
            add("pw.reuse.users", "medium", "Users %s share a password" % ", ".join(users),
                "Their share passwords are identical.",
                "Give each user their own password under Users.")


def check_upnp_apps():
    """Apps that ask the router to open ports through UPnP / NAT-PMP."""
    appdata = hp("mnt/user/appdata")

    def find(name):
        out = []
        for depth in ("*", "*/*", "*/*/*"):
            out += glob.glob(os.path.join(appdata, depth, name))
        return out

    hits = []
    for path in find("qBittorrent.conf"):
        if not re.search(r"^(Connection\\|Session\\)UPnP=false", read(path) or "", re.M | re.I):
            hits.append(("qBittorrent", path, "Tools > Options > Connection > untick 'Use UPnP / NAT-PMP'"))
    for path in find("core.conf"):
        text = read(path) or ""
        if '"listen_ports"' in text and not re.search(r'"upnp":\s*false', text):
            hits.append(("Deluge", path, "Preferences > Network > untick UPnP and NAT-PMP"))
    for path in find("settings.json"):
        text = read(path) or ""
        if '"rpc-port"' in text and not re.search(r'"port-forwarding-enabled":\s*false', text):
            hits.append(("Transmission", path, "Preferences > Network > untick 'Use port forwarding from my router'"))
    for path in find("config.xml"):
        text = read(path) or ""
        if "<natEnabled>true</natEnabled>" in text:
            hits.append(("Syncthing", path, "Settings > Connections > untick 'Enable NAT traversal'"))
    for app, path, fix in hits:
        add("upnp.app", "medium", "%s can open router ports with UPnP" % app,
            "Its settings (%s) let it forward ports on your router without asking." % tidy(path),
            fix + ", and forward the port by hand. If you use a VPN container, forward it there instead.")


def local_ips():
    ips = set()
    try:
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("192.0.2.1", 9))  # no packet is sent; this picks the LAN address
        ips.add(sock.getsockname()[0])
        sock.close()
    except OSError:
        pass
    return ips


def soap(url, service, action, args=""):
    import urllib.request
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            '<u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>' % (action, service, args, action))
    req = urllib.request.Request(url, body.encode(), {
        "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '"%s#%s"' % (service, action)})
    with urllib.request.urlopen(req, timeout=4) as r:
        return r.read().decode("utf-8", "replace")


def router_mappings():
    """Ask the router (UPnP IGD) for its port forwards. Returns [] if it doesn't answer."""
    import socket
    import urllib.parse
    import urllib.request
    location = os.environ.get("ROUTER_UPNP_URL", "")
    if not location:
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n"
               "MX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3)
        try:
            sock.sendto(msg.encode(), ("239.255.255.250", 1900))
            data = sock.recv(4096).decode("utf-8", "replace")
            m = re.search(r"^location:\s*(\S+)", data, re.I | re.M)
            location = m.group(1) if m else ""
        except OSError:
            return []
        finally:
            sock.close()
    if not location:
        return []
    try:
        with urllib.request.urlopen(location, timeout=4) as r:
            desc = r.read().decode("utf-8", "replace")
    except OSError:
        return []
    for svc in re.findall(r"<service>(.*?)</service>", desc, re.S):
        stype = re.search(r"<serviceType>\s*(.*?)\s*</serviceType>", svc)
        ctrl = re.search(r"<controlURL>\s*(.*?)\s*</controlURL>", svc)
        if stype and ctrl and re.search(r"WAN(IP|PPP)Connection", stype.group(1)):
            break
    else:
        return []
    url, service, out = urllib.parse.urljoin(location, ctrl.group(1)), stype.group(1), []
    for i in range(256):
        try:
            resp = soap(url, service, "GetGenericPortMappingEntry",
                        "<NewPortMappingIndex>%d</NewPortMappingIndex>" % i)
        except Exception:
            break  # the router answers the first index past the end with a fault
        def tag(t):
            m = re.search(r"<%s>(.*?)</%s>" % (t, t), resp, re.S)
            return m.group(1).strip() if m else ""
        out.append({"external": tag("NewExternalPort"), "protocol": tag("NewProtocol"),
                    "client": tag("NewInternalClient"), "internal": tag("NewInternalPort"),
                    "description": tag("NewPortMappingDescription")})
    return out


def check_router_upnp():
    if os.environ.get("ROUTER_UPNP", "1") == "0":
        return
    ident = read_cfg(os.path.join(BOOT, "config/ident.cfg")) or {}
    webui = {ident.get("PORT", "80"), ident.get("PORTSSL", "443")}
    ssh = ident.get("PORTSSH", "22")
    mine = local_ips()
    for m in router_mappings():
        if mine and m["client"] not in mine:
            continue
        what = "%s/%s" % (m["external"], m["protocol"])
        via = " (opened by '%s')" % m["description"] if m["description"] else ""
        if m["internal"] in webui:
            add("router.webui", "critical", "Unraid web UI is open to the internet on port %s" % m["external"],
                "Your router forwards %s to the web UI%s. Anyone online can try to log in." % (what, via),
                "Delete this forward on your router and use WireGuard or Tailscale for remote access.")
        elif m["internal"] == ssh:
            add("router.ssh", "high", "SSH is open to the internet on port %s" % m["external"],
                "Your router forwards %s to SSH%s." % (what, via),
                "Delete this forward and use a VPN for remote SSH.")
        else:
            add("router.forward", "low", "Router forwards port %s to this server%s" % (what, via),
                "It points at internal port %s. Fine if you meant it, for example a torrent port." % m["internal"],
                "Check you still need it. Dismiss this if it's intentional.")


def check_listening():
    exposed = []
    risky_ports = {21: "FTP", 23: "Telnet", 111: "rpcbind", 139: "NetBIOS",
                   2375: "Docker API (unencrypted)", 3306: "MySQL", 5432: "PostgreSQL",
                   5900: "VNC", 6379: "Redis", 27017: "MongoDB"}
    seen = set()
    for fname in ("proc/net/tcp", "proc/net/tcp6"):
        text = read("/" + fname)  # container runs with --net=host, so this is the host's view
        if not text:
            continue
        for line in text.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":  # LISTEN
                continue
            addr, port = parts[1].rsplit(":", 1)
            port = int(port, 16)
            if set(addr) == {"0"} and port not in seen:  # bound to all interfaces
                seen.add(port)
                exposed.append(port)
    for port in sorted(exposed):
        if port in risky_ports:
            sev = "critical" if port in (23, 2375) else "medium"
            add("net.port.%d" % port, sev, "%s listening on all interfaces (port %d)" % (risky_ports[port], port),
                "This service is reachable from every network the server is on.",
                "Disable it, or bind it to a specific interface / restrict with a firewall.")
    return sorted(exposed)


def check_plugins():
    plgs = glob.glob(os.path.join(BOOT, "config/plugins/*.plg"))
    names = [os.path.basename(p) for p in plgs]
    if len(plgs) > 30:
        add("plugins.many", "low", "%d plugins installed" % len(plgs),
            "Every plugin runs as root; more plugins means more attack surface.",
            "Remove plugins you no longer use.")
    return names


def check_vms():
    libvirt_dir = hp("etc/libvirt/qemu")
    count = 0
    for path in glob.glob(os.path.join(libvirt_dir, "*.xml")):
        count += 1
        xml = read(path) or ""
        name = os.path.basename(path)[:-4]
        if re.search(r"<graphics type='vnc'[^>]*listen='0\.0\.0\.0'", xml) and "passwd=" not in xml:
            add("vm.vnc", "medium", "VM '%s' has VNC with no password" % name,
                "Anyone on the LAN can open the VM console.",
                "Set a VNC password in the VM's settings.")
    return count


# ---------------------------------------------------------------- cleanup

def tidy(path):
    """Show a host path the way the user sees it on Unraid."""
    return "/" + os.path.relpath(path, HOST) if path.startswith(HOST) else path


def dir_size(path, limit=100000):
    total, n, stack = 0, 0, [path]
    while stack and n < limit:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    n += 1
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


def add_cleanup(kind, title, path, size, detail, paths=None):
    key = "%s|%s" % (kind, tidy(path))
    cleanup.append({"kind": kind, "key": key, "title": title,
                    "path": tidy(path), "size": size, "detail": detail})
    cleanup_paths[key] = [tidy(x) for x in (paths or [path])]


def check_cleanup():
    days = int(os.environ.get("CLEANUP_STOPPED_DAYS", "30") or 30)
    now = datetime.now(timezone.utc)
    for c in containers_seen:
        if c["running"] or not c["finished"] or c["finished"].startswith("0001"):
            continue
        try:
            stopped = datetime.strptime(c["finished"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        age = (now - stopped).days
        if age >= days:
            add_cleanup("container", "Container '%s' stopped %d days ago" % (c["name"], age),
                        "docker:" + c["name"], 0,
                        "Remove it if you no longer use it. Its appdata is kept, and you can "
                        "reinstall it from Apps > Previous Apps.")

    # appdata folders that no container (running or stopped) maps
    used = {c["name"].lower() for c in containers_seen}
    for c in containers_seen:
        for b in c["binds"]:
            m = re.match(r"/mnt/[^/]+/appdata/([^/]+)", b)
            if m:
                used.add(m.group(1).lower())
    for appdata in sorted(set(glob.glob(hp("mnt/user/appdata")) + glob.glob(hp("mnt/*/appdata")))):
        if "/mnt/user/" not in appdata and os.path.isdir(hp("mnt/user/appdata")):
            continue  # pools are already merged into /mnt/user
        for e in sorted(os.listdir(appdata)):
            full = os.path.join(appdata, e)
            if os.path.isdir(full) and e.lower() not in used and not e.startswith(RECYCLE_DIR):
                add_cleanup("appdata", "appdata/%s is not used by any container" % e, full,
                            dir_size(full), "Left behind by a container that was removed.")

    # shares with nothing in them, and empty files / folders inside shares
    max_entries = int(os.environ.get("CLEANUP_MAX_FILES", "500000") or 500000)
    seen = 0
    for cfg in sorted(glob.glob(os.path.join(BOOT, "config/shares/*.cfg"))):
        name = os.path.splitext(os.path.basename(cfg))[0]
        root = hp("mnt/user", name)
        try:
            entries = os.listdir(root)
        except OSError:
            continue  # no folder: the share was already removed
        if not entries:
            add_cleanup("share", "Share '%s' is empty" % name, root, 0,
                        "Remove it if you don't need it. Its settings stay under Shares.")
            continue
        if name in ("appdata", "system", "domains", "isos"):
            continue  # apps and VMs keep empty placeholder files on purpose
        empty_files, empty_dirs = [], []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d != RECYCLE_DIR]
            seen += len(dirnames) + len(filenames)
            if seen > max_entries:
                break
            if not dirnames and not filenames:
                empty_dirs.append(dirpath)
            for fn in filenames:
                try:
                    if os.lstat(os.path.join(dirpath, fn)).st_size == 0:
                        empty_files.append(os.path.join(dirpath, fn))
                except OSError:
                    pass
        for kind, label, items in (("empty-files", "empty file", empty_files),
                                   ("empty-folders", "empty folder", empty_dirs)):
            if items:
                label += "s" if len(items) > 1 else ""
                sample = ", ".join(tidy(x) for x in items[:5])
                add_cleanup(kind, "%d %s in share '%s'" % (len(items), label, name), root, 0,
                            "For example: %s%s" % (sample, " …" if len(items) > 5 else ""),
                            paths=items[:5000])


# ---------------------------------------------------------------- delete + recycle bin
#
# Deleting is off unless ALLOW_DELETE=yes and /mnt/user is mounted read-write at
# RW_ROOT. Nothing is removed straight away: files move into a hidden
# .investigatarr-recycle folder inside the same share (a cheap rename) and are
# purged after RECYCLE_DAYS. Containers are removed through the Docker socket;
# their appdata and template stay, so they can be reinstalled.

def delete_enabled():
    return os.environ.get("ALLOW_DELETE", "no").lower() in ("yes", "true", "1") and os.path.isdir(RW_ROOT)


def rw_path(user_path):
    """Map /mnt/user/... to the writable mount, refusing anything outside it."""
    if not user_path.startswith("/mnt/user/"):
        raise ValueError("not under /mnt/user: %s" % user_path)
    real = os.path.realpath(os.path.join(RW_ROOT, user_path[len("/mnt/user/"):]))
    if not real.startswith(os.path.realpath(RW_ROOT) + os.sep):
        raise ValueError("outside the share mount: %s" % user_path)
    return real


def load_bin():
    try:
        with open(os.path.join(OUT, "recycle.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_bin(entries):
    with open(os.path.join(OUT, "recycle.json"), "w") as f:
        json.dump(entries, f, indent=2)


def log_action(text):
    with open(os.path.join(OUT, "deleted.log"), "a") as f:
        f.write("%s %s\n" % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), text))


def docker_api(method, path):
    import http.client
    import socket

    class Conn(http.client.HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(30)
            self.sock.connect(DOCKER_SOCK)

    if DOCKER_HOST.startswith("tcp://"):
        # a socket proxy that only allows reading and removing containers
        conn = http.client.HTTPConnection(DOCKER_HOST[len("tcp://"):].rstrip("/"), timeout=30)
    else:
        conn = Conn("localhost")
    conn.request(method, path)
    r = conn.getresponse()
    body = r.read().decode("utf-8", "replace")
    if r.status >= 300:
        raise RuntimeError("Docker said %d: %s" % (r.status, body[:200]))
    return body


def to_bin(user_path, stamp):
    """Move one path into its share's recycle folder and return where it went."""
    src = rw_path(user_path)
    share, _, rel = user_path[len("/mnt/user/"):].partition("/")
    if not rel:
        raise ValueError("refusing to move a whole share")
    dst = os.path.join(RW_ROOT, share, RECYCLE_DIR, stamp, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    os.rename(src, dst)
    return "/mnt/user/%s/%s/%s/%s" % (share, RECYCLE_DIR, stamp, rel)


def delete_item(key):
    if not delete_enabled():
        raise PermissionError("Deleting is turned off. Set ALLOW_DELETE=yes and map /mnt/user.")
    item = next((c for c in last_scan.get("cleanup_items", []) if c["key"] == key), None)
    if not item:
        raise LookupError("That item is no longer in the cleanup list. Rescan and try again.")
    paths = cleanup_paths.get(key, [])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    entry = {"id": "%s-%d" % (stamp, len(load_bin())), "kind": item["kind"], "title": item["title"],
             "deleted_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
             "size": item["size"], "moved": []}
    if item["kind"] == "container":
        name = item["path"].split(":", 1)[1]
        info = json.loads(docker_api("GET", "/containers/%s/json" % name))
        if info.get("State", {}).get("Running"):
            raise RuntimeError("'%s' is running now, so it was left alone." % name)
        docker_api("DELETE", "/containers/%s" % name)
        entry["note"] = "Reinstall from Apps > Previous Apps to restore."
        log_action("removed container %s" % name)
        save_bin(load_bin() + [entry])  # kept for the record; restore is via Previous Apps
        return
    if item["kind"] == "share":
        os.rmdir(rw_path(item["path"] + "/"))  # only succeeds while still empty
        entry["moved"].append([item["path"], None])
    elif item["kind"] == "appdata":
        # re-check nothing started using it since the scan
        name = os.path.basename(item["path"]).lower()
        users = [c for c in containers_seen if any(
            re.match(r"/mnt/[^/]+/appdata/%s(/|$)" % re.escape(name), b, re.I) for b in c["binds"])]
        if users:
            raise RuntimeError("A container uses this folder now, so it was left alone.")
        entry["moved"].append([item["path"], to_bin(item["path"], stamp)])
    elif item["kind"] == "empty-files":
        for p in paths:
            try:
                if os.lstat(rw_path(p)).st_size == 0:
                    entry["moved"].append([p, to_bin(p, stamp)])
            except OSError:
                pass
    elif item["kind"] == "empty-folders":
        for p in sorted(paths, key=len, reverse=True):
            try:
                os.rmdir(rw_path(p))
                entry["moved"].append([p, None])
            except OSError:
                pass  # no longer empty, or already gone
    log_action("deleted %s (%d paths)" % (item["title"], len(entry["moved"])))
    save_bin(load_bin() + [entry])


def restore_item(entry_id):
    entries = load_bin()
    entry = next((e for e in entries if e["id"] == entry_id), None)
    if not entry:
        raise LookupError("Not in the recycle bin.")
    if entry["kind"] == "container":
        raise RuntimeError("Reinstall containers from Apps > Previous Apps.")
    for original, binned in entry["moved"]:
        dst = rw_path(original)
        if os.path.exists(dst):
            continue
        if binned is None:
            os.makedirs(dst, exist_ok=True)  # empty folder or share: recreate it
        else:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.rename(rw_path(binned), dst)
    log_action("restored %s" % entry["title"])
    save_bin([e for e in entries if e["id"] != entry_id])


def purge_bin(entry_id=None):
    """Remove bin entries older than RECYCLE_DAYS, or one entry now."""
    if not os.path.isdir(RW_ROOT) or not load_bin():
        return
    keep, now = [], datetime.now(timezone.utc)
    for e in load_bin():
        when = datetime.strptime(e["deleted_at"], "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        if e["id"] != entry_id and (entry_id or (now - when).days < RECYCLE_DAYS):
            keep.append(e)
            continue
        for _, binned in e.get("moved", []):
            if binned:
                try:
                    target = rw_path(binned)
                    if os.path.isdir(target) and not os.path.islink(target):
                        shutil.rmtree(target)
                    else:
                        os.remove(target)
                except (OSError, ValueError):
                    pass
        log_action("emptied %s from the recycle bin" % e["title"])
    save_bin(keep)
    # drop the empty timestamp folders left behind
    for stamp_dir in glob.glob(os.path.join(RW_ROOT, "*", RECYCLE_DIR, "*")):
        for dirpath, _, _ in sorted(os.walk(stamp_dir), key=lambda w: -len(w[0])):
            try:
                os.rmdir(dirpath)
            except OSError:
                pass
    for bin_dir in glob.glob(os.path.join(RW_ROOT, "*", RECYCLE_DIR)):
        try:
            os.rmdir(bin_dir)
        except OSError:
            pass


# ---------------------------------------------------------------- scoring + report

def score(findings):
    # Repeats of the same check count half, so one widespread habit
    # (e.g. ten root containers) doesn't outweigh a single critical issue.
    s, seen = 100.0, {}
    for f in findings:
        n = seen.get(f["id"], 0)
        seen[f["id"]] = n + 1
        s -= PENALTY[f["severity"]] * (1 if n == 0 else 0.5 if n < 3 else 0)
    s = max(0, round(s))
    grade = "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 70 else "D" if s >= 60 else "F"
    if any(f["severity"] == "critical" for f in findings) and grade in ("A", "B"):
        grade = "C"  # a critical issue caps the grade
    return s, grade


def load_dismissed():
    try:
        with open(os.path.join(OUT, "dismissed.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def key_title(key):
    return key.split("|", 1)[-1].split("||")[0]


def set_dismissed(key, dismiss):
    with lock:
        d = load_dismissed()
        if dismiss == (key in d):
            return  # already done, e.g. a double click
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        if dismiss:
            d[key] = now
        else:
            d.pop(key, None)
        with open(os.path.join(OUT, "dismissed.json"), "w") as f:
            json.dump(d, f, indent=2)
        with open(os.path.join(OUT, "dismissed.log"), "a") as f:
            f.write("%s\t%s\t%s\n" % (now, "dismissed" if dismiss else "restored", key_title(key)))
        if last_scan:
            publish(**last_scan)


def dismiss_history(limit=20):
    """Newest dismiss/restore events from dismissed.log."""
    try:
        with open(os.path.join(OUT, "dismissed.log"), encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()[-limit:]
    except OSError:
        return []
    out = []
    for line in reversed(lines):
        parts = line.split("\t", 2)
        if len(parts) == 3:
            out.append({"at": parts[0], "action": parts[1], "title": parts[2]})
    return out


def human_size(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1024.0


def write_exports(report):
    with open(os.path.join(OUT, "report.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["severity", "title", "detail", "fix", "check"])
        for x in report["findings"]:
            w.writerow([x["severity"], x["title"], x["detail"], x["fix"], x["id"]])
    lines = ["# Investigatarr report", "",
             "**Score:** %d/100 (grade %s)  " % (report["score"], report["grade"]),
             "**Scanned:** %s  " % report["scanned_at"],
             "**Unraid:** %s" % report["unraid_version"], ""]
    for sev in SEV_ORDER:
        items = [x for x in report["findings"] if x["severity"] == sev]
        if items:
            lines += ["## %s (%d)" % (sev.capitalize(), len(items)), ""]
            for x in items:
                lines += ["- **%s**. %s Fix: %s" % (x["title"], x["detail"], x["fix"])]
            lines.append("")
    with open(os.path.join(OUT, "report.md"), "w") as f:
        f.write("\n".join(lines))


def render_html(report):
    colors = {"critical": "#b91c1c", "high": "#c2410c", "medium": "#a16207",
              "low": "#1d4ed8", "info": "#4b5563"}

    def row(f, dismissed=False):
        btn = ("<button class='act' data-key='%s' data-title='%s' data-on='%d'>%s</button>"
               % (html.escape(f["key"], quote=True), html.escape(f["title"], quote=True),
                  0 if dismissed else 1, "Restore" if dismissed else "Dismiss"))
        when = ("<div class='meta'>Dismissed %s</div>" % html.escape(f["dismissed_at"])
                if dismissed and f.get("dismissed_at") else "")
        return ("<tr%s><td><span class='sev' style='background:%s'>%s</span></td>"
                "<td><b>%s</b><div class='d'>%s</div><div class='fix'>Fix: %s</div>%s</td><td>%s</td></tr>"
                % (" class='dim'" if dismissed else "", colors[f["severity"]], f["severity"],
                   html.escape(f["title"]), html.escape(f["detail"]), html.escape(f["fix"]), when, btn))

    rows = "".join(row(f) for f in report["findings"]) or "<tr><td>No issues found.</td></tr>"
    n_dismissed = len(report["dismissed"]) + len(report.get("dismissed_stale", []))
    dismissed, jump = "", ""
    if n_dismissed:
        jump = ("<p class='meta'>%d dismissed finding%s not counted. <a href='#dismissed'>Show dismissed</a></p>"
                % (n_dismissed, "" if n_dismissed == 1 else "s"))
        stale = "".join(
            "<tr class='dim'><td><span class='sev' style='background:#4b5563'>gone</span></td>"
            "<td><b>%s</b><div class='d'>Not found in the latest scan. If it comes back it stays dismissed "
            "until you restore it.</div><div class='meta'>Dismissed %s</div></td>"
            "<td><button class='act' data-key='%s' data-title='%s' data-on='0'>Restore</button></td></tr>"
            % (html.escape(key_title(k)), html.escape(at), html.escape(k, quote=True),
               html.escape(key_title(k), quote=True))
            for k, at in report.get("dismissed_stale", []))
        dismissed = ("<h2 id='dismissed'>Dismissed (%d)</h2><p class='meta'>Not counted in your score. "
                     "Press Restore to count a finding again.</p><table>%s%s</table>"
                     % (n_dismissed, "".join(row(f, True) for f in report["dismissed"]), stale))
    history = report.get("dismiss_history") or []
    if history:
        dismissed += ("<details class='hist'><summary>Dismiss history</summary><table>%s</table>"
                      "<p class='meta'>Full log: <code>/output/dismissed.log</code></p></details>"
                      % "".join("<tr><td class='meta'>%s</td><td>%s <b>%s</b></td></tr>"
                                % (html.escape(h["at"]), html.escape(h["action"].capitalize()),
                                   html.escape(h["title"])) for h in history))
    can_delete = report.get("delete_enabled")

    def del_btn(c):
        if not can_delete:
            return ""
        return ("<button class='del' data-key='%s' data-title='%s'>Delete</button>"
                % (html.escape(c["key"], quote=True), html.escape(c["title"], quote=True)))

    clean = ""
    if report["cleanup"]:
        total = sum(c["size"] for c in report["cleanup"])
        clean = ("<h2>Cleanup (%d)</h2><p class='meta'>Clutter found on the server%s. Not counted in your score.</p><table>%s</table>"
                 % (len(report["cleanup"]), ", %s reclaimable" % human_size(total) if total else "",
                    "".join("<tr><td><span class='sev' style='background:#475569'>%s</span></td>"
                            "<td><b>%s</b><div class='d'>%s</div><div class='d'><code>%s</code></div></td><td>%s%s</td></tr>"
                            % (c["kind"].split("-")[0], html.escape(c["title"]), html.escape(c["detail"]),
                               html.escape(c["path"]), human_size(c["size"]) if c["size"] else "", del_btn(c))
                            for c in report["cleanup"])))
        if not can_delete:
            clean += ("<p class='meta'>To delete from here, set <code>ALLOW_DELETE</code> to <code>yes</code> "
                      "and map <code>/mnt/user</code> in the container settings.</p>")
    recycle = ""
    if report.get("recycle"):
        rrows = []
        for e in report["recycle"]:
            left = "removed" if e["kind"] == "container" else "%d days left" % e["days_left"]
            btns = "" if e["kind"] == "container" else (
                "<button class='bin' data-op='restore' data-id='%s'>Restore</button>"
                "<button class='bin' data-op='purge' data-id='%s'>Delete now</button>"
                % (html.escape(e["id"], quote=True), html.escape(e["id"], quote=True)))
            rrows.append("<tr><td><span class='sev' style='background:#475569'>%s</span></td>"
                         "<td><b>%s</b><div class='d'>Deleted %s · %s%s</div></td><td>%s</td></tr>"
                         % (e["kind"].split("-")[0], html.escape(e["title"]), e["deleted_at"], left,
                            " · " + html.escape(e["note"]) if e.get("note") else "", btns))
        recycle = ("<h2>Recycle bin (%d)</h2><p class='meta'>Emptied automatically after %d days.</p><table>%s</table>"
                   % (len(report["recycle"]), RECYCLE_DAYS, "".join(rrows)))
    counts = " · ".join("%s %d" % (k, report["counts"][k]) for k in SEV_ORDER if report["counts"][k])
    return """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Investigatarr Report</title><style>
body{font-family:system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;background:#f8fafc;color:#0f172a}
.score{font-size:64px;font-weight:700}.grade{font-size:28px;margin-left:12px}
table{width:100%%;border-collapse:collapse;background:#fff}td{border-top:1px solid #e2e8f0;padding:10px;vertical-align:top}
td:last-child{text-align:right;white-space:nowrap}h2{margin-top:32px}
.sev{color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;text-transform:uppercase}
.export{float:right;margin-top:28px;font-size:14px}button,.export a{margin-left:8px;padding:6px 10px;border:1px solid #94a3b8;border-radius:6px;background:transparent;color:inherit;text-decoration:none;font:inherit;font-size:14px;cursor:pointer}
.dim{opacity:.6}code{font-size:12px;word-break:break-all}
.hist{margin-top:16px}.hist summary{cursor:pointer;color:#64748b}.hist td,.hist td:last-child{text-align:left;white-space:normal}.hist td:first-child{white-space:nowrap}
#toast{position:fixed;left:50%%;bottom:24px;transform:translateX(-50%%);max-width:calc(100%% - 32px);background:#0f172a;color:#f8fafc;padding:10px 14px;border-radius:8px;box-shadow:0 4px 16px rgba(0,0,0,.3);display:flex;align-items:center;gap:8px}
#toast button{color:#f8fafc;border-color:#64748b;margin-left:0}
@media print{.export,.act,#toast,.hist{display:none}body{background:#fff;color:#000}}
.d{color:#475569;margin-top:4px}.fix{color:#065f46;margin-top:4px}.meta{color:#64748b}
@media(prefers-color-scheme:dark){body{background:#0f172a;color:#e2e8f0}table{background:#1e293b}td{border-color:#334155}.d{color:#94a3b8}.fix{color:#6ee7b7}}
</style></head><body>
<nav class="export">Export:
<a href="report.csv" download>CSV</a><a href="report.md" download>Markdown</a><a href="report.json" download>JSON</a><button onclick="window.print()">Print / PDF</button><button id="rescan">Rescan now</button></nav>
<h1><img src="icon.png" alt="" width="56" height="56" style="vertical-align:middle;border-radius:8px;margin-right:10px">Investigatarr</h1>
<div><span class="score">%d</span><span class="grade">/ 100 &nbsp; Grade %s</span></div>
<p class="meta">%s · Unraid %s · %d containers · %d VMs · scanned %s</p>%s
<table>%s</table>%s%s%s
<script>
async function post(url, body, hash) {
  try {
    const r = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body || {})});
    if (!r.ok) throw new Error((await r.text()) || r.status);
    if (hash) location.hash = hash;
    location.reload();
  } catch (e) { alert(e.message); location.reload(); }
}
function dismiss(key, on) {
  // the hash survives the reload, so the page can offer Undo afterwards
  post("api/dismiss", {key: key, dismiss: on}, (on ? "dismissed=" : "restored=") + encodeURIComponent(key));
}
document.querySelectorAll("button.act").forEach(b => b.onclick = () => {
  b.disabled = true;
  dismiss(b.dataset.key, b.dataset.on === "1");
});
(() => {
  const m = location.hash.match(/^#(dismissed|restored)=(.+)$/);
  if (!m) return;
  history.replaceState(null, "", location.pathname + location.search);
  const key = decodeURIComponent(m[2]), on = m[1] === "dismissed";
  const b = [...document.querySelectorAll("button.act")].find(x => x.dataset.key === key);
  const title = b ? b.dataset.title : key.split("|").slice(1).join("|").split("||")[0];
  const t = document.createElement("div");
  t.id = "toast";
  t.setAttribute("role", "status");
  const msg = document.createElement("span");
  msg.textContent = (on ? "Dismissed: " : "Restored: ") + title;
  const undo = document.createElement("button");
  undo.textContent = "Undo";
  undo.onclick = () => { undo.disabled = true; dismiss(key, !on); };
  const close = document.createElement("button");
  close.textContent = "\u2715";
  close.setAttribute("aria-label", "Close");
  close.onclick = () => t.remove();
  t.append(msg, undo, close);
  document.body.append(t);
  setTimeout(() => t.remove(), 15000);
})();
document.querySelectorAll("button.del").forEach(b => b.onclick = () => {
  if (confirm("Delete " + b.dataset.title + "?\\n\\nFiles go to the recycle bin for %d days. Containers are removed but can be reinstalled from Previous Apps."))
    { b.textContent = "Deleting…"; post("api/delete", {key: b.dataset.key}); }
});
document.querySelectorAll("button.bin").forEach(b => b.onclick = () => {
  if (b.dataset.op === "purge" && !confirm("Delete this for good? It can't be restored afterwards.")) return;
  post("api/" + b.dataset.op, {id: b.dataset.id});
});
document.getElementById("rescan").onclick = async e => {
  // the scan runs in the background; wait for it to finish, then show the new report
  const b = e.target;
  b.disabled = true;
  b.textContent = "Scanning…";
  try {
    const r = await fetch("api/rescan", {method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"});
    if (!r.ok) throw new Error((await r.text()) || r.status);
    for (;;) {
      await new Promise(done => setTimeout(done, 2000));
      const s = await (await fetch("api/status", {cache: "no-store"})).json();
      if (!s.scanning) break;
    }
    location.reload();
  } catch (err) { alert(err.message); b.disabled = false; b.textContent = "Rescan now"; }
};
</script></body></html>""" % (
        report["score"], report["grade"], counts or "no issues found",
        html.escape(str(report["unraid_version"])), report["containers"], report["vms"],
        report["scanned_at"], jump, rows, dismissed, clean, recycle, RECYCLE_DAYS)


def recycle_view():
    now, out = datetime.now(timezone.utc), []
    for e in reversed(load_bin()):
        when = datetime.strptime(e["deleted_at"], "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
        view = dict((k, v) for k, v in e.items() if k != "moved")
        view["days_left"] = max(0, RECYCLE_DAYS - (now - when).days)
        out.append(view)
    return out


def publish(found, cleanup_items, meta):
    """Apply dismissals, score and write every report file."""
    with lock:
        dismissed = load_dismissed()
        active = [f for f in found if f["key"] not in dismissed]
        hidden = [dict(f, dismissed_at=dismissed[f["key"]]) for f in found if f["key"] in dismissed]
        keys = set(f["key"] for f in found)
        stale = sorted(([k, at] for k, at in dismissed.items() if k not in keys), key=lambda x: x[1], reverse=True)
        s, grade = score(active)
        report = dict(meta, score=s, grade=grade,
                      counts={k: sum(1 for f in active if f["severity"] == k) for k in SEV_ORDER},
                      findings=active, dismissed=hidden, dismissed_stale=stale,
                      dismiss_history=dismiss_history(), cleanup=cleanup_items,
                      delete_enabled=delete_enabled(), recycle=recycle_view())
        os.makedirs(OUT, exist_ok=True)
        icon = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icon.png")
        if os.path.exists(icon):
            shutil.copyfile(icon, os.path.join(OUT, "icon.png"))
        with open(os.path.join(OUT, "report.json"), "w") as f:
            json.dump(report, f, indent=2)
        write_exports(report)
        with open(os.path.join(OUT, "index.html"), "w") as f:
            f.write(render_html(report))
        return report


def step(check, default=None):
    """Run one check. A failing check is logged and skipped so the rest still run."""
    print("Running %s" % check.__name__)
    try:
        return check()
    except Exception:
        traceback.print_exc()
        print("%s failed; continuing with the other checks" % check.__name__)
        return default


def run_scan():
    scan_state["running"] = True
    try:
        return _run_scan()
    finally:
        scan_state["running"] = False
        scan_state["finished"] = time.time()


def _run_scan():
    with lock:
        findings.clear()
        cleanup.clear()
        cleanup_paths.clear()
        secrets.clear()
        containers_seen.clear()
        if not os.path.isdir(os.path.join(BOOT, "config")):
            sys.exit("Cannot see %s/config. Mount the host root read-only: -v /:/host:ro,rslave" % BOOT)
        os.makedirs(OUT, exist_ok=True)
        step(purge_bin)
        version = step(check_version)
        step(check_root_password)
        step(check_management_access)
        step(check_shares)
        containers = step(check_docker, 0)
        step(check_password_reuse)
        step(check_upnp_apps)
        ports = step(check_listening, [])
        step(check_router_upnp)
        plugins = step(check_plugins, [])
        vms = step(check_vms, [])
        step(check_cleanup)
        findings.sort(key=lambda f: SEV_ORDER.index(f["severity"]))
        meta = {"scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "unraid_version": version, "containers": containers, "vms": vms,
                "plugins": plugins, "listening_ports": ports}
        last_scan.update(found=list(findings), cleanup_items=list(cleanup), meta=meta)
        report = publish(**last_scan)
    print("Investigatarr score: %d/100 (grade %s)" % (report["score"], report["grade"]))
    for f in report["findings"]:
        print("  [%-8s] %s" % (f["severity"].upper(), f["title"]))
    if report["dismissed"]:
        print("  (%d dismissed)" % len(report["dismissed"]))
    if report["cleanup"]:
        print("  %d cleanup items" % len(report["cleanup"]))
    return report


LAN_SUFFIXES = ("", ".local", ".lan", ".home", ".home.arpa", ".localdomain", ".internal")


def allowed_hosts():
    """Names the report page may be opened by. Anything else is refused, which
    stops a web page you visit from rebinding its own name to this server."""
    names = {"localhost"}
    ident = read_cfg(os.path.join(BOOT, "config/ident.cfg")) or {}
    for base in (ident.get("NAME", ""), (read(hp("etc/hostname")) or "").strip()):
        base = base.lower().split(".")[0]
        if base:
            names.update(base + suffix for suffix in LAN_SUFFIXES)
    names.update(h.strip().lower() for h in WEBUI_HOSTS.split(",") if h.strip())
    return names


def host_ok(header, names):
    import ipaddress
    header = (header or "").strip().lower()
    host = header[1:].split("]")[0] if header.startswith("[") else header.split(":")[0]
    try:
        ipaddress.ip_address(host)
        return True  # opened by IP address, so no DNS name to rebind
    except ValueError:
        pass
    if host.endswith(".ts.net"):
        return True  # Tailscale MagicDNS names are only handed out by Tailscale
    return host in names or any(n.startswith(".") and host.endswith(n) for n in names)


def auth_ok(header):
    """With WEBUI_TOKEN set, the page asks for it as the password (any user name)."""
    if not WEBUI_TOKEN:
        return True
    import base64
    kind, _, value = (header or "").partition(" ")
    if kind.lower() != "basic":
        return False
    try:
        password = base64.b64decode(value.strip()).decode("utf-8").partition(":")[2]
    except ValueError:
        return False
    return hmac.compare_digest(password.encode(), WEBUI_TOKEN.encode())


scan_state = {"running": False, "finished": 0.0}
SERVED = {"index.html", "report.json", "report.csv", "report.md", "icon.png"}


def start_rescan():
    """Start a scan in the background. Returns an error message, or None."""
    if scan_state["running"]:
        return None  # already scanning; the page just waits for it
    wait = RESCAN_COOLDOWN - (time.time() - scan_state["finished"])
    if wait > 0:
        return "A scan finished moments ago. Try again in %d seconds." % (wait + 1)
    scan_state["running"] = True  # set now so a double click doesn't start two
    threading.Thread(target=step, args=(run_scan,), daemon=True).start()
    return None


def serve(port):
    import functools
    import http.server
    from urllib.parse import urlsplit

    names = allowed_hosts()
    warned = set()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def end_headers(self):
            # the report is rewritten in place, often within the same second, so never serve a cached copy
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            super().end_headers()

        def reply(self, code, text="", ctype="text/plain; charset=utf-8"):
            body = text.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if code == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="Investigatarr", charset="UTF-8"')
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def allowed(self):
            host = self.headers.get("Host", "")
            if not host_ok(host, names):
                if host not in warned:
                    warned.add(host)
                    print("Refused a request for host '%s'. If that's your own name for this "
                          "server, add it to WEBUI_HOSTS." % host)
                self.reply(403, "Open this page by the server's IP address or name.")
                return False
            if not auth_ok(self.headers.get("Authorization")):
                self.reply(401, "This page needs the password set in WEBUI_TOKEN.")
                return False
            return True

        def do_GET(self):
            if not self.allowed():
                return
            path = urlsplit(self.path).path
            if path.rstrip("/").endswith("/api/status"):
                return self.reply(200, json.dumps({"scanning": scan_state["running"]}),
                                  "application/json")
            name = "index.html" if path.endswith("/") else path.rsplit("/", 1)[-1]
            if name not in SERVED:  # only the report itself, never the logs or a file listing
                return self.reply(404, "Not found")
            self.path = "/" + name
            super().do_GET()

        def do_HEAD(self):
            self.do_GET()

        def do_POST(self):
            if not self.allowed():
                return
            # Requiring JSON stops other websites from posting here behind your back
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self.send_error(415)
            origin = self.headers.get("Origin")
            if origin and origin.split("://", 1)[-1] != self.headers.get("Host"):
                return self.send_error(403)
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
            except ValueError:
                return self.send_error(400)
            path = self.path.rstrip("/")
            actions = {"/api/delete": lambda: delete_item(str(body.get("key"))),
                       "/api/restore": lambda: restore_item(str(body.get("id"))),
                       "/api/purge": lambda: purge_bin(str(body.get("id")))}
            if path.endswith("/api/dismiss") and isinstance(body.get("key"), str):
                set_dismissed(body["key"][:4000], bool(body.get("dismiss", True)))
            elif path.endswith("/api/rescan"):
                err = start_rescan()
                return self.reply(429, err) if err else self.reply(202, "Scanning")
            elif any(path.endswith(a) for a in actions):
                if scan_state["running"]:
                    return self.reply(409, "A scan is running. Try again when it finishes.")
                fn = next(f for a, f in actions.items() if path.endswith(a))
                try:
                    with lock:
                        fn()
                except Exception as e:  # report the reason to the page
                    self.reply(409, str(e))
                    run_scan()
                    return
                run_scan()
            else:
                return self.send_error(404)
            self.send_response(204)
            self.end_headers()

    handler = functools.partial(Handler, directory=OUT)
    httpd = http.server.ThreadingHTTPServer((WEBUI_BIND, port), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print("Report served on %s:%d%s" % (WEBUI_BIND, port,
                                        " (password protected)" if WEBUI_TOKEN else ""))


def main():
    interval = int(os.environ.get("SCAN_INTERVAL_HOURS", "0") or 0)
    if interval > 0 and os.environ.get("WEBUI_PORT"):
        # Start the page before the first scan, which can take a while on big shares
        os.makedirs(OUT, exist_ok=True)
        index = os.path.join(OUT, "index.html")
        if not os.path.exists(index):
            with open(index, "w") as f:
                f.write("<!doctype html><meta charset='utf-8'><meta http-equiv='refresh' content='10'>"
                        "<title>Investigatarr</title><body style='font-family:sans-serif;padding:2em'>"
                        "<h1>Investigatarr</h1><p>The first scan is running. This page refreshes "
                        "every 10 seconds and shows the report when it is ready.</p>")
        serve(int(os.environ["WEBUI_PORT"]))
    report = run_scan()
    if interval <= 0:
        fail_below = int(os.environ.get("FAIL_BELOW", "0") or 0)
        sys.exit(1 if report["score"] < fail_below else 0)
    while True:
        time.sleep(interval * 3600)
        run_scan()


if __name__ == "__main__":
    main()
