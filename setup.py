#!/usr/bin/env python3
import os
import sys
import subprocess
import secrets
import re
import json
import time
import shutil
import zipfile
import tempfile
import glob
import urllib.request
import ast
import hashlib

VERSION = "2.1.0"

LOCK_FILE = "/etc/.initbox_deployed.lock"

# =============================================================================
# OS SUPPORT MATRIX (v2.1.0) — Ubuntu 24.04 LTS (noble) + Ubuntu 26.04 LTS (resolute)
# =============================================================================
# php_source:
#   "sury"    PHP comes from packages.sury.org/php (Ondřej Surý's repository; it replaces
#             the frozen ppa:ondrej/php). Used on BOTH releases since 2.1.0:
#               24.04 — its own repositories only carry PHP 8.3, so 8.4+ need Sury.
#               26.04 — Ubuntu ships PHP 8.5 itself, but Sury carries newer 8.5 point
#                       releases and is the only source of PHP 8.6.
#   "archive" PHP comes straight from Ubuntu's OWN repositories — no third-party repo.
# archive_php_versions:
#   Branches the OS's OWN repositories carry. When packages.sury.org cannot be reached /
#   has no build / its packages fail to install, InitBox falls back to these (26.04 ->
#   PHP 8.5 from the `resolute` archive). Empty = no fallback (24.04 behaves as in 2.0.x).
# f2b_banaction:
#   Fail2Ban ban backend. 24.04 keeps iptables (unchanged from 1.x); 26.04 uses nftables,
#   which is both Ubuntu's and fail2ban 1.1's own default.
SUPPORTED_UBUNTU = {
    "24.04": {
        "codename": "noble",
        "php_source": "sury",
        "php_versions": ("8.3", "8.4", "8.5", "8.6"),
        "archive_php_versions": (),
        "default_php": "8.5",
        "f2b_banaction": "iptables-multiport",
    },
    "26.04": {
        "codename": "resolute",
        "php_source": "sury",
        "php_versions": ("8.5", "8.6"),
        "archive_php_versions": ("8.5",),
        "default_php": "8.5",
        "f2b_banaction": "nftables",
    },
}

# Every PHP branch InitBox can DETECT/offer (independent of which the current OS may
# freshly install — see SUPPORTED_UBUNTU above).
KNOWN_PHP_VERS = ("8.3", "8.4", "8.5", "8.6")

# Wait up to 5 minutes for the dpkg lock instead of failing at once. On a freshly
# provisioned VPS, unattended-upgrades / cloud-init often hold the lock for the first
# minutes, which made a bare `apt-get` die instantly with "Could not get lock".
APT_GET = "apt-get -o DPkg::Lock::Timeout=300"

# PHP packages for Ubuntu 24.04 come from Ondřej Surý's own repository. The Launchpad
# PPA (ppa:ondrej/php) is frozen / being retired ("Use https://packages.sury.org/php/
# instead") — the same repository that has always served Debian is used for Ubuntu now.
SURY_REPO_URL     = "https://packages.sury.org/php/"
SURY_KEYRING_DEB  = "https://packages.sury.org/debsuryorg-archive-keyring.deb"
SURY_APT_GPG_URL  = "https://packages.sury.org/php/apt.gpg"
SURY_KEYRING_PATH = "/usr/share/keyrings/debsuryorg-archive-keyring.gpg"
SURY_SOURCES_FILE = "/etc/apt/sources.list.d/php.sources"
# 26.04 only: Ubuntu's archive ALSO ships php8.5-*, so without a pin apt would pick
# whichever version string happens to be higher, possibly mixing both sources inside one
# PHP branch. Pinning Sury's PHP packages above the archive keeps the stack on one source.
# Same file name as InitOps, so both tools on one box never write two competing pins.
SURY_PIN_FILE     = "/etc/apt/preferences.d/initops-php-sury.pref"

# Three document roots, all able to run in PARALLEL on their own
# domain/subdomain ("3 case" layout):
#  - DEFAULT: plain Nginx+PHP landing. Always deployed first, on its own
#             domain (or bare IP). Stays up even after tools are added.
#  - UPLOADER / LOCAL_UPLOADER: each tool gets its OWN docroot AND its own
#    domain/subdomain (added later via the menu, independently), so it can
#    live at the site ROOT and produce clean URLs like
#    https://domain/uploads/xxx instead of a nested subpath. A tool's
#    domain always has to be a real hostname — only DEFAULT may fall back
#    to the bare server IP, since nginx allows only one default_server.
WEBROOT_DEFAULT        = "/var/www/initbox"
WEBROOT_UPLOADER        = "/var/www/inituploader"
WEBROOT_LOCAL_UPLOADER  = "/var/www/initlocaluploader"

INITBOX_INSTALL_URL = "https://raw.githubusercontent.com/brokensmile2103/initbox/main/setup.py"
INITBOX_BIN_PATH    = "/usr/local/bin/initbox"

UPLOADER_ZIP_URL       = "https://inithtml.com/releases/tools/init-uploader.zip"
LOCAL_UPLOADER_ZIP_URL = "https://inithtml.com/releases/tools/init-local-uploader.zip"

C_OK   = "\033[1;32m"
C_ERR  = "\033[1;31m"
C_WARN = "\033[1;33m"
C_INFO = "\033[1;36m"
C_TTL  = "\033[1;34m"
C_HL   = "\033[1;35m"
C_DIM  = "\033[1;30m"
C_END  = "\033[0m"

if os.geteuid() != 0:
    print(f"{C_ERR}[ERROR]{C_END} Root privileges required.")
    sys.exit(1)

_TTY_STREAM = None


def safe_input(prompt=""):
    """Wraps input(), but falls back to reading directly from /dev/tty if
    stdin has already hit EOF — which happens when this script is invoked
    at the end of a piped installer, e.g. `curl ... | sudo bash`. In that
    case bash's (and this subprocess's) stdin is the exhausted pipe, not
    a real terminal, so plain input() raises EOFError immediately."""
    global _TTY_STREAM
    try:
        return input(prompt)
    except EOFError:
        if _TTY_STREAM is None:
            try:
                _TTY_STREAM = open('/dev/tty', 'r')
            except OSError:
                _TTY_STREAM = False
        if not _TTY_STREAM:
            print(f"\n{C_ERR}[ERROR]{C_END} No interactive terminal available for input.")
            print("       You likely ran this via a piped installer (curl ... | sudo bash),")
            print("       which consumes stdin before the menu can read it. Instead run:")
            print("       curl -fsSL https://raw.githubusercontent.com/brokensmile2103/initbox/main/install.sh -o install.sh")
            print("       sudo bash install.sh")
            print("       Or, if already installed: sudo initbox")
            sys.exit(1)
        sys.stdout.write(prompt)
        sys.stdout.flush()
        line = _TTY_STREAM.readline()
        if line == "":
            print(f"\n{C_ERR}[ERROR]{C_END} No interactive terminal available for input.")
            sys.exit(1)
        return line.rstrip("\n")


def _read_os_release():
    """Parses /etc/os-release into a dict (values unquoted). {} if it can't be read."""
    data = {}
    try:
        with open('/etc/os-release', 'r') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, _, value = line.partition('=')
                data[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        return {}
    return data


def get_os_info():
    """Support profile of the running OS (a copy of its SUPPORTED_UBUNTU entry plus
    'version' and 'pretty'), or None when the OS is not a supported Ubuntu LTS."""
    data = _read_os_release()
    if data.get("ID") != "ubuntu":
        return None
    profile = SUPPORTED_UBUNTU.get(data.get("VERSION_ID", ""))
    if profile is None:
        return None
    info = dict(profile)
    info["version"] = data["VERSION_ID"]
    info["pretty"] = data.get("PRETTY_NAME") or f"Ubuntu {data['VERSION_ID']} LTS"
    return info


def current_os():
    """OS profile of the running system. Falls back to the 24.04 profile ONLY if called
    on an unsupported OS — check_os() aborts long before that in every real code path."""
    return get_os_info() or dict(SUPPORTED_UBUNTU["24.04"], version="24.04", pretty="Ubuntu 24.04 LTS")


def supported_php_versions():
    """PHP branches that may be freshly installed on this OS."""
    return current_os()["php_versions"]


def php_uses_sury():
    """True when PHP has to come from packages.sury.org/php, False when Ubuntu's own repos carry it."""
    return current_os()["php_source"] == "sury"


def check_os():
    """Aborts unless running on a supported Ubuntu LTS. Returns its profile (see get_os_info)."""
    data = _read_os_release()
    if not data:
        print(f"{C_ERR}[ERROR]{C_END} Cannot detect OS. /etc/os-release not found.")
        sys.exit(1)

    info = get_os_info()
    if info is None:
        detected = data.get("PRETTY_NAME") or data.get("NAME") or "unknown"
        supported = " / ".join(f"Ubuntu {v} LTS" for v in SUPPORTED_UBUNTU)
        print(f"{C_ERR}[ERROR]{C_END} Unsupported operating system: {detected}")
        print(f"       InitBox {VERSION} supports {supported}. Aborting.")
        sys.exit(1)
    return info


def _apt_has_candidate(pkg):
    """True when apt knows an INSTALLABLE candidate for `pkg`. Purely virtual package
    names return False."""
    check = subprocess.run(
        f"apt-cache policy {pkg}", shell=True,
        capture_output=True, text=True
    )
    return (
        check.returncode == 0
        and "Candidate:" in check.stdout
        and "Candidate: (none)" not in check.stdout
    )


def _ensure_universe():
    """php-fpm, certbot, fail2ban and iptables-persistent all live in Ubuntu's `universe`
    component. Practically every Ubuntu image has it enabled, but minimal/custom images
    may not — enable it instead of failing later."""
    if _apt_has_candidate("php8.5-fpm") or _apt_has_candidate("fail2ban"):
        return
    print(" -> 'universe' repository component is not enabled; enabling it...")
    run_cmd("add-apt-repository -y universe", ignore_error=True)
    run_cmd(f"{APT_GET} update")


def run_cmd(cmd, ignore_error=False):
    """Executes a system shell process silently."""
    try:
        subprocess.run(cmd, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except subprocess.CalledProcessError:
        if not ignore_error:
            print(f"{C_ERR}[ERROR]{C_END} Command failed: {cmd}")
        return False


def get_system_resources():
    """Scans hardware assets and assigns a hardware profile, used to size
    the PHP-FPM pool / OPcache — mirrors InitOps's tiering."""
    ram_mb = 0
    try:
        with open('/proc/meminfo', 'r') as f:
            for line in f:
                if 'MemTotal' in line:
                    ram_mb = int(line.split()[1]) // 1024
                    break
    except Exception:
        ram_mb = 1024

    cpu_cores = os.cpu_count() or 1

    if ram_mb < 1500:
        profile, profile_txt = "micro", "Micro (< 1.5 GB)"
    elif ram_mb < 3500:
        profile, profile_txt = "small", "Small (1.5 - 3.5 GB)"
    elif ram_mb < 6000:
        profile, profile_txt = "standard", "Standard (3.5 - 6 GB)"
    elif ram_mb < 14000:
        profile, profile_txt = "medium", "Medium (6 - 14 GB)"
    elif ram_mb < 24000:
        profile, profile_txt = "large", "Large (14 - 24 GB)"
    else:
        profile, profile_txt = "xlarge", "XLarge (24 GB+)"

    return cpu_cores, ram_mb, profile, profile_txt


def ipv6_listen_line(port=80, extra=""):
    """`listen [::]:PORT;` line for a vhost — or a comment when the kernel has no IPv6 at all
    (booted with ipv6.disable=1, some minimal VPS images / containers). nginx refuses to
    start on a [::] listener there ("Address family not supported"), which aborted the
    deploy at `nginx -t`. /proc/net/if_inet6 exists exactly when the kernel supports IPv6."""
    if os.path.exists("/proc/net/if_inet6"):
        return f"listen [::]:{port}{extra};"
    return f"# listen [::]:{port}{extra};  (IPv6 is disabled in this kernel)"


def validate_domain(prompt, default_value="_", allow_underscore=True):
    """Validates domain name input to prevent config injection."""
    domain_pattern = r'^[a-zA-Z0-9._-]+$'
    while True:
        user_input = safe_input(prompt).strip()
        if not user_input:
            return default_value
        if user_input == "_" and not allow_underscore:
            print(f"{C_ERR}[Error]{C_END} A real domain/subdomain is required here (see explanation above).")
            continue
        if user_input == "_" or re.match(domain_pattern, user_input):
            return user_input
        print(f"{C_ERR}[Error]{C_END} Invalid domain format. Use alphanumeric characters, dots, and hyphens only.")


def validate_username(prompt, default_value="admin"):
    pattern = r'^[a-zA-Z0-9_.-]{3,32}$'
    while True:
        user_input = safe_input(prompt).strip()
        if not user_input:
            return default_value
        if re.match(pattern, user_input):
            return user_input
        print(f"{C_ERR}[Error]{C_END} Use 3-32 alphanumeric characters, dots, dashes or underscores.")


def yes_no(prompt, default_yes=True):
    suffix = " [Y/n]: " if default_yes else " [y/N]: "
    while True:
        ans = safe_input(prompt + suffix).strip().lower()
        if not ans:
            return default_yes
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        print(f"{C_ERR}[Error]{C_END} Please answer y or n.")


def get_public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                ip = resp.read().decode().strip()
                if ip:
                    return ip
        except Exception:
            continue
    return "127.0.0.1"


# -------------------------------------------------------------------------
# Package installation — Nginx + PHP (+ SQLite3 if needed) + security stack
# -------------------------------------------------------------------------

def _remove_legacy_ondrej_ppa():
    """Drops the frozen ppa:ondrej/php source (and its key) plus any hand-made
    packages.sury.org entry from an older setup, so apt never sees the same repository
    twice and stops complaining that the PPA changed its Label. Safe to call on a
    machine that never had the PPA."""
    for pattern in ("/etc/apt/sources.list.d/ondrej-ubuntu-php*",
                    "/etc/apt/trusted.gpg.d/ondrej-ubuntu-php*"):
        for path in glob.glob(pattern):
            try:
                os.remove(path)
            except OSError:
                pass
    for path in ("/etc/apt/sources.list.d/php.list", "/etc/apt/sources.list.d/php-sury.list"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                if "packages.sury.org" not in f.read():
                    continue
            os.remove(path)
        except OSError:
            pass


def setup_sury_repo(codename):
    """Configures packages.sury.org/php for `codename` (the replacement for
    ppa:ondrej/php): migrates away from the old PPA, installs the signing keyring and
    writes a deb822 source. Idempotent — safe on a fresh box, on a re-run, and on a
    server that is still on the PPA. Returns True on success. Does NOT run apt update."""
    tmp_dir = tempfile.mkdtemp(prefix="sury-")
    try:
        deb_path = os.path.join(tmp_dir, "debsuryorg-archive-keyring.deb")
        keyring_ok = (
            run_cmd(f"curl -fsSLo {deb_path} {SURY_KEYRING_DEB}", ignore_error=True)
            and run_cmd(f"dpkg -i {deb_path}", ignore_error=True)
            and os.path.exists(SURY_KEYRING_PATH)
        )
        if not keyring_ok:
            # Fallback: fetch the raw repository key into the very same path.
            keyring_ok = (
                run_cmd(f"curl -fsSLo {SURY_KEYRING_PATH} {SURY_APT_GPG_URL}", ignore_error=True)
                and os.path.exists(SURY_KEYRING_PATH)
            )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if not keyring_ok:
        print(f"{C_ERR}[ERROR]{C_END} Could not install the packages.sury.org signing key.")
        print(f"       Check that this server can reach {SURY_REPO_URL}")
        return False

    # Key is in place — only now retire the frozen PPA (never leave the box with no PHP source).
    _remove_legacy_ondrej_ppa()

    try:
        with open(SURY_SOURCES_FILE, "w", encoding="utf-8") as f:
            f.write(
                "Types: deb\n"
                f"URIs: {SURY_REPO_URL}\n"
                f"Suites: {codename}\n"
                "Components: main\n"
                f"Signed-By: {SURY_KEYRING_PATH}\n"
            )
    except OSError as e:
        print(f"{C_ERR}[ERROR]{C_END} Could not write {SURY_SOURCES_FILE}: {e}")
        return False
    return True


def _sury_configured():
    """True when this machine already has the packages.sury.org/php apt source."""
    return os.path.exists(SURY_SOURCES_FILE)


def _apt_in_sury(pkg):
    """True when packages.sury.org actually publishes `pkg` for this release/arch (checked
    against the downloaded index, so an unreachable repo or a missing build both read False)."""
    res = subprocess.run(f"apt-cache madison {pkg}", shell=True, capture_output=True, text=True)
    return res.returncode == 0 and "packages.sury.org" in res.stdout


def _write_sury_pin():
    """Prefers packages.sury.org over the Ubuntu archive for PHP packages (26.04 only, where
    both carry php8.5-*). Priority 700 < 1000: never forces a downgrade of anything."""
    try:
        with open(SURY_PIN_FILE, "w", encoding="utf-8") as f:
            f.write(
                "# Managed by InitOps/InitBox: PHP packages come from packages.sury.org/php.\n"
                "# Delete this file (and /etc/apt/sources.list.d/php.sources) to go back to\n"
                "# Ubuntu's own PHP packages.\n"
                "Package: php* libphp* libapache2-mod-php*\n"
                "Pin: origin packages.sury.org\n"
                "Pin-Priority: 700\n"
            )
    except OSError as e:
        print(f"{C_WARN}[WARN]{C_END} Could not write {SURY_PIN_FILE}: {e}")


def _drop_sury_repo():
    """Removes the Sury source + pin (used when falling back to the archive)."""
    for path in (SURY_SOURCES_FILE, SURY_PIN_FILE):
        try:
            os.remove(path)
        except OSError:
            pass


def prepare_php_repo(php_ver, allow_sury=True):
    """Makes apt able to install php{php_ver}-fpm. Never exits. Returns the source that will
    be used — "sury" or "archive" — or None when no source can provide this branch.

    Sury first (packages.sury.org/php). If it cannot be set up, is unreachable, or has no
    build of this branch, fall back to the OS's own repositories when they carry the branch
    (26.04 -> PHP 8.5). A Sury source added by THIS call is removed again on fallback, so a
    broken third-party repo is never left behind; a pre-existing one is left untouched."""
    os_info = current_os()
    archive_vers = os_info.get("archive_php_versions", ())
    fpm = f"php{php_ver}-fpm"
    had_sury = _sury_configured()

    if os_info["php_source"] != "sury":
        return "archive" if _apt_has_candidate(fpm) else None

    if allow_sury:
        print(f" -> {os_info['pretty']}: PHP {php_ver} from packages.sury.org/php.")
        if setup_sury_repo(os_info["codename"]):
            if archive_vers:
                _write_sury_pin()
            if not run_cmd(f"{APT_GET} update", ignore_error=True):
                print(f"{C_WARN}[WARN]{C_END} 'apt-get update' reported errors (one of the sources is failing).")
            if _apt_in_sury(fpm):
                return "sury"
            print(f"{C_WARN}[WARN]{C_END} packages.sury.org/php has no {fpm} for "
                  f"{os_info['codename']} on this architecture (or could not be reached).")
        if not archive_vers and _apt_has_candidate(fpm):
            # 24.04 + an older, still-working Sury/PPA setup: keep the 2.0.x behaviour.
            return "sury"

    if php_ver in archive_vers:
        print(f"{C_WARN} -> Falling back to PHP {php_ver} from Ubuntu's own repositories.{C_END}")
        if not had_sury and _sury_configured():
            _drop_sury_repo()
        run_cmd(f"{APT_GET} update", ignore_error=True)
        if _apt_has_candidate(fpm):
            return "archive"
        print(f"{C_ERR}[ERROR]{C_END} {fpm} has no installable candidate in the Ubuntu repositories either.")
        print("       Check your network / apt sources (the 'universe' component must be enabled).")
    return None


def _php_package_list(v, need_sqlite):
    """Builds the full apt package string for one PHP branch (packages.sury.org/php, or on
    26.04 the Ubuntu-archive fallback — same package names in both).

    Packages that are not separate .debs on every branch are availability-checked instead
    of assumed: php{v}-opcache no longer exists from PHP 8.5 on (OPcache is compiled into
    core), so it is skipped without aborting the whole apt transaction.
    """
    php_core = f"php{v}-fpm php{v}-cli php{v}-gd php{v}-mbstring php{v}-curl php{v}-xml php{v}-zip"

    if not _apt_has_candidate(f"php{v}-opcache"):
        print(f" -> Skipping php{v}-opcache: OPcache is built into PHP core since 8.5.")
    else:
        php_core += f" php{v}-opcache"

    if need_sqlite:
        php_core += f" php{v}-sqlite3"

    return php_core


def install_packages(php_ver=None, need_sqlite=False):
    """Installs Nginx + PHP + security stack. Returns (php_ver, php_source) actually
    installed — php_ver can differ from the request when 26.04 had to fall back from
    PHP 8.6 (Sury only) to PHP 8.5 from Ubuntu's own repositories."""
    os_info = current_os()
    if php_ver is None:
        php_ver = os_info["default_php"]
    if php_ver not in os_info["php_versions"]:
        print(f"{C_ERR}[ERROR]{C_END} PHP {php_ver} is not available on {os_info['pretty']}. "
              f"Supported here: {', '.join(os_info['php_versions'])}.")
        sys.exit(1)
    archive_vers = os_info.get("archive_php_versions", ())
    had_sury = _sury_configured()

    print(f"\n{C_OK}[*] Installing Nginx + PHP {php_ver} stack (+ Firewall, Fail2Ban, Certbot)...{C_END}")
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    os.environ["NEEDRESTART_MODE"] = "a"   # never stop at the needrestart prompt on an unattended install

    run_cmd(f"{APT_GET} update")
    run_cmd(f"{APT_GET} install -y software-properties-common curl unzip ca-certificates lsb-release")
    _ensure_universe()

    run_cmd("echo iptables-persistent iptables-persistent/autosave_v4 boolean true | debconf-set-selections")
    run_cmd("echo iptables-persistent iptables-persistent/autosave_v6 boolean true | debconf-set-selections")

    src = prepare_php_repo(php_ver)
    if src is None and archive_vers and php_ver not in archive_vers:
        # e.g. PHP 8.6 on 26.04 while packages.sury.org is unreachable: the distro branch
        # is a working server today, which beats an aborted deploy.
        fallback = archive_vers[-1]
        print(f"{C_WARN}[WARN]{C_END} PHP {php_ver} is only available from packages.sury.org/php, "
              f"which failed. Falling back to PHP {fallback}.")
        php_ver = fallback
        src = prepare_php_repo(php_ver, allow_sury=False)
    if src is None:
        print(f"{C_ERR}[ERROR]{C_END} php{php_ver}-fpm has no installable candidate.")
        print(f"       Run '{APT_GET} update' and 'apt-cache policy php{php_ver}-fpm' to see why.")
        sys.exit(1)

    def _pkgs(ver):
        return (
            f"nginx "
            f"{_php_package_list(ver, need_sqlite)} "
            f"certbot python3-certbot-nginx "
            f"fail2ban iptables iptables-persistent"
        )

    packages = _pkgs(php_ver)
    ok = run_cmd(f"{APT_GET} install -y {packages}", ignore_error=True)

    if not ok and src == "sury" and archive_vers and not had_sury:
        # Sury's packages did not install (half-published build, dependency clash ...).
        # Retry once with the distro's own PHP before giving up.
        fallback = php_ver if php_ver in archive_vers else archive_vers[-1]
        print(f"{C_WARN}[WARN]{C_END} Installing PHP {php_ver} from packages.sury.org/php failed. "
              f"Retrying with PHP {fallback} from Ubuntu's own repositories...")
        _drop_sury_repo()
        php_ver = fallback
        src = prepare_php_repo(php_ver, allow_sury=False)
        if src:
            packages = _pkgs(php_ver)
            ok = run_cmd(f"{APT_GET} install -y {packages}", ignore_error=True)

    v = php_ver
    if not ok:
        print(f"{C_ERR}[ERROR]{C_END} Failed to install Nginx/PHP {v} packages.")
        if src == "sury":
            print(f"       packages.sury.org/php may not have fully built all PHP {v} extensions yet")
            print(f"       for this Ubuntu release/architecture. Try 'apt-cache policy php{v}-fpm'")
            print(f"       to check package availability, or pick a different PHP version.")
        else:
            print(f"       Ubuntu's repositories could not satisfy the package set for PHP {v}.")
            print("       Make sure the 'universe' component is enabled and run 'apt-get update'.")
        print(f"       To see the exact apt error, run:  {APT_GET} install -y {packages}")
        sys.exit(1)

    src_txt = "packages.sury.org/php" if src == "sury" else "Ubuntu's own repositories"
    print(f"{C_OK} -> Nginx + PHP {v} ({src_txt}) + security packages deployed successfully.{C_END}")
    return v, src


def setup_firewall():
    print(f"{C_OK}[*] Configuring Iptables Firewall...{C_END}")
    run_cmd("iptables -I INPUT -p tcp --dport 22 -j ACCEPT")   # SSH
    run_cmd("iptables -I INPUT -p tcp --dport 80 -j ACCEPT")   # HTTP
    run_cmd("iptables -I INPUT -p tcp --dport 443 -j ACCEPT")  # HTTPS

    run_cmd("netfilter-persistent save")
    run_cmd("systemctl enable netfilter-persistent", ignore_error=True)
    print(f"{C_OK} -> Firewall ports (22, 80, 443) secured and saved.{C_END}")


def build_fail2ban_conf(os_info=None):
    """Content of /etc/fail2ban/jail.local for the given OS.

    24.04 -> byte-for-byte the 1.x configuration (iptables action, distro-provided
             %(sshd_backend)s).
    26.04 -> nftables action + the systemd/journald backend for sshd. Ubuntu 26.04 logs
             sshd to the journal only (there is no /var/log/auth.log), and fail2ban
             1.1.0's Debian defaults already use exactly these two settings — repeated
             here so this file stays self-contained. Nginx jails are untouched: nginx's
             own error.log/access.log paths don't change between releases.
    """
    os_info = os_info or current_os()
    nginx_jails = (
        "\n[nginx-http-auth]\n"
        "enabled = true\n"
        "port = http,https\n"
        "logpath = /var/log/nginx/error.log\n\n"
        "[nginx-botsearch]\n"
        "enabled = true\n"
        "port = http,https\n"
        "logpath = /var/log/nginx/access.log\n"
    )
    if os_info["f2b_banaction"] == "nftables":
        return (
            "[DEFAULT]\n"
            "bantime = 3600\n"
            "findtime = 600\n"
            "maxretry = 5\n"
            "banaction = nftables\n"
            "banaction_allports = nftables[type=allports]\n\n"
            "[sshd]\n"
            "enabled = true\n"
            "port = ssh\n"
            "backend = systemd\n"
            + nginx_jails
        )
    return (
        "[DEFAULT]\n"
        "bantime = 3600\n"
        "findtime = 600\n"
        "maxretry = 5\n"
        f"banaction = {os_info['f2b_banaction']}\n\n"
        "[sshd]\n"
        "enabled = true\n"
        "port = ssh\n"
        "logpath = %(sshd_log)s\n"
        "backend = %(sshd_backend)s\n"
        + nginx_jails
    )


def setup_fail2ban():
    print(f"{C_OK}[*] Configuring Fail2Ban...{C_END}")

    os_info = current_os()
    pkgs = "fail2ban"
    if os_info["f2b_banaction"] == "nftables":
        pkgs += " nftables"   # the ban action shells out to `nft`
    run_cmd(f"{APT_GET} install -y {pkgs}", ignore_error=True)

    with open('/etc/fail2ban/jail.local', 'w') as f:
        f.write(build_fail2ban_conf(os_info))

    run_cmd("systemctl enable fail2ban", ignore_error=True)
    run_cmd("systemctl restart fail2ban", ignore_error=True)

    print(f"{C_OK} -> Fail2Ban active: SSH + Nginx brute-force/bot protection enabled.{C_END}")


def issue_ssl_certificate(domain, already_issued=False):
    """Runs certbot for a single domain. Returns True on success.

    --keep-until-expiring: when a valid certificate already exists, certbot does NOT request
    a new one from Let's Encrypt — it only re-installs it into the nginx config. This is
    what keeps HTTPS alive after InitBox rewrites the vhost file (see _apply_ssl)."""
    if already_issued and os.path.isdir(f"/etc/letsencrypt/live/{domain}"):
        print(f"\n{C_OK}[*] Re-applying the existing SSL certificate for {domain}...{C_END}")
        # `certbot install` only deploys the certificate already on disk into nginx — no
        # ACME/Let's Encrypt traffic at all, so it works even when LE is unreachable or
        # rate-limited. Falls through to the full run below if it fails.
        reinstall = subprocess.run(
            f"certbot install --nginx --cert-name {domain} -d {domain} --redirect --non-interactive",
            shell=True
        )
        if reinstall.returncode == 0:
            print(f"{C_OK} -> HTTPS restored for {domain}.{C_END}")
            return True
        print(f"{C_WARN} -> Re-install failed; running a full certbot pass for {domain}...{C_END}")
    elif already_issued:
        print(f"\n{C_OK}[*] Re-applying the SSL certificate for {domain}...{C_END}")
    else:
        print(f"\n{C_OK}[*] Requesting SSL certificate for {domain} via Certbot...{C_END}")
        print("    (Make sure DNS is already pointing to this server.)\n")

    result = subprocess.run(
        f"certbot --nginx -d {domain} --non-interactive --agree-tos "
        f"--register-unsafely-without-email --redirect --keep-until-expiring",
        shell=True
    )

    if result.returncode == 0:
        print(f"{C_OK} -> SSL certificate issued and Nginx configured for HTTPS.{C_END}")
        run_cmd("systemctl enable certbot.timer", ignore_error=True)
        return True

    print(f"{C_WARN}[WARNING]{C_END} Certbot failed to issue SSL for {domain} (DNS might not be propagated yet).")
    print(f"  That site remains reachable over HTTP. Once DNS is correct, retry manually:")
    print(f"  certbot --nginx -d {domain}")
    return False


# -------------------------------------------------------------------------
# PHP upload limits + performance tuning (mirrors InitOps's approach)
# -------------------------------------------------------------------------

def write_php_tuning(php_ver, profile, ram_mb):
    print(f"{C_OK}[*] Applying PHP upload limits + performance tuning ({profile})...{C_END}")

    OS_RESERVED_MB = {"micro": 300, "small": 400, "standard": 512,
                       "medium": 512, "large": 768, "xlarge": 1024}
    OPC_MEM_MB = {"micro": 96, "small": 192, "standard": 256,
                  "medium": 384, "large": 512, "xlarge": 512}
    MEM_LIMIT = {"micro": "256M", "small": "256M", "standard": "384M",
                 "medium": "512M", "large": "512M", "xlarge": "1024M"}
    MC_FLOOR = {"micro": 3, "small": 5, "standard": 10,
                "medium": 12, "large": 24, "xlarge": 48}
    MC_CAP = {"micro": 4, "small": 8, "standard": 16,
              "medium": 36, "large": 64, "xlarge": 128}

    php_avail_mb = max(256, ram_mb - OS_RESERVED_MB[profile] - OPC_MEM_MB[profile])
    AVG_WORKER_MB = 90  # image-processing workers run heavier than plain PHP
    max_children = max(MC_FLOOR[profile], min(php_avail_mb // AVG_WORKER_MB, MC_CAP[profile]))
    start_servers = 1 if profile == "micro" else max(2, max_children // 4)
    min_spare = start_servers
    max_spare = max(start_servers + 1, max_children // 2)
    pm_max_requests = 300 if profile in ("micro", "small") else 500

    fpm_pool_conf = f"/etc/php/{php_ver}/fpm/pool.d/z_custom_pm.conf"
    fpm_conf = (
        "[www]\npm = dynamic\n"
        f"pm.max_children = {max_children}\n"
        f"pm.start_servers = {start_servers}\n"
        f"pm.min_spare_servers = {min_spare}\n"
        f"pm.max_spare_servers = {max_spare}\n"
        f"pm.max_requests = {pm_max_requests}\n"
        "pm.process_idle_timeout = 10s\n"
    )
    if profile not in ("micro", "small"):
        fpm_conf += "listen.backlog = 1024\n"

    with open(fpm_pool_conf, 'w') as f:
        f.write(fpm_conf)

    # Upload/runtime limits — large media uploads need generous body size,
    # execution time (image conversion / WebP encoding is not instant), and
    # a raised memory ceiling for PHP-GD to decode big source photos.
    php_ini_dropin = f"/etc/php/{php_ver}/fpm/conf.d/99-initbox-uploads.ini"
    php_tuning = (
        f"memory_limit = {MEM_LIMIT[profile]}\n"
        "post_max_size = 512M\n"
        "upload_max_filesize = 512M\n"
        "max_file_uploads = 200\n"
        "max_execution_time = 300\n"
        "max_input_time = 300\n"
        "max_input_vars = 3000\n"
        "default_socket_timeout = 300\n"
        "expose_php = Off\n"
        "realpath_cache_size = 4096k\n"
        "realpath_cache_ttl = 600\n"
    )
    with open(php_ini_dropin, 'w') as f:
        f.write(php_tuning)

    opc_mem = OPC_MEM_MB[profile]
    if profile == "micro":
        opc_strings, opc_files = 16, 20000
    elif profile == "small":
        opc_strings, opc_files = 24, 30000
    elif profile == "standard":
        opc_strings, opc_files = 32, 40000
    elif profile == "medium":
        opc_strings, opc_files = 48, 60000
    else:
        opc_strings, opc_files = 64, 80000

    opcache_ini_dropin = f"/etc/php/{php_ver}/fpm/conf.d/98-initbox-opcache.ini"
    opcache_tuning = (
        "; InitBox OPcache tuning (per hardware profile)\n"
        "opcache.enable = 1\n"
        f"opcache.memory_consumption = {opc_mem}\n"
        f"opcache.interned_strings_buffer = {opc_strings}\n"
        f"opcache.max_accelerated_files = {opc_files}\n"
        "opcache.max_wasted_percentage = 10\n"
        "opcache.validate_timestamps = 1\n"
        "opcache.revalidate_freq = 60\n"
        "opcache.save_comments = 1\n"
        "opcache.jit = off\n"
        "opcache.jit_buffer_size = 0\n"
    )
    with open(opcache_ini_dropin, 'w') as f:
        f.write(opcache_tuning)

    run_cmd(f"systemctl restart php{php_ver}-fpm", ignore_error=True)
    print(f"{C_OK} -> PHP tuned: 512M uploads, 300s execution/input time, "
          f"{MEM_LIMIT[profile]} memory limit, OPcache on, pm.max_children={max_children}.{C_END}")


# -------------------------------------------------------------------------
# Nginx global (nginx.conf) tuning — worker/connection/buffer sizing scaled
# by hardware profile, mirroring InitOps's approach, adapted for a media/
# upload-heavy workload (bigger client_max_body_size + fastcgi buffers,
# no gzip attempted on already-compressed image mime types).
# -------------------------------------------------------------------------

def write_nginx_conf_tuning(profile):
    print(f"{C_OK}[*] Applying Nginx global performance tuning ({profile})...{C_END}")

    nginx_base = (
        "user www-data;\n"
        "worker_processes auto;\n"
        "worker_cpu_affinity auto;\n"
        "pid /run/nginx.pid;\n"
        "error_log /var/log/nginx/error.log crit;\n"
        "include /etc/nginx/modules-enabled/*.conf;\n"
    )

    # client_max_body_size fixed at 512M across every tier per the deploy
    # requirement (this is a media/storage server — uploads are the point).
    # fastcgi buffers scale up with the profile since bigger boxes handle
    # more concurrent image-processing responses without spilling to disk.
    if profile == "micro":
        nginx_events  = "worker_rlimit_nofile 16384;\nevents { worker_connections 1024; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 128k; client_header_buffer_size 16k;\n"
            "    large_client_header_buffers 4 32k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 16 16k; fastcgi_buffer_size 32k; fastcgi_busy_buffers_size 64k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 15; keepalive_requests 10000;\n"
        nginx_file_cache = "    open_file_cache max=10000 inactive=30s; open_file_cache_valid 60s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"
    elif profile == "small":
        nginx_events  = "worker_rlimit_nofile 65535;\nevents { worker_connections 4096; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 256k; client_header_buffer_size 32k;\n"
            "    large_client_header_buffers 4 64k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 32 16k; fastcgi_buffer_size 32k; fastcgi_busy_buffers_size 64k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 20; keepalive_requests 20000;\n"
        nginx_file_cache = "    open_file_cache max=50000 inactive=30s; open_file_cache_valid 60s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"
    elif profile == "standard":
        nginx_events  = "worker_rlimit_nofile 65535;\nevents { worker_connections 4096; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 512k; client_header_buffer_size 64k;\n"
            "    large_client_header_buffers 4 128k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 32 32k; fastcgi_buffer_size 64k; fastcgi_busy_buffers_size 128k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 25; keepalive_requests 50000;\n"
        nginx_file_cache = "    open_file_cache max=100000 inactive=30s; open_file_cache_valid 60s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"
    elif profile == "medium":
        nginx_events  = "worker_rlimit_nofile 100000;\nevents { worker_connections 8192; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 1m; client_header_buffer_size 64k;\n"
            "    large_client_header_buffers 4 256k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 64 32k; fastcgi_buffer_size 64k; fastcgi_busy_buffers_size 256k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 30; keepalive_requests 100000;\n"
        nginx_file_cache = "    open_file_cache max=200000 inactive=20s; open_file_cache_valid 30s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"
    elif profile == "large":
        nginx_events  = "worker_rlimit_nofile 200000;\nevents { worker_connections 16384; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 1m; client_header_buffer_size 128k;\n"
            "    large_client_header_buffers 4 512k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 64 64k; fastcgi_buffer_size 128k; fastcgi_busy_buffers_size 512k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 30; keepalive_requests 200000;\n"
        nginx_file_cache = "    open_file_cache max=350000 inactive=20s; open_file_cache_valid 30s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"
    else:  # xlarge
        nginx_events  = "worker_rlimit_nofile 300000;\nevents { worker_connections 16384; use epoll; multi_accept on; }\n"
        nginx_buffers = (
            "    client_body_buffer_size 1m; client_header_buffer_size 128k;\n"
            "    large_client_header_buffers 4 512k; client_max_body_size 512m;\n"
            "    fastcgi_buffering on; fastcgi_buffers 64 64k; fastcgi_buffer_size 128k; fastcgi_busy_buffers_size 512k;\n"
            "    fastcgi_connect_timeout 60; fastcgi_send_timeout 300; fastcgi_read_timeout 300;\n"
        )
        nginx_keepalive  = "    keepalive_timeout 30; keepalive_requests 200000;\n"
        nginx_file_cache = "    open_file_cache max=500000 inactive=30s; open_file_cache_valid 60s; open_file_cache_min_uses 2; open_file_cache_errors on;\n"

    nginx_http = (
        "http {\n"
        "    limit_conn_zone $binary_remote_addr zone=conn_limit_per_ip:10m;\n"
        "    limit_req_zone $binary_remote_addr zone=req_limit_per_ip:10m rate=30r/s;\n"
        "    sendfile on; tcp_nopush on; tcp_nodelay on;\n"
        "    types_hash_max_size 2048; server_tokens off;\n"
        "    reset_timedout_connection on;\n"
        "    include /etc/nginx/mime.types; default_type application/octet-stream;\n"
        "    access_log off;\n"
        "    ssl_protocols TLSv1.2 TLSv1.3; ssl_prefer_server_ciphers on;\n"
        "    ssl_session_cache shared:SSL:10m; ssl_session_timeout 10m;\n"
        + nginx_keepalive
        + nginx_file_cache
        # Text/JSON/SVG/font types only — the uploaded media itself (webp/
        # jpg/png/gif) is already compressed, so gzip is skipped for those
        # mime types to avoid burning CPU for zero size benefit.
        + "    gzip on; gzip_static on; gzip_vary on; gzip_proxied any;\n"
        "    gzip_comp_level 5; gzip_min_length 1024; gzip_http_version 1.1;\n"
        "    gzip_types text/plain text/css application/json application/javascript\n"
        "               application/xml image/svg+xml font/ttf font/otf application/font-woff2;\n"
        + nginx_buffers
        + "    include /etc/nginx/conf.d/*.conf;\n"
        "    include /etc/nginx/sites-enabled/*;\n"
        "}\n"
    )

    with open('/etc/nginx/nginx.conf', 'w') as f:
        f.write(nginx_base + nginx_events + nginx_http)

    print(f"{C_OK} -> Nginx tuned: 512M body size, sized worker/fastcgi buffers, gzip, file cache.{C_END}")


# -------------------------------------------------------------------------
# Downloading the optional tools (always latest, cache-busted)
# -------------------------------------------------------------------------

def download_zip(base_url, label):
    ts = int(time.time())
    url = f"{base_url}?_={ts}"
    dest = os.path.join(tempfile.gettempdir(), f"initbox_{secrets.token_hex(4)}.zip")

    print(f"{C_OK}[*] Downloading latest {label}...{C_END}")
    ok = run_cmd(
        f'curl -fsSL -H "Cache-Control: no-cache" -H "Pragma: no-cache" "{url}" -o "{dest}"',
        ignore_error=True
    )
    if not ok or not os.path.exists(dest) or os.path.getsize(dest) == 0:
        print(f"{C_ERR}[ERROR]{C_END} Failed to download {label}. Check network connectivity to inithtml.com.")
        sys.exit(1)

    return dest


def extract_tool_zip(zip_path, marker_file, dest_dir):
    """Extracts a zip that may or may not contain a single wrapper folder,
    locates the folder that actually holds the app (identified by marker_file),
    and places its contents directly into dest_dir (the app's own docroot)."""
    tmp_extract = tempfile.mkdtemp(prefix="initbox_extract_")
    try:
        with zipfile.ZipFile(zip_path, 'r') as zf:
            zf.extractall(tmp_extract)

        app_root = None
        for root, _dirs, files in os.walk(tmp_extract):
            if marker_file in files:
                app_root = root
                break

        if not app_root:
            print(f"{C_ERR}[ERROR]{C_END} Could not locate {marker_file} inside the downloaded archive.")
            sys.exit(1)

        if os.path.exists(dest_dir):
            shutil.rmtree(dest_dir)
        shutil.move(app_root, dest_dir)
    finally:
        shutil.rmtree(tmp_extract, ignore_errors=True)
        if os.path.exists(zip_path):
            os.remove(zip_path)


# -------------------------------------------------------------------------
# Init Uploader (remote/API uploader) — deployed as its OWN site root so
# BASE_URL + '/uploads/...' resolves at the domain root, not under a subpath.
# -------------------------------------------------------------------------

def deploy_init_uploader(webroot, base_url, require_https=False):
    zip_path = download_zip(UPLOADER_ZIP_URL, "Init Uploader")
    extract_tool_zip(zip_path, "init-uploader.php", webroot)

    config_path = os.path.join(webroot, "init-uploader.php")
    with open(config_path, 'r') as f:
        content = f.read()

    api_key    = secrets.token_hex(24)
    secret_key = secrets.token_hex(24)

    content = re.sub(
        r"define\('API_KEY',\s*'[^']*'\);",
        f"define('API_KEY',          '{api_key}');",
        content
    )
    content = re.sub(
        r"define\('SECRET_KEY',\s*'[^']*'\);",
        f"define('SECRET_KEY',       '{secret_key}');",
        content
    )
    # Explicitly keep static API-key auth — HMAC stays disabled.
    content = re.sub(
        r"define\('USE_HMAC_AUTH',\s*(true|false)\);",
        "define('USE_HMAC_AUTH',    false);",
        content
    )
    # BASE_URL is the site root itself (this tool owns its own domain/docroot),
    # so the app's own "/uploads" suffix lands at https://domain/uploads/...
    content = re.sub(
        r"define\('BASE_URL',\s*'[^']*'\);",
        f"define('BASE_URL',         '{base_url}');",
        content
    )
    https_flag = "true" if require_https else "false"
    content = re.sub(
        r"define\('REQUIRE_HTTPS',\s*(true|false)\);",
        f"define('REQUIRE_HTTPS',  {https_flag});",
        content
    )

    with open(config_path, 'w') as f:
        f.write(content)

    os.makedirs(os.path.join(webroot, "uploads"), exist_ok=True)
    return api_key


def switch_uploader_to_https(webroot, domain):
    """After certbot succeeds, point Init Uploader's BASE_URL at https and
    re-enable the HTTPS requirement it ships with by default."""
    set_uploader_base_url(webroot, domain, https=True)


def set_uploader_base_url(webroot, domain, https):
    """Points Init Uploader's BASE_URL at http(s)://domain and sets REQUIRE_HTTPS to match.
    (2.0.x only did this after a SUCCESSFUL certbot run, so changing the uploader's domain
    while DNS was not ready yet left BASE_URL on the OLD domain.)"""
    config_path = os.path.join(webroot, "init-uploader.php")
    if not os.path.exists(config_path):
        return
    with open(config_path, 'r') as f:
        content = f.read()

    scheme = "https" if https else "http"
    content = re.sub(
        r"define\('BASE_URL',\s*'[^']*'\);",
        f"define('BASE_URL',         '{scheme}://{domain}');",
        content
    )
    content = re.sub(
        r"define\('REQUIRE_HTTPS',\s*(true|false)\);",
        f"define('REQUIRE_HTTPS',  {'true' if https else 'false'});",
        content
    )

    with open(config_path, 'w') as f:
        f.write(content)


# -------------------------------------------------------------------------
# Init Local Uploader — also deployed as its own site root. Its BASE_URL is
# derived dynamically at runtime from SCRIPT_NAME, so as long as index.php
# sits at the domain root, https://domain/uploads/xxx falls out automatically
# with no config edit needed.
# -------------------------------------------------------------------------

def hash_password_via_php(php_ver, plain_password):
    result = subprocess.run(
        [f"php{php_ver}", "-r", "echo password_hash($argv[1], PASSWORD_DEFAULT);", "--", plain_password],
        capture_output=True, text=True
    )
    if result.returncode != 0 or not result.stdout.strip():
        print(f"{C_ERR}[ERROR]{C_END} Failed to hash password via PHP CLI.")
        sys.exit(1)
    return result.stdout.strip()


def deploy_init_local_uploader(webroot, php_ver, username):
    zip_path = download_zip(LOCAL_UPLOADER_ZIP_URL, "Init Local Uploader")
    extract_tool_zip(zip_path, "index.php", webroot)

    config_path = os.path.join(webroot, "includes", "config.php")
    with open(config_path, 'r') as f:
        content = f.read()

    plain_password = secrets.token_urlsafe(12)
    hashed_password = hash_password_via_php(php_ver, plain_password)
    escaped_hash = hashed_password.replace('\\', '\\\\').replace("'", "\\'")

    content = re.sub(
        r"define\('IU_USERNAME',\s*'[^']*'\);",
        f"define('IU_USERNAME', '{username}');",
        content
    )
    content = re.sub(
        r"define\('IU_PASSWORD',\s*'[^']*'\);",
        f"define('IU_PASSWORD', '{escaped_hash}');",
        content
    )

    with open(config_path, 'w') as f:
        f.write(content)

    os.makedirs(os.path.join(webroot, "data"), exist_ok=True)
    os.makedirs(os.path.join(webroot, "uploads"), exist_ok=True)
    return plain_password


# -------------------------------------------------------------------------
# Nginx — one server block per active site, each site's own docroot at "/"
# -------------------------------------------------------------------------

def _server_block(domain, docroot, php_ver, kind, is_default_server=False):
    server_name = domain if domain != '_' else '_'
    listen_default = " default_server" if is_default_server else ""

    # /uploads/ is served straight from disk: browser/CDN caching (30 days — not "immutable",
    # in case a tool ever re-uses a file name), no access log, no PHP execution ever. ^~ makes
    # this prefix win over the generic `\.php$` handler; the nested deny keeps scripts
    # dropped into uploads from even being downloaded.
    uploads_block = (
        "\n    location ^~ /uploads/ {\n"
        "        location ~* \\.(?:php\\d?|phtml|phar)$ { deny all; }\n"
        "        try_files $uri =404;\n"
        "        expires 30d;\n"
        "        add_header Cache-Control \"public\";\n"
        "        add_header X-Content-Type-Options \"nosniff\";\n"
        "        access_log off;\n"
        "        log_not_found off;\n"
        "    }\n"
    )
    deny_extra = ""
    if kind == "local_uploader":
        deny_extra += (
            "\n    location ^~ /data/ { deny all; }\n"
            "    location ^~ /includes/ { deny all; }\n"
            + uploads_block
        )
    elif kind == "uploader":
        deny_extra += uploads_block

    return f"""server {{
    listen 80{listen_default};
    {ipv6_listen_line(80, listen_default)}
    server_name {server_name};
    root {docroot};
    index index.php index.html;
    client_max_body_size 512M;

    location / {{
        try_files $uri $uri/ =404;
    }}

    location ~ \\.php$ {{
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php{php_ver}-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
        fastcgi_read_timeout 300;
        fastcgi_hide_header X-Powered-By;
    }}

    location ~ /\\.(?:ht|git|svn) {{ deny all; }}
{deny_extra}}}"""


def write_nginx_vhost(sites):
    """sites: list of dicts {domain, docroot, kind ('default'|'uploader'|'local_uploader'), php_ver}"""
    blocks = []
    default_assigned = False
    for site in sites:
        is_default = (site["domain"] == "_") and not default_assigned
        if is_default:
            default_assigned = True
        blocks.append(_server_block(site["domain"], site["docroot"], site["php_ver"], site["kind"], is_default))

    vhost = "\n\n".join(blocks)

    with open('/etc/nginx/sites-available/initbox', 'w') as f:
        f.write(vhost + "\n")

    if os.path.exists('/etc/nginx/sites-enabled/default'):
        os.remove('/etc/nginx/sites-enabled/default')
    if not os.path.exists('/etc/nginx/sites-enabled/initbox'):
        os.symlink('/etc/nginx/sites-available/initbox', '/etc/nginx/sites-enabled/initbox')

    check = subprocess.run("nginx -t", shell=True, capture_output=True)
    if check.returncode != 0:
        print(f"{C_ERR}[ERROR]{C_END} Nginx config test failed:")
        print(check.stderr.decode())
        sys.exit(1)

    run_cmd("systemctl reload nginx")
    run_cmd("systemctl enable nginx", ignore_error=True)


def finalize_permissions(webroots):
    for wr in webroots:
        os.makedirs(wr, exist_ok=True)
        run_cmd(f"chown -R www-data:www-data {wr}")
        run_cmd(f"find {wr} -type d -exec chmod 755 {{}} +")
        run_cmd(f"find {wr} -type f -exec chmod 644 {{}} +")

    local_data = os.path.join(WEBROOT_LOCAL_UPLOADER, "data")
    if os.path.isdir(local_data):
        run_cmd(f"chmod 750 {local_data}", ignore_error=True)


def ensure_default_landing():
    os.makedirs(WEBROOT_DEFAULT, exist_ok=True)
    index_path = os.path.join(WEBROOT_DEFAULT, "index.html")
    if not os.path.exists(index_path):
        with open(index_path, 'w') as f:
            f.write("<h1>InitBox</h1><p>Nginx + PHP stack is running.</p>")


# -------------------------------------------------------------------------
# Deploy flow
# -------------------------------------------------------------------------

def _load_state():
    with open(LOCK_FILE) as f:
        return json.load(f)


def _save_state(state):
    with open(LOCK_FILE, 'w') as f:
        json.dump(state, f, indent=2)


def _webroot_for(kind):
    return {"default": WEBROOT_DEFAULT, "uploader": WEBROOT_UPLOADER,
            "local_uploader": WEBROOT_LOCAL_UPLOADER}[kind]


def _sites_list(state):
    """state['sites'] is stored as a dict keyed by kind for easy merging;
    this returns it as an ordered list for write_nginx_vhost()."""
    order = ["default", "uploader", "local_uploader"]
    sites_dict = state.get("sites", {})
    return [sites_dict[k] for k in order if k in sites_dict]


def _provision_default_site(sites, old_default, want_default, php_ver):
    """Adds/updates/removes the Default site entry in `sites` (in place)."""
    if want_default:
        if old_default:
            sites["default"] = {**old_default, "php_ver": php_ver}
        else:
            print(f"\n{C_TTL}--- Domain (Default Site) ---{C_END}")
            domain_default = validate_domain("-> Domain for Default Site [Default: _ / direct IP]: ")
            ensure_default_landing()
            sites["default"] = {"kind": "default", "domain": domain_default, "docroot": WEBROOT_DEFAULT, "php_ver": php_ver}
    else:
        if old_default and os.path.exists(WEBROOT_DEFAULT):
            shutil.rmtree(WEBROOT_DEFAULT, ignore_errors=True)
        sites.pop("default", None)


def _provision_uploader_site(sites, old_uploader, want_uploader, php_ver, ssl_results):
    """Adds/reinstalls/removes the Init Uploader site entry in `sites`
    (in place). Returns (api_key_or_None, changed: bool)."""
    if not want_uploader:
        if old_uploader and os.path.exists(WEBROOT_UPLOADER):
            shutil.rmtree(WEBROOT_UPLOADER, ignore_errors=True)
        sites.pop("uploader", None)
        return None, False

    if old_uploader:
        reinstall = yes_no(
            f"-> Init Uploader already on {old_uploader['domain']}. Reinstall latest / rotate API key?",
            default_yes=False
        )
        sites["uploader"] = {**old_uploader, "php_ver": php_ver}
        if not reinstall:
            return None, False
        require_https = ssl_results.get(old_uploader["domain"], False)
        api_key = deploy_init_uploader(
            WEBROOT_UPLOADER, old_uploader.get("base_url", f"http://{old_uploader['domain']}"), require_https
        )
        return api_key, True

    print(f"\n{C_TTL}--- Domain (Init Uploader) ---{C_END}")
    print(" Needs its own real domain/subdomain (e.g. cdn.site.com) so it can")
    print(" own the site root and produce clean /uploads/xxx links.")
    domain_up = validate_domain("-> Domain for Init Uploader (required, real domain): ", allow_underscore=False)
    base_url = f"http://{domain_up}"
    api_key = deploy_init_uploader(WEBROOT_UPLOADER, base_url)
    sites["uploader"] = {"kind": "uploader", "domain": domain_up, "docroot": WEBROOT_UPLOADER,
                          "php_ver": php_ver, "base_url": base_url}
    return api_key, True


def _provision_local_uploader_site(sites, old_local, want_local, php_ver, local_username):
    """Adds/reinstalls/removes the Init Local Uploader site entry in `sites`
    (in place). Returns (password_or_None, changed: bool)."""
    if not want_local:
        if old_local and os.path.exists(WEBROOT_LOCAL_UPLOADER):
            shutil.rmtree(WEBROOT_LOCAL_UPLOADER, ignore_errors=True)
        sites.pop("local_uploader", None)
        return None, False

    if old_local:
        reinstall = yes_no(
            f"-> Init Local Uploader already on {old_local['domain']}. Reinstall latest / reset password?",
            default_yes=False
        )
        sites["local_uploader"] = {**old_local, "php_ver": php_ver}
        if not reinstall:
            return None, False
        password = deploy_init_local_uploader(WEBROOT_LOCAL_UPLOADER, php_ver, local_username)
        return password, True

    print(f"\n{C_TTL}--- Domain (Init Local Uploader) ---{C_END}")
    print(" Also needs its own real domain/subdomain (e.g. storage.site.com).")
    domain_local = validate_domain("-> Domain for Init Local Uploader (required, real domain): ", allow_underscore=False)
    base_url = f"http://{domain_local}"
    password = deploy_init_local_uploader(WEBROOT_LOCAL_UPLOADER, php_ver, local_username)
    sites["local_uploader"] = {"kind": "local_uploader", "domain": domain_local, "docroot": WEBROOT_LOCAL_UPLOADER,
                                "php_ver": php_ver, "base_url": base_url}
    return password, True


def _finalize_sites_and_ssl(sites, ssl_results):
    """Applies filesystem permissions, rewrites the Nginx vhost for whatever
    sites remain active, and issues/refreshes SSL for any real domain that
    doesn't have a certificate yet. Mutates `ssl_results` in place. Shared
    by deploy() and redeploy_tools() so both end up on one code path."""
    ordered_sites = _sites_list({"sites": sites})
    finalize_permissions([s["docroot"] for s in ordered_sites])
    write_nginx_vhost(ordered_sites)
    _apply_ssl(ordered_sites, ssl_results)
    return ordered_sites


def _apply_ssl(ordered_sites, ssl_results):
    """Runs certbot for EVERY real domain right after write_nginx_vhost().

    write_nginx_vhost() regenerates /etc/nginx/sites-available/initbox from scratch, which
    also wipes the `listen 443 ssl` blocks certbot had added to it. Up to 2.0.x only domains
    WITHOUT a certificate were sent to certbot afterwards, so adding/removing a tool or
    changing one domain silently dropped HTTPS on every OTHER site. Domains that already
    have a certificate are now re-installed (no new Let's Encrypt request, see
    issue_ssl_certificate); new ones are issued as before. Mutates ssl_results."""
    for site in ordered_sites:
        domain = site["domain"]
        if domain == "_":
            continue
        had_cert = bool(ssl_results.get(domain)) or os.path.isdir(f"/etc/letsencrypt/live/{domain}")
        ok = issue_ssl_certificate(domain, already_issued=had_cert)
        ssl_results[domain] = ok
        if ok and site["kind"] == "uploader":
            switch_uploader_to_https(WEBROOT_UPLOADER, domain)


PHP_BRANCH_NOTES = {
    "8.3": "security fixes only (until Dec 2027)",
    "8.4": "active support ends Dec 31 2026, security fixes until Dec 2028",
    "8.5": "stable, recommended (active support until Dec 2027, security until Dec 2029)",
    "8.6": "newest (active support until Dec 2028, security until Dec 2030)",
}


def choose_php_version():
    """Interactive PHP branch picker. Only offers what the running OS can actually
    install (see SUPPORTED_UBUNTU): 24.04 -> 8.3 / 8.4 / 8.5 / 8.6 and 26.04 -> 8.5 / 8.6,
    all from packages.sury.org/php (26.04 falls back to Ubuntu's own PHP 8.5 if Sury fails)."""
    os_info = current_os()
    versions = list(os_info["php_versions"])
    default = os_info["default_php"]

    if len(versions) == 1:
        only = versions[0]
        print(f" PHP Version: {C_HL}{only}{C_END} — {os_info['pretty']} ships PHP {only} in its own "
              f"repositories (no third-party repository needed).")
        print("              It is the only PHP version supported on this Ubuntu release.")
        print(f"{C_OK} -> PHP {only} selected.{C_END}\n")
        return only

    default_idx = versions.index(default) + 1
    while True:
        print(" PHP Version:")
        for i, v in enumerate(versions, 1):
            mark = "  <- default" if v == default else ""
            print(f"   [{i}] PHP {v} — {PHP_BRANCH_NOTES[v]}{mark}")
        raw = safe_input(f"-> Select PHP version [Default: {default_idx}]: ").strip()
        if raw == "":
            php_ver = default
            break
        if raw.isdigit() and 1 <= int(raw) <= len(versions):
            php_ver = versions[int(raw) - 1]
            break
        print(f"{C_ERR}[Error]{C_END} Please enter a number between 1 and {len(versions)}.")
    print(f"{C_OK} -> PHP {php_ver} selected.{C_END}\n")
    return php_ver


def deploy():
    """Runs once. Every site — Default landing page, Init Uploader, Init
    Local Uploader — is optional and picked here individually; skip any you
    don't need right away and add it later from option [2], each on its own
    domain, all able to run in parallel."""
    print(f"\n{C_TTL}--- InitBox Deployment Configuration ---{C_END}")

    php_ver = choose_php_version()

    print(f"{C_TTL}--- Choose Sites to Deploy ---{C_END}")
    print(" Default is a plain landing page. Init Uploader / Init Local")
    print(" Uploader each need their own real domain/subdomain so their")
    print(" /uploads/ links stay clean. Pick any combination.")
    want_default = yes_no("-> Deploy the Default landing site?", default_yes=True)
    want_uploader = yes_no("-> Install Init Uploader (remote/API image upload server)?", default_yes=False)
    want_local_uploader = yes_no("-> Install Init Local Uploader (on-site uploader w/ history, needs SQLite)?", default_yes=False)

    if not want_default and not want_uploader and not want_local_uploader:
        print(f"\n{C_ERR}[Error]{C_END} Nothing selected — pick at least one site.")
        safe_input("Press Enter to return to the menu...")
        return

    local_username = "admin"
    if want_local_uploader:
        local_username = validate_username("-> Local Uploader admin username [Default: admin]: ", "admin")

    php_ver, php_source = install_packages(php_ver, need_sqlite=want_local_uploader)
    setup_firewall()
    setup_fail2ban()

    cpu_cores, ram_mb, profile, profile_txt = get_system_resources()
    print(f"{C_INFO}[*] Detected hardware profile: {profile_txt}{C_END}")
    write_php_tuning(php_ver, profile, ram_mb)
    write_nginx_conf_tuning(profile)

    sites = {}
    ssl_results = {}

    _provision_default_site(sites, None, want_default, php_ver)
    api_key, _ = _provision_uploader_site(sites, None, want_uploader, php_ver, ssl_results)
    local_password, _ = _provision_local_uploader_site(sites, None, want_local_uploader, php_ver, local_username)

    _finalize_sites_and_ssl(sites, ssl_results)

    state = {
        "deployed": True,
        "version": VERSION,
        "php_ver": php_ver,
        "php_source": php_source,
        "os_version": current_os()["version"],
        "sites": sites,
        "local_username": local_username if want_local_uploader else None,
        "ssl_results": ssl_results,
    }
    _save_state(state)
    os.chmod(LOCK_FILE, 0o600)

    public_ip = get_public_ip()

    print(f"\n{C_OK}" + "=" * 62)
    print("              InitBox deployment completed                 ")
    print("=" * 62 + C_END)
    print(f" -> Version:        {VERSION}")
    print(f" -> PHP Version:    {php_ver} from {'packages.sury.org/php' if php_source == 'sury' else 'Ubuntu repositories'}  ({profile_txt})")
    print(f" -> Firewall:       iptables (22, 80, 443) + persisted")
    print(f" -> Fail2Ban:       active (sshd + nginx jails)")
    print(f" -> PHP Uploads:    512M max, 300s exec/input time, OPcache on")
    print(f" -> Nginx:          nginx.conf tuned ({profile}), client_max_body_size 512M")
    print("=" * 62)

    _print_site_summary(sites, ssl_results, public_ip, local_username, local_password, api_key)

    print(f"\n{C_WARN}[!] Save these credentials securely. They will not be shown again.{C_END}")
    for site in sites.values():
        if site["domain"] != "_" and not ssl_results.get(site["domain"], False):
            print(f"\n{C_INFO}[TIP]{C_END} Once DNS for {site['domain']} points here, run:")
            print(f"      certbot --nginx -d {site['domain']}")
            print(f"      then re-run option [2] (Manage Optional Tools) to refresh URLs to https.")
    print()


def _print_site_summary(sites, ssl_results, public_ip, local_username=None, local_password=None, api_key=None):
    for kind, site in sites.items():
        domain = site["domain"]
        ssl_ok = ssl_results.get(domain, False)
        host_shown = domain if domain != "_" else f"Direct Public IP ({public_ip})"
        scheme = "https" if ssl_ok else "http"
        final_base = f"{scheme}://{(domain if domain != '_' else public_ip)}"
        ssl_txt = 'Enabled' if ssl_ok else ('N/A (no domain)' if domain == '_' else 'Failed — HTTP only for now')

        if kind == "default":
            print(f"\n{C_INFO}[Default Site]{C_END}")
            print(f" -> Domain:         {host_shown}")
            print(f" -> SSL:            {ssl_txt}")

        elif kind == "uploader":
            print(f"\n{C_INFO}[Init Uploader]{C_END}")
            print(f" -> Domain:         {host_shown}")
            print(f" -> SSL:            {ssl_txt}")
            print(f" -> URL:            {final_base}/init-uploader.php")
            print(f" -> Upload links:   {final_base}/uploads/...")
            print(f" -> Auth mode:      Static API key (X-API-Key header, HMAC disabled)")
            if api_key:
                print(f" -> API Key:        {C_HL}{api_key}{C_END}")

        elif kind == "local_uploader":
            print(f"\n{C_INFO}[Init Local Uploader]{C_END}")
            print(f" -> Domain:         {host_shown}")
            print(f" -> SSL:            {ssl_txt}")
            print(f" -> URL:            {final_base}/")
            print(f" -> Upload links:   {final_base}/uploads/...")
            if local_username:
                print(f" -> Username:       {C_HL}{local_username}{C_END}")
            if local_password:
                print(f" -> Password:       {C_HL}{local_password}{C_END}")
            print(f" -> Storage:        SQLite ({WEBROOT_LOCAL_UPLOADER}/data/uploads.sqlite)")


def redeploy_tools():
    """Manage Optional Tools — ADDS or REMOVES the Default site / Init
    Uploader / Init Local Uploader, each as its own parallel site, without
    touching any other site already running. Up to 3 domains stay live at
    once (default + uploader + local_uploader), and any of the three is
    optional — e.g. skip Default entirely if you only ever want one tool."""
    if not os.path.exists(LOCK_FILE):
        print(f"{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run Deploy first.")
        safe_input("Press Enter to continue...")
        return

    state = _load_state()
    php_ver = state.get("php_ver", "8.4")
    sites = state.get("sites", {})

    old_default = sites.get("default")
    old_uploader = sites.get("uploader")
    old_local = sites.get("local_uploader")

    print(f"\n{C_TTL}--- Manage Optional Tools ---{C_END}")
    if old_default:
        print(f" Current Default site domain: {old_default['domain']}")
    want_default = yes_no("-> Deploy the Default landing site?", default_yes=bool(old_default))
    want_uploader = yes_no("-> Init Uploader installed?", default_yes=bool(old_uploader))
    want_local_uploader = yes_no("-> Init Local Uploader installed?", default_yes=bool(old_local))

    if not want_default and not want_uploader and not want_local_uploader:
        print(f"\n{C_ERR}[Error]{C_END} That would leave nothing deployed — keep at least one site.")
        safe_input("Press Enter to continue...")
        return

    if want_local_uploader:
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        os.environ["NEEDRESTART_MODE"] = "a"
        if not run_cmd(f"{APT_GET} install -y php{php_ver}-sqlite3", ignore_error=True):
            print(f"{C_ERR}[ERROR]{C_END} Could not install php{php_ver}-sqlite3 (Init Local Uploader needs it).")
            print(f"       Run '{APT_GET} install -y php{php_ver}-sqlite3' to see the apt error.")
            safe_input("Press Enter to continue...")
            return

    local_username = state.get("local_username") or "admin"
    if want_local_uploader:
        local_username = validate_username(f"-> Local Uploader admin username [Default: {local_username}]: ", local_username)

    ssl_results = dict(state.get("ssl_results", {}))

    _provision_default_site(sites, old_default, want_default, php_ver)
    api_key, changed_uploader = _provision_uploader_site(sites, old_uploader, want_uploader, php_ver, ssl_results)
    local_password, changed_local = _provision_local_uploader_site(sites, old_local, want_local_uploader, php_ver, local_username)

    _finalize_sites_and_ssl(sites, ssl_results)

    state.update({
        "sites": sites,
        "local_username": local_username if want_local_uploader else None,
        "ssl_results": ssl_results,
    })
    _save_state(state)

    print(f"\n{C_OK}[*] Tools updated.{C_END}")
    if changed_uploader and api_key:
        print(f" -> Init Uploader API Key:        {C_HL}{api_key}{C_END}")
    if changed_local and local_password:
        print(f" -> Init Local Uploader Username: {C_HL}{local_username}{C_END}")
        print(f" -> Init Local Uploader Password: {C_HL}{local_password}{C_END}")
    if not changed_uploader and not changed_local:
        print(" -> No new credentials generated (nothing was freshly installed/reinstalled).")
    else:
        print(f"{C_WARN}[!] Save new credentials now — they will not be shown again.{C_END}")
    safe_input("\nPress Enter to return to the main menu...")


def change_domain():
    if not os.path.exists(LOCK_FILE):
        print(f"{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run Deploy first.")
        safe_input("Press Enter to continue...")
        return

    state = _load_state()
    sites = state.get("sites", {})
    ordered_sites = _sites_list(state)
    if not ordered_sites:
        print(f"{C_WARN}[WARNING]{C_END} No active sites to update.")
        safe_input("Press Enter to continue...")
        return

    print(f"\n{C_TTL}--- Change Domain ---{C_END}")
    labels = {"default": "Default Site", "uploader": "Init Uploader", "local_uploader": "Init Local Uploader"}
    for i, s in enumerate(ordered_sites, 1):
        print(f"   [{i}] {labels.get(s['kind'], s['kind'])} — current: {s['domain']}")
    choice = safe_input(f"-> Which site to change [1-{len(ordered_sites)}]: ").strip()
    try:
        idx = int(choice) - 1
        assert 0 <= idx < len(ordered_sites)
    except (ValueError, AssertionError):
        print(f"{C_ERR}[Error]{C_END} Invalid selection.")
        safe_input("Press Enter to continue...")
        return

    site = ordered_sites[idx]
    kind = site["kind"]
    # Only the Default site may ever fall back to "_"/bare IP — Uploader and
    # Local Uploader always need a real domain of their own so they can run
    # in parallel with whatever else is deployed.
    allow_blank = (kind == "default")
    prompt = f"-> New domain for {labels.get(kind)} (current: {site['domain']})"
    prompt += " [blank = keep current]: " if allow_blank else " (required, real domain, cannot be blank/IP): "
    new_domain = validate_domain(prompt, site["domain"], allow_underscore=allow_blank)

    php_ver = state.get("php_ver", "8.4")
    for s in ordered_sites:
        s["php_ver"] = php_ver
    domain_changed = new_domain != site["domain"]
    site["domain"] = new_domain
    if kind == "uploader" and domain_changed:
        # Links must use the new domain right away (switched to https below if certbot succeeds).
        set_uploader_base_url(WEBROOT_UPLOADER, new_domain, https=False)
        site["base_url"] = f"http://{new_domain}"
    write_nginx_vhost(ordered_sites)

    # Re-applies HTTPS to the untouched sites too (the vhost file was just regenerated)
    # and issues a certificate for the new domain.
    ssl_results = dict(state.get("ssl_results", {}))
    _apply_ssl(ordered_sites, ssl_results)

    sites[kind] = site
    state["sites"] = sites
    state["ssl_results"] = ssl_results
    _save_state(state)

    print(f"{C_OK} -> Domain updated to: {new_domain}{C_END}")
    if new_domain != "_" and kind == "local_uploader":
        print(f"{C_INFO}[NOTE]{C_END} Init Local Uploader builds its URLs dynamically at runtime —")
        print(f"       no config change was needed for it to pick up the new domain.")
    safe_input("\nPress Enter to return to the main menu...")


def reoptimize():
    """Re-detects current hardware (RAM/CPU) and re-applies Nginx + PHP
    tuning. Handy after resizing/upgrading the VPS — storage servers tend
    to get bumped to a bigger plan as usage grows, and the old tuning
    (sized for the smaller box) would otherwise just sit stale."""
    if not os.path.exists(LOCK_FILE):
        print(f"{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run Deploy first.")
        safe_input("Press Enter to continue...")
        return

    state = _load_state()
    php_ver = state.get("php_ver", "8.4")

    print(f"\n{C_TTL}--- Re-Optimize (Nginx + PHP tuning) ---{C_END}")
    print(" Detecting current hardware specs...")
    cpu_cores, ram_mb, profile, profile_txt = get_system_resources()
    print(f" -> Detected: {cpu_cores} vCPU, {ram_mb} MB RAM -> {profile_txt}")

    write_php_tuning(php_ver, profile, ram_mb)
    write_nginx_conf_tuning(profile)

    check = subprocess.run("nginx -t", shell=True, capture_output=True)
    if check.returncode != 0:
        print(f"{C_ERR}[ERROR]{C_END} Nginx config test failed after re-tuning:")
        print(check.stderr.decode())
        print(f"{C_WARN}[!] Nginx was NOT reloaded — please review the error above.{C_END}")
    else:
        run_cmd("systemctl reload nginx")
        print(f"{C_OK} -> Re-optimization applied and Nginx reloaded successfully.{C_END}")

    state["last_reoptimize_profile"] = profile
    _save_state(state)
    safe_input("\nPress Enter to return to the main menu...")


def cmd_update():
    """Fetch the latest InitBox engine and replace the installed binary, validating the
    download before touching anything on disk (same logic as `initops update`). Never
    overwrites a working installation with a bad/partial/corrupted fetch."""
    print(f"{C_OK}[*] Checking for InitBox updates...{C_END}")

    url = f"{INITBOX_INSTALL_URL}?v={int(time.time())}"
    tmp_dl_path = INITBOX_BIN_PATH + ".download"
    if os.path.exists(tmp_dl_path):
        os.remove(tmp_dl_path)

    # curl, not urllib: same client install.sh uses, proven to pass GitHub / Cloudflare fronts.
    curl = subprocess.run(
        ["curl", "-fsSL", "--retry", "3", "-H", "Cache-Control: no-cache", url, "-o", tmp_dl_path],
        capture_output=True, text=True, timeout=60
    )
    if curl.returncode != 0 or not os.path.exists(tmp_dl_path):
        print(f"{C_ERR}[ERROR]{C_END} Failed to download update "
              f"(curl exit {curl.returncode}): {curl.stderr.strip() or 'no output'}")
        print("        Current installation left untouched.")
        if os.path.exists(tmp_dl_path):
            os.remove(tmp_dl_path)
        sys.exit(1)

    try:
        with open(tmp_dl_path, 'r', encoding='utf-8') as f:
            text = f.read()
    except UnicodeDecodeError:
        print(f"{C_ERR}[ERROR]{C_END} Downloaded file is not valid UTF-8 text.")
        print("        Current installation left untouched.")
        sys.exit(1)
    finally:
        if os.path.exists(tmp_dl_path):
            os.remove(tmp_dl_path)

    text = text.replace("\r\n", "\n").replace("\r", "\n")

    try:
        ast.parse(text)
    except SyntaxError as e:
        print(f"{C_ERR}[ERROR]{C_END} Downloaded file failed a syntax check: {e}")
        print("        Current installation left untouched.")
        sys.exit(1)

    version_match = re.search(r'^VERSION\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not version_match or "InitBox" not in text:
        print(f"{C_ERR}[ERROR]{C_END} Downloaded file doesn't look like a valid InitBox engine.")
        print("        Current installation left untouched.")
        sys.exit(1)
    new_version = version_match.group(1)

    new_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    try:
        with open(INITBOX_BIN_PATH, 'r', encoding='utf-8') as f:
            current_hash = hashlib.sha256(f.read().encode("utf-8")).hexdigest()
    except OSError:
        current_hash = None

    if new_hash == current_hash:
        print(f"{C_OK} -> Already up to date (v{VERSION}).{C_END}")
        return

    try:
        if os.path.exists(INITBOX_BIN_PATH):
            shutil.copy2(INITBOX_BIN_PATH, INITBOX_BIN_PATH + ".bak")
    except Exception as e:
        print(f"{C_WARN}[WARN]{C_END} Could not back up current binary: {e}")

    tmp_path = INITBOX_BIN_PATH + ".new"
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, INITBOX_BIN_PATH)  # atomic on the same filesystem
    except OSError as e:
        print(f"{C_ERR}[ERROR]{C_END} Failed to install the update: {e}")
        print("        Current installation left untouched.")
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        sys.exit(1)

    if new_version == VERSION:
        print(f"{C_OK} -> Updated InitBox (v{VERSION}) — content refreshed, version number unchanged.{C_END}")
    else:
        print(f"{C_OK} -> Updated InitBox: v{VERSION} -> v{new_version}{C_END}")
    print(f"    Previous version backed up to {INITBOX_BIN_PATH}.bak")
    print("    Run 'initbox' again to use the new version.")


def main():
    os_info = check_os()

    while True:
        is_deployed = os.path.exists(LOCK_FILE)
        print(f"\n{C_TTL}" + "=" * 60)
        print(f"        InitBox v{VERSION} — Nginx + PHP Deployment Engine        ")
        print("=" * 60 + C_END)
        print(f" [OS]: {os_info['pretty']}")
        if is_deployed:
            deployed_os = _load_state().get("os_version")
            if deployed_os and deployed_os != os_info["version"]:
                print(f" {C_WARN}[!] Deployed on Ubuntu {deployed_os}, now running Ubuntu {os_info['version']}. "
                      f"Verify your services, then use [4] to re-optimize.{C_END}")

        if is_deployed:
            print(f" {C_DIM}[1] Deploy Base Stack (Nginx + PHP) (ALREADY DEPLOYED){C_END}")
        else:
            print(" [1] Deploy Base Stack (Nginx + PHP)")

        if is_deployed:
            print(" [2] Manage Optional Tools (Init Uploader / Local Uploader)")
            print(" [3] Change Domain")
            print(" [4] Re-Optimize (re-tune Nginx + PHP for current hardware)")
        else:
            print(f" {C_DIM}[2] Manage Optional Tools (Deploy first){C_END}")
            print(f" {C_DIM}[3] Change Domain (Deploy first){C_END}")
            print(f" {C_DIM}[4] Re-Optimize (Deploy first){C_END}")
        print(" [0] Exit")
        print("-" * 60)
        print(f" Tip: run {C_INFO}initbox update{C_END} anytime to check for a newer version.")
        print("-" * 60)

        choice = safe_input("Option (0-4): ").strip()

        if choice == "1":
            if is_deployed:
                print(f"\n{C_ERR}[ERROR]{C_END} Environment is already deployed.")
                print("To prevent data loss, re-installation is blocked. Use option [2] to manage tools.")
                safe_input("Press Enter to continue...")
                continue
            deploy()
            continue

        elif choice == "2":
            if not is_deployed:
                print(f"\n{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run option 1 first.")
                safe_input("Press Enter to continue...")
                continue
            redeploy_tools()

        elif choice == "3":
            if not is_deployed:
                print(f"\n{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run option 1 first.")
                safe_input("Press Enter to continue...")
                continue
            change_domain()

        elif choice == "4":
            if not is_deployed:
                print(f"\n{C_WARN}[WARNING]{C_END} Base stack not deployed yet. Please run option 1 first.")
                safe_input("Press Enter to continue...")
                continue
            reoptimize()

        elif choice == "0":
            print("Exiting.")
            sys.exit(0)

        else:
            print("Invalid selection. Press Enter to try again...")
            safe_input()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "update":
        cmd_update()
        sys.exit(0)
    main()
