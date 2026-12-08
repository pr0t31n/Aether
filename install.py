#!/usr/bin/env python3
# install.py — Aether Wireless Penetration Testing Orchestrator
# VERSION: 1.5.3 (referenced from /opt/pr0t31n/Aether/VERSION — do not bump here)
# Installs all dependencies for aether.py and configures the system.

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BLUE   = "\033[94m"
MAGENTA = "\033[95m"

# ── GitHub download fallbacks (shared/pr0t31n_netfallback.py) ────────────────
# raw.githubusercontent.com and the release-asset CDN go down (or trickle at
# ~15 KB/s) independently of github.com.  _gh_preflight() checks them once at
# startup; _gh_fetch() routes a download through local clones, jsDelivr, the
# GitHub contents API and configured mirrors when they are down.  Degrades to
# plain urllib if the Shared repo is not installed.
def _netfb():
    for _d in (str(Path(__file__).resolve().parent.parent / "shared"),
               "/opt/pr0t31n/shared"):
        if os.path.isdir(_d) and _d not in sys.path:
            sys.path.insert(0, _d)
    try:
        import pr0t31n_netfallback
        return pr0t31n_netfallback
    except Exception:
        return None


def _gh_preflight() -> None:
    _nf = _netfb()
    if _nf is not None:
        _nf.preflight()


def _gh_fetch(url: str, dest, timeout: int = 120) -> bool:
    """Download *url* to *dest* with GitHub fallbacks.  True on success."""
    _nf = _netfb()
    if _nf is not None:
        return _nf.fetch(url, str(dest), timeout=timeout)
    try:
        import urllib.request as _ur
        with _ur.urlopen(url, timeout=timeout) as _r, open(str(dest), "wb") as _f:
            shutil.copyfileobj(_r, _f)
        return True
    except Exception:
        return False


def cprint(msg: str, colour: str = RESET, bold: bool = False) -> None:
    prefix = BOLD if bold else ""
    print(f"{prefix}{colour}{msg}{RESET}")

def phase_header(title: str) -> None:
    bar = "=" * 60
    print()
    cprint(bar, CYAN, bold=True)
    cprint(f"  {title}", CYAN, bold=True)
    cprint(bar, CYAN, bold=True)

def info(msg: str)    -> None: cprint(f"  [*] {msg}", BLUE)
def success(msg: str) -> None: cprint(f"  [+] {msg}", GREEN)
def warn(msg: str)    -> None: cprint(f"  [!] {msg}", YELLOW)
def note(msg: str)    -> None: cprint(f"  [i] {msg}", YELLOW)
def error(msg: str)   -> None: cprint(f"  [-] {msg}", RED)

# ---------------------------------------------------------------------------
# OS detection
# ---------------------------------------------------------------------------

def detect_os() -> str:
    """Return one of: macos | kali | ubuntu | rhel | suse | windows | unknown"""
    system = platform.system()
    if system == "Windows":
        return "windows"
    if system == "Darwin":
        return "macos"
    if system == "Linux":
        release_files = ["/etc/os-release", "/usr/lib/os-release"]
        release_info = {}
        for rf in release_files:
            if os.path.exists(rf):
                with open(rf) as fh:
                    for line in fh:
                        line = line.strip()
                        if "=" in line:
                            k, _, v = line.partition("=")
                            release_info[k] = v.strip('"').lower()
                break
        name = release_info.get("ID", "")
        like = release_info.get("ID_LIKE", "")
        if "kali" in name:
            return "kali"
        if "ubuntu" in name or "ubuntu" in like:
            return "ubuntu"
        if name in ("rhel", "centos", "rocky", "almalinux", "fedora") or "rhel" in like or "fedora" in like:
            return "rhel"
        if name in ("opensuse", "sles", "suse") or "suse" in like:
            return "suse"
        # fallback debian-like
        if "debian" in name or "debian" in like:
            return "ubuntu"
    return "unknown"


def _read_os_release() -> dict:
    d = {}
    try:
        with open("/etc/os-release") as f:
            for line in f:
                line = line.strip()
                if "=" not in line: continue
                k, _, v = line.partition("=")
                d[k.lower()] = v.strip('"').strip("'")
    except FileNotFoundError:
        pass
    return d

_OS_RELEASE = _read_os_release()

def is_kali() -> bool:
    return "kali" in _OS_RELEASE.get("id", "").lower()

# ---------------------------------------------------------------------------
# Command runner
# ---------------------------------------------------------------------------

def run(cmd: list, check: bool = False, dry_run: bool = False,
        env: dict = None, cwd: str = None) -> int:
    """Run a command; return exit code. If dry_run, just print and return 0."""
    display = " ".join(str(c) for c in cmd)
    if dry_run:
        cprint(f"    [DRY-RUN] {display}", MAGENTA)
        return 0
    info(f"Running: {display}")
    try:
        result = subprocess.run(
            cmd,
            env={**os.environ, **(env or {})},
            cwd=cwd,
        )
        if check and result.returncode != 0:
            error(f"Command failed (exit {result.returncode}): {display}")
        return result.returncode
    except FileNotFoundError:
        error(f"Executable not found for command: {display}")
        return 127
    except Exception as exc:
        error(f"Unexpected error running {display}: {exc}")
        return 1

# ---------------------------------------------------------------------------
# Privilege helpers
# ---------------------------------------------------------------------------

def is_root() -> bool:
    return hasattr(os, "getuid") and os.getuid() == 0

def require_root() -> None:
    if not is_root():
        error("This installer must be run as root (or with sudo) on Linux.")
        sys.exit(1)

# ---------------------------------------------------------------------------
# Package managers
# ---------------------------------------------------------------------------

APT_PACKAGES = [
    # aircrack-ng suite (airmon-ng, airodump-ng, aireplay-ng, aircrack-ng)
    "aircrack-ng",
    # GPU/CPU hash cracking
    "hashcat",
    # wireless config / monitor mode helpers
    "iw", "wireless-tools", "iproute2", "net-tools",
    # build tools (needed for dragondrain-and-time C compilation)
    "build-essential",
    # Python Scapy for dragonslayer / krackattacks + client/BTM attacks
    "python3-scapy",
    # hostapd base (eaphammer builds hostapd-wpe on top of this)
    "hostapd",
    # DHCP server for rogue AP / post-connection phases
    "dnsmasq",
    # Port scanning for post-connection discovery (Phase 10)
    "nmap",
    # ARP spoofing for post-connection MITM; dsniff provides arpspoof (Phase 10)
    "dsniff",
    # nl80211 libs for dragonslayer
    "libnl-3-dev", "libnl-genl-3-dev",
    # build deps for C tools
    "libssl-dev", "libpcap-dev",
    # Python / git build essentials
    "python3-pip", "python3-dev", "git",
    # Wireshark CLI for packet capture analysis (Phase 10 / post-connection)
    "tshark",
    # WPA supplicant control (wpa_cli for WPA enterprise / phase 5)
    "wpasupplicant",
    # DNS lookup (dig) for post-connection discovery
    "dnsutils",
    # HTTP client for captive portal / connectivity checks
    "curl",
]

# Kali-only packages — available in Kali repos but not standard Ubuntu/Debian
APT_PACKAGES_KALI = [
    "reaver",        # WPS tools (wash ships with reaver)
    "hcxdumptool",   # PMKID capture
    "hcxtools",      # hcxpcapngtool and hcxpcaptool
    "asleap",        # LEAP/EAP-MD5 cracking
    "hostapd-mana",  # KARMA/MANA attacks (Phase 6b)
    "mdk4",          # Deauth / beacon flooding / client confusion (Phase 7)
    "responder",     # LLMNR/NBT-NS/MDNS poisoning for credential capture (Phase 10)
    "bettercap",     # KARMA fallback + ARP/MITM (Phase 6b / 10)
]

DNF_PACKAGES = [
    "epel-release", "aircrack-ng", "hashcat", "reaver", "iw", "wireless-tools",
    "iproute", "net-tools", "python3-pip", "python3-devel", "git",
    "openssl-devel", "libpcap-devel", "gcc", "make",
    "libnl3-devel", "dnsmasq", "nmap", "dsniff", "mdk4",
    "wireshark-cli", "wpa_supplicant", "bind-utils", "curl",
]

ZYPPER_PACKAGES = [
    "aircrack-ng", "hashcat", "reaver", "iw", "wireless-tools", "iproute2",
    "net-tools", "python3-pip", "python3-devel", "git",
    "gcc", "make", "libnl3-devel", "dnsmasq", "nmap", "dsniff",
    "wireshark", "wpa_supplicant", "bind-utils", "curl",
]

BREW_PACKAGES = ["aircrack-ng", "hashcat"]

_apt_updated = False


def apt_install_optional(packages):
    global _apt_updated
    if not _apt_updated:
        info("Running apt-get update ...")
        run(["apt-get", "update", "-y"])
        _apt_updated = True
    for pkg in packages:
        if _dpkg_installed(pkg):
            info(f"  ✓ {pkg} already installed")
            continue
        r = subprocess.run(["apt-get", "install", "-y", pkg],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode == 0:
            info(f"  ✓ {pkg} installed")
        else:
            warn(f"  {pkg} not available — skipping (install manually if needed)")


def phase_apt(dry_run: bool) -> None:
    global _apt_updated
    phase_header("PHASE 1 — System Packages (apt)")
    require_root()
    info("Updating package lists…")
    run(["apt-get", "update", "-y"], check=True, dry_run=dry_run)
    _apt_updated = True
    info("Upgrading installed packages…")
    run(["apt-get", "upgrade", "-y"], check=True, dry_run=dry_run)
    info(f"Installing: {' '.join(APT_PACKAGES)}")
    _needed = [p for p in APT_PACKAGES if not _dpkg_installed(p)]
    _skip = len(APT_PACKAGES) - len(_needed)
    if _skip:
        info(f"  {_skip} APT package(s) already installed")
    if _needed:
        run(["apt-get", "install", "-y"] + _needed, check=True, dry_run=dry_run)
    # Kali-only wireless packages
    if is_kali():
        info("Installing Kali-specific wireless packages…")
        apt_install_optional(APT_PACKAGES_KALI)
    else:
        warn("Hardware-specific packages (reaver, hcxdumptool, mdk4, bettercap, etc.) are only available in Kali repos.")
        note("On other distros, install from source or see tool documentation.")


def phase_dnf(dry_run: bool) -> None:
    phase_header("PHASE 1 — System Packages (dnf)")
    require_root()
    # Install epel-release first so subsequent packages resolve
    run(["dnf", "install", "-y", "epel-release"], dry_run=dry_run)
    run(["dnf", "upgrade", "-y"], dry_run=dry_run)
    info(f"Installing: {' '.join(DNF_PACKAGES)}")
    _needed = [p for p in DNF_PACKAGES if not _rpm_installed(p)]
    _skip = len(DNF_PACKAGES) - len(_needed)
    if _skip:
        info(f"  {_skip} DNF package(s) already installed")
    if _needed:
        run(["dnf", "install", "-y"] + _needed, check=True, dry_run=dry_run)
    warn("hcxdumptool/hcxtools may not be available in EPEL; "
         "you may need to build from source: https://github.com/ZerBea/hcxdumptool")


def phase_zypper(dry_run: bool) -> None:
    phase_header("PHASE 1 — System Packages (zypper)")
    require_root()
    run(["zypper", "refresh"], dry_run=dry_run)
    run(["zypper", "update", "-y"], dry_run=dry_run)
    info(f"Installing: {' '.join(ZYPPER_PACKAGES)}")
    _needed = [p for p in ZYPPER_PACKAGES if not _rpm_installed(p)]
    _skip = len(ZYPPER_PACKAGES) - len(_needed)
    if _skip:
        info(f"  {_skip} zypper package(s) already installed")
    if _needed:
        run(["zypper", "install", "-y"] + _needed, check=True, dry_run=dry_run)


def phase_brew(dry_run: bool) -> None:
    phase_header("PHASE 1 — System Packages (Homebrew / macOS)")
    warn("Note: Aether requires Linux for monitor mode and most wireless phases.")
    warn("macOS support is limited to passive scanning with compatible adapters.")

    brew_bin = shutil.which("brew")
    if not brew_bin:
        error("Homebrew not found. Install from https://brew.sh and re-run.")
        return

    if is_root():
        sudo_user = os.environ.get("SUDO_USER", "")
        if not sudo_user:
            note("Running as root but SUDO_USER is not set — skipping brew install "
                 "to avoid corrupting Homebrew. Re-run as your normal user.")
            return
        base_cmd = ["sudo", "-u", sudo_user, brew_bin]
    else:
        base_cmd = [brew_bin]

    try:
        _installed = set(subprocess.run(
            base_cmd + ["list", "--formula", "-1"],
            capture_output=True, text=True, check=True).stdout.strip().splitlines())
    except (subprocess.CalledProcessError, FileNotFoundError):
        _installed = set()
    _missing = [p for p in BREW_PACKAGES if p not in _installed]
    for p in BREW_PACKAGES:
        if p in _installed:
            info(f"✓ {p} already installed")
    if _missing:
        info(f"Installing brew packages: {' '.join(_missing)}")
        run(base_cmd + ["install"] + _missing, dry_run=dry_run)
    else:
        info("All brew packages already installed.")


# ---------------------------------------------------------------------------
# Pip phase (no pip packages for Aether — stdlib only)
# ---------------------------------------------------------------------------

def phase_pip(dry_run: bool) -> None:
    phase_header("PHASE 2 — Python Packages (pip)")
    info("Aether uses only Python standard-library modules — no pip packages required.")
    success("Pip phase complete (nothing to install).")


# ---------------------------------------------------------------------------
# Go phase (no Go tools for Aether)
# ---------------------------------------------------------------------------

def phase_go(dry_run: bool) -> None:
    phase_header("PHASE 3 — Go Tools")
    info("Aether does not use any Go tools — skipping.")
    success("Go phase complete (nothing to install).")


# ---------------------------------------------------------------------------
# Git phase
# ---------------------------------------------------------------------------

GIT_REPOS = [
    # krackattacks pins scapy==2.6.1 in requirements.txt, but wifite2 needs
    # scapy>=2.7.1rc1.  Rather than installing the old pin and overwriting it,
    # filter scapy out of krackattacks' requirements entirely — the scapy
    # version installed by wifite2 (last) is the one that stays.
    {
        "url":   "https://github.com/vanhoefm/krackattacks-scripts",
        "dest":  "/opt/krackattacks-scripts",
        "label": "krackattacks-scripts",
        "post_cmds": [
            ["__filter_scapy__",
             "/opt/krackattacks-scripts/krackattack/requirements.txt"],
        ],
    },
    {
        "url":   "https://github.com/vanhoefm/dragonslayer",
        "dest":  "/opt/dragonslayer",
        "label": "dragonslayer",
        "post_cmds": [
            ["pip3", "install", "--break-system-packages", "-r",
             "/opt/dragonslayer/requirements.txt"],
        ],
    },
    {
        "url":   "https://github.com/vanhoefm/dragondrain-and-time",
        "dest":  "/opt/dragondrain-and-time",
        "label": "dragondrain-and-time",
        "post_cmds": [
            # Makefile may be in a subdirectory — resolved at runtime via _find_makefile().
            ["make", "-C", "/opt/dragondrain-and-time"],
        ],
    },
    {
        "url":   "https://github.com/s0lst1c3/eaphammer",
        "dest":  "/opt/eaphammer",
        "label": "eaphammer",
        "post_cmds": [
            # requirements.txt — resolved at runtime via _find_requirements().
            # If missing, the step is skipped and known deps are installed below.
            ["pip3", "install", "--break-system-packages", "-r",
             "/opt/eaphammer/requirements.txt"],
            # Explicit known deps — covers the case where requirements.txt is absent.
            # flask-cors is the first thing eaphammer imports; omitting it aborts --setup.
            ["pip3", "install", "--break-system-packages",
             "flask-cors", "flask", "twisted", "service_identity",
             "pyOpenSSL", "cryptography", "passlib", "netaddr", "pem"],
            # NOTE: eaphammer --setup (hostapd-wpe compilation) is intentionally
            # omitted here. On Python 3.13 + dnspython >= 2.4 (which ships with
            # current Kali), eventlet's monkey-patching of the socket module
            # conflicts with trio via dns.quic, causing an AttributeError before
            # --setup can do anything. This is an upstream eaphammer bug. To
            # compile hostapd-wpe manually once the conflict is resolved, run:
            #   python3 /opt/eaphammer/eaphammer --setup
        ],
    },
    # wifite2 goes LAST so its scapy>=2.7.1rc1 overwrites any older pin.
    {
        "url":   "https://github.com/kimocoder/wifite2",
        "dest":  "/opt/wifite2",
        "label": "wifite2",
        "post_cmds": [
            ["pip3", "install", "--break-system-packages", "/opt/wifite2/"],
        ],
        "skip_if": "bin:wifite",
    },
]



def _dpkg_installed(pkg):
    try:
        r = subprocess.run(["dpkg", "-s", pkg],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return r.returncode == 0
    except FileNotFoundError:
        return False


def _rpm_installed(pkg):
    try:
        return subprocess.run(
            ["rpm", "-q", pkg],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode == 0
    except FileNotFoundError:
        return False


def _pip_installed(pkg_spec: str) -> bool:
    """Check whether a pip package is already importable."""
    import importlib.util
    name = pkg_spec.split(">=")[0].split("==")[0].split("[")[0].split("<")[0].strip()
    _IMPORT_MAP = {
        "python-whois": "whois", "beautifulsoup4": "bs4", "python-docx": "docx",
        "pyOpenSSL": "OpenSSL", "dnspython": "dns", "pyyaml": "yaml",
        "Pillow": "PIL", "charset-normalizer": "charset_normalizer",
        "flask-cors": "flask_cors", "flask-socketio": "flask_socketio",
        "flask-login": "flask_login", "python-engineio": "engineio",
        "python-socketio": "socketio", "python-dotenv": "dotenv",
        "python-nmap": "nmap", "python-dateutil": "dateutil",
        "service_identity": "service_identity", "scapy": "scapy",
        "pycryptodome": "Crypto", "pycryptodomex": "Cryptodome",
    }
    mod = _IMPORT_MAP.get(name, name.replace("-", "_"))
    try:
        return importlib.util.find_spec(mod) is not None
    except (ModuleNotFoundError, ValueError):
        return False


def _find_requirements(dest: str, hinted_path: str) -> str | None:
    """Locate a requirements file.

    Returns hinted_path if it exists. Otherwise searches dest recursively for
    any requirements*.txt and returns the first match. Returns None if nothing found.
    """
    if Path(hinted_path).exists():
        return hinted_path
    dest_path = Path(dest)
    if dest_path.exists():
        for candidate in sorted(dest_path.rglob("requirements*.txt")):
            warn(f"  Hinted path not found; using {candidate} instead")
            return str(candidate)
    return None


_MAKEFILE_SKIP_DIRS = {
    "contrib", "test", "tests", "examples", "doc", "docs", ".git",
    # Skip bundled auxiliary tooling that ships inside some repos
    "scripts", "airgraph-ng",
}


def _find_makefile(dest: str, hinted_dir: str) -> str | None:
    """Locate a directory that contains a Makefile, excluding auxiliary directories.

    Checks hinted_dir first, then searches dest recursively skipping contrib/,
    test/, and similar paths that hold build-support files rather than the main tool.
    Returns the containing directory path, or None if nothing suitable is found.
    """
    if (Path(hinted_dir) / "Makefile").exists():
        return hinted_dir
    dest_path = Path(dest)
    if dest_path.exists():
        for mf in sorted(dest_path.rglob("Makefile")):
            if any(part in _MAKEFILE_SKIP_DIRS for part in mf.parts):
                continue
            warn(f"Makefile not at {hinted_dir}; building in {mf.parent} instead")
            return str(mf.parent)
    note(f"No suitable Makefile found under {dest} — skipping build step")
    return None


def _install_requirements_filtered(label: str, req_path: str,
                                   exclude: set, dry_run: bool) -> None:
    """Install requirements.txt with certain packages filtered out."""
    import tempfile
    try:
        lines = Path(req_path).read_text().splitlines()
    except OSError as exc:
        error(f"{label}: could not read {req_path}: {exc}")
        return
    kept = []
    dropped = []
    for line in lines:
        pkg = line.strip().split("==")[0].split(">=")[0].split("<=")[0].split(
            "!=")[0].split("~=")[0].split("<")[0].split(">")[0].strip().lower()
        if pkg in exclude:
            dropped.append(line.strip())
        else:
            kept.append(line)
    if dropped:
        info(f"{label}: filtered out from requirements: {', '.join(dropped)}")
    if not kept:
        info(f"{label}: no remaining requirements after filtering — skipping")
        return
    needed = []
    for line in kept:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            needed.append(line)
            continue
        if _pip_installed(stripped):
            info(f"{label}:   ✓ {stripped} already installed")
        else:
            needed.append(line)
    if not needed:
        info(f"{label}: all requirements already installed — skipping")
        return
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False,
                                     prefix="aether_req_") as tmp:
        tmp.write("\n".join(needed) + "\n")
        tmp_path = tmp.name
    info(f"{label}: installing {len(needed)} missing requirements...")
    run(["pip3", "install", "--break-system-packages",
         "-r", tmp_path], dry_run=dry_run)
    try:
        Path(tmp_path).unlink()
    except OSError:
        pass


def clone_or_update(repo: dict, dry_run: bool) -> None:
    url      = repo["url"]
    dest     = repo["dest"]
    label    = repo["label"]
    dest_path = Path(dest)

    if dest_path.exists():
        info(f"{label}: directory exists — pulling latest changes…")
        rc = run(["git", "-C", dest, "pull", "--ff-only"], dry_run=dry_run)
        if rc != 0:
            warn(f"{label}: git pull failed — continuing with existing clone.")
    else:
        info(f"{label}: cloning {url} → {dest}")
        rc = run(["git", "clone", "--depth=1", url, dest], check=True, dry_run=dry_run)
        if rc != 0:
            error(f"{label}: clone failed — skipping post-install steps.")
            return

    skip_if = repo.get("skip_if")
    if skip_if:
        if skip_if.startswith("bin:"):
            bin_name = skip_if[4:]
            if shutil.which(bin_name):
                info(f"{label}: {bin_name} found — skipping post-install")
                return
        elif _pip_installed(skip_if):
            info(f"{label}: {skip_if} already installed — skipping post-install")
            return

    for cmd in repo.get("post_cmds") or []:
        resolved: list = list(cmd)
        skip = False

        # __filter_scapy__ — install requirements.txt with scapy lines removed
        if resolved and resolved[0] == "__filter_scapy__":
            req_path = resolved[1] if len(resolved) > 1 else ""
            actual = _find_requirements(dest, req_path)
            if actual is None:
                note(f"{label}: no requirements file found (tried {req_path}) — skipping")
                continue
            _install_requirements_filtered(label, actual, {"scapy"}, dry_run)
            continue

        # pip install with -r requirements.txt — check each line individually
        if resolved and resolved[0] == "pip3" and "-r" in resolved:
            ri = resolved.index("-r")
            if ri + 1 < len(resolved):
                req_path = resolved[ri + 1]
                actual = _find_requirements(dest, req_path)
                if actual is None:
                    note(f"{label}: no requirements file found (tried {req_path}) — skipping step")
                    continue
                flags = [a for a in resolved[1:] if a.startswith("-") and a not in ("-r",)]
                for line in Path(actual).read_text().splitlines():
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("-"):
                        continue
                    if _pip_installed(line):
                        info(f"{label}:   ✓ {line} already installed")
                        continue
                    info(f"{label}: pip install {line}")
                    run(["pip3", "install", "--break-system-packages"] + flags + [line],
                        dry_run=dry_run)
                continue

        # pip install with individual packages — check each before installing
        if resolved and resolved[0] == "pip3" and "install" in resolved and "-r" not in resolved:
            flags = []
            pkgs = []
            past_install = False
            for a in resolved[1:]:
                if a == "install":
                    past_install = True
                    continue
                if not past_install:
                    continue
                if a.startswith("-"):
                    flags.append(a)
                else:
                    pkgs.append(a)
            missing = []
            for pkg in pkgs:
                pkg_clean = pkg.rstrip("/")
                if pkg_clean.startswith("/"):
                    missing.append(pkg)
                elif _pip_installed(pkg_clean):
                    info(f"{label}:   ✓ {pkg} already installed")
                else:
                    missing.append(pkg)
            if not missing:
                info(f"{label}: all packages already installed — skipping step")
                continue
            deduped = list(dict.fromkeys(["--break-system-packages"] + flags))
            resolved = ["pip3", "install"] + deduped + missing

        # Resolve requirements.txt paths — hinted path may not match actual layout.
        for i, arg in enumerate(resolved):
            if isinstance(arg, str) and arg.endswith("requirements.txt"):
                actual = _find_requirements(dest, arg)
                if actual is None:
                    note(f"{label}: no requirements file found (tried {arg}) — skipping step")
                    skip = True
                    break
                resolved[i] = actual
        if skip:
            continue

        # Resolve make -C <dir> — the Makefile may be in a subdirectory.
        if resolved and resolved[0] == "make" and "-C" in resolved:
            ci = resolved.index("-C")
            if ci + 1 < len(resolved):
                actual_dir = _find_makefile(dest, resolved[ci + 1])
                if actual_dir is None:
                    note(f"{label}: no Makefile found under {dest} — skipping build")
                    skip = True
                else:
                    resolved[ci + 1] = actual_dir
        if skip:
            continue

        info(f"{label}: post-install: {' '.join(str(c) for c in resolved)}")
        run(resolved, dry_run=dry_run)


def phase_git(os_id: str, dry_run: bool) -> None:
    phase_header("PHASE 4 — Git Repositories")
    if os_id == "macos":
        note("Skipping git tool clones on macOS — these tools require Linux.")
        return
    for repo in GIT_REPOS:
        clone_or_update(repo, dry_run)
    note("eaphammer --setup (hostapd-wpe compilation) was skipped.")
    note("Python 3.13 + system dnspython >= 2.4 conflict prevents it from running.")
    note("To compile hostapd-wpe manually after resolving the conflict:")
    note("  python3 /opt/eaphammer/eaphammer --setup")
    success("Git phase complete.")


# ---------------------------------------------------------------------------
# Symlinks
# ---------------------------------------------------------------------------

SYMLINKS = {
    "/usr/local/bin/aether":    "/opt/pr0t31n/Aether/aether.py",
    "/usr/local/bin/eaphammer": "/opt/eaphammer/eaphammer",
}


def phase_symlinks(dry_run: bool) -> None:
    phase_header("PHASE 5 — Symlinks")
    for link, target in SYMLINKS.items():
        target_path = Path(target)
        link_path   = Path(link)
        if not target_path.exists():
            warn(f"Target not found: {target} — symlink will be created anyway.")
        if link_path.is_symlink() or link_path.exists():
            info(f"Removing existing: {link}")
            if not dry_run:
                try:
                    link_path.unlink()
                except OSError as exc:
                    error(f"Could not remove {link}: {exc}")
                    continue
        info(f"Creating symlink: {link} → {target}")
        if not dry_run:
            try:
                link_path.symlink_to(target)
                # Only chmod the target if it isn't already executable.
                # Previously this unconditionally chmod'd 0o755, which
                # broke `git pull` on every appliance — git committed
                # aether.py at 644 and the chmod flipped the mode bit,
                # which git sees as a local modification.  Skipping when
                # already-executable keeps the symlink usable without
                # touching files that are committed at the correct mode.
                if target_path.exists() and not os.access(str(target_path), os.X_OK):
                    target_path.chmod(0o755)
                success(f"Symlink created: {link}")
            except OSError as exc:
                error(f"Could not create symlink {link}: {exc}")


# ---------------------------------------------------------------------------
# Post-install verification
# ---------------------------------------------------------------------------

VERIFY_TOOLS = [
    # aircrack-ng suite
    "aircrack-ng", "airodump-ng", "aireplay-ng", "airmon-ng",
    # WPS
    "reaver", "wash",
    # PMKID capture / conversion
    "hcxdumptool", "hcxpcapngtool",
    # cracking
    "hashcat", "asleap",
    # automated wifi attacks
    "wifite",
    # EAP attacks
    "eaphammer",
    # rogue AP / post-connection phases
    "hostapd", "dnsmasq", "nmap", "arpspoof", "mdk4", "responder", "bettercap",
]


# ---------------------------------------------------------------------------
# Phase — NetworkManager exclusion + driver quirks (Pi-class stability)
# ---------------------------------------------------------------------------

NM_UNMANAGED_TEMPLATE = """\
# Installed by Aether — keeps the attack radio out of NetworkManager's hands
# so monitor-mode use doesn't disrupt other network services, and so NM's
# periodic random-MAC scans don't wedge the USB WiFi driver after Aether
# sessions.  Comment out or remove this file to let NM manage the radio
# again.
[keyfile]
unmanaged-devices=interface-name:{iface}
"""

MT76_MODPROBE_CONF = """\
# Aether: mt76 driver tuning for Raspberry Pi 4 USB 3.0 controller.
# Disables scatter-gather DMA which improves stability of mt76x2u under
# sustained monitor-mode use.  Costs ~5% throughput, eliminates a known
# class of USB transfer hangs that lead to kernel deadlocks.
options mt76_usb disable_usb_sg=1
"""


def _autodetect_attack_radio() -> str:
    """Return the first USB-attached WiFi interface name, or ''.  Used to
    decide which radio to mark unmanaged by default.  Operator can edit
    the resulting conf to override."""
    sys_net = Path("/sys/class/net")
    if not sys_net.exists():
        return ""
    for iface_dir in sorted(sys_net.iterdir()):
        if not iface_dir.name.startswith("wl"):
            continue
        try:
            real_path = (iface_dir / "device").resolve()
            if "usb" in str(real_path):
                return iface_dir.name
        except OSError:
            continue
    return ""


def phase_nm_config(dry_run: bool) -> None:
    phase_header("PHASE — NetworkManager attack-radio exclusion")
    if not shutil.which("nmcli"):
        info("NetworkManager not installed; skipping.")
        return
    attack_iface = _autodetect_attack_radio()
    if not attack_iface:
        info("No USB WiFi adapter detected; skipping NM exclusion.")
        info("Re-run after attaching the attack radio, or edit "
             "/etc/NetworkManager/conf.d/99-aether-radio.conf manually "
             "to set unmanaged-devices=interface-name:<your-iface>")
        return
    conf_path = Path("/etc/NetworkManager/conf.d/99-aether-radio.conf")
    content   = NM_UNMANAGED_TEMPLATE.format(iface=attack_iface)
    info(f"Writing {conf_path} ({attack_iface} -> unmanaged)")
    if not dry_run:
        try:
            conf_path.parent.mkdir(parents=True, exist_ok=True)
            conf_path.write_text(content)
            run(["systemctl", "reload", "NetworkManager"],
                check=False, dry_run=dry_run)
            success(f"NetworkManager will no longer touch {attack_iface}")
        except OSError as exc:
            error(f"Failed: {exc}")


def phase_mt76_quirks(dry_run: bool) -> None:
    phase_header("PHASE — mt76 driver quirks (Pi 4 only)")
    cpuinfo = ""
    cpu_path = Path("/proc/cpuinfo")
    if cpu_path.exists():
        try:
            cpuinfo = cpu_path.read_text()
        except OSError:
            pass
    if "Raspberry Pi" not in cpuinfo and "BCM2711" not in cpuinfo:
        info("Not a Pi 4 — skipping mt76 modprobe quirks.")
        return
    target = Path("/etc/modprobe.d/aether-mt76.conf")
    info(f"Writing {target} (disable_usb_sg=1 for Pi 4 USB stability)")
    if not dry_run:
        try:
            target.write_text(MT76_MODPROBE_CONF)
            success("mt76 driver will load with safer options on next boot.")
            info("Active session may still use old options until reboot or "
                 "modprobe -r mt76x2u && modprobe mt76x2u.")
        except OSError as exc:
            error(f"Failed: {exc}")


def phase_wordlists(dry_run: bool) -> None:
    """Download SecLists probable-v2-wpa-top4800.txt for Crucible-managed WPA cracking.

    Aether's default base wordlist is rockyou.txt (covered by the kali apt package
    'wordlists'). Crucible-managed sessions additionally invoke Aether with
    probable-v2-wpa-top4800.txt for higher-precision WPA-specific coverage. This
    phase fetches that list to /usr/share/wordlists/ idempotently — if the file
    is already present and non-empty, the download is skipped."""
    phase_header("PHASE 6 — WPA WORDLIST DOWNLOAD (SecLists)")
    wl_dir   = Path("/usr/share/wordlists")
    target   = wl_dir / "probable-v2-wpa-top4800.txt"
    url      = ("https://raw.githubusercontent.com/danielmiessler/SecLists/"
                "refs/heads/master/Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt")

    if target.exists() and target.stat().st_size > 0:
        success(f"Already present ({target.stat().st_size:,} bytes): {target}")
        return

    if dry_run:
        info(f"[DRY-RUN] Would download {url}")
        info(f"[DRY-RUN] → {target}")
        return

    if not is_root():
        note(f"Not running as root — cannot write to {wl_dir}.")
        warn(f"Manually: sudo curl -sSL -o {target} {url}")
        return

    try:
        wl_dir.mkdir(parents=True, exist_ok=True)
        info(f"Downloading probable-v2-wpa-top4800.txt → {target}")
        info(f"Source: {url}")

        # raw.githubusercontent.com → jsDelivr → GitHub API (see _gh_fetch)
        if not _gh_fetch(url, target):
            raise RuntimeError("all download sources failed")

        if target.exists() and target.stat().st_size > 0:
            target.chmod(0o644)
            success(f"Downloaded {target.stat().st_size:,} bytes: {target}")
        else:
            error("Download produced empty file.")
            error(f"Manually: sudo curl -sSL -o {target} {url}")
    except subprocess.CalledProcessError as exc:
        error(f"Download command failed (exit {exc.returncode}).")
        error(f"Manually: sudo curl -sSL -o {target} {url}")
    except Exception as exc:
        error(f"Download failed: {exc}")
        error(f"Manually: sudo curl -sSL -o {target} {url}")


def phase_verify() -> None:
    phase_header("POST-INSTALL SUMMARY")
    all_ok = True
    for tool in VERIFY_TOOLS:
        found = shutil.which(tool)
        if found:
            success(f"{tool:25s} found at {found}")
        else:
            warn(f"{tool:25s} NOT FOUND")
            all_ok = False

    # Check git-cloned tools that don't land in PATH
    git_tool_paths = [
        ("/opt/dragonslayer",          "dragonslayer"),
        ("/opt/dragondrain-and-time",  "dragondrain-and-time"),
        ("/opt/krackattacks-scripts",  "krackattacks-scripts"),
    ]
    for path, label in git_tool_paths:
        if Path(path).exists():
            success(f"{label:25s} found at {path}")
        else:
            warn(f"{label:25s} NOT FOUND at {path}")
            all_ok = False

    print()
    if all_ok:
        success("All tools verified successfully.")
    else:
        note("Some tools were not found. Check the output above and install manually if needed.")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Aether installer — wireless penetration testing orchestrator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--skip-apt",  action="store_true", help="Skip system package installation")
    p.add_argument("--skip-pip",  action="store_true", help="Skip pip package installation")
    p.add_argument("--skip-go",   action="store_true", help="Skip Go tool installation")
    p.add_argument("--skip-git",  action="store_true", help="Skip git repository cloning")
    p.add_argument("--check",     action="store_true", help="Dry-run — print commands without executing")
    return p.parse_args()


def _check_prereqs():
    """Verify required system tools are present before attempting install."""
    REQUIRED = [
        ("git",  "git — required for cloning tool repositories"),
        ("pip3", "pip3 — required for Python packages (apt: python3-pip)"),
        ("curl", "curl — required for downloading assets"),
    ]
    missing = []
    for binary, desc in REQUIRED:
        if not shutil.which(binary):
            missing.append(f"  ✗ {binary}  ({desc})")
    if missing:
        print(f"\nERROR: Missing required prerequisites:\n")
        for m in missing:
            print(m)
        print(f"\nInstall them first, then re-run install.py.\n")
        sys.exit(1)


def main() -> None:
    _gh_preflight()
    # Line-buffer stdout so phase headers appear before subprocess output in logs
    sys.stdout.reconfigure(line_buffering=True)

    _check_prereqs()

    args = parse_args()
    dry_run = args.check

    cprint("\n" + "=" * 60, GREEN, bold=True)
    cprint("  Aether Installer  —  v1.6.0", GREEN, bold=True)
    cprint("  Wireless Penetration Testing Orchestrator", GREEN, bold=True)
    cprint("=" * 60 + "\n", GREEN, bold=True)

    if dry_run:
        warn("DRY-RUN MODE — no changes will be made to this system.\n")

    os_id = detect_os()
    info(f"Detected OS: {os_id}")

    # Windows gate
    if os_id == "windows":
        error("Aether is designed for Linux. Windows is not supported.")
        error("Wireless monitor mode and injection require Linux with a compatible adapter.")
        sys.exit(1)

    # macOS advisory
    if os_id == "macos":
        warn("macOS detected. Monitor mode and most Aether phases require Linux.")
        warn("Only a limited subset of tools will be installed via Homebrew.")

    # Phase 1 — system packages
    if not args.skip_apt:
        if os_id in ("kali", "ubuntu"):
            phase_apt(dry_run)
        elif os_id == "rhel":
            phase_dnf(dry_run)
        elif os_id == "suse":
            phase_zypper(dry_run)
        elif os_id == "macos":
            phase_brew(dry_run)
        else:
            note(f"Unknown OS '{os_id}' — skipping system package phase.")
    else:
        info("Skipping system package phase (--skip-apt).")

    # Phase 2 — pip
    if not args.skip_pip:
        phase_pip(dry_run)
    else:
        info("Skipping pip phase (--skip-pip).")

    # Phase 3 — Go
    if not args.skip_go:
        phase_go(dry_run)
    else:
        info("Skipping Go phase (--skip-go).")

    # Phase 4 — Git
    if not args.skip_git:
        phase_git(os_id, dry_run)
    else:
        info("Skipping git phase (--skip-git).")

    # Phase 5 — Symlinks
    if not dry_run and os_id != "windows":
        if is_root():
            phase_symlinks(dry_run)
        else:
            note("Not running as root — skipping symlink creation.")
    elif dry_run:
        phase_symlinks(dry_run)

    # Phase — NetworkManager exclusion + Pi 4 mt76 driver quirks.
    # Both are best-effort; root recommended but installer continues either
    # way (the per-session helpers in aether.py still work without them).
    if is_root() or dry_run:
        phase_nm_config(dry_run)
        phase_mt76_quirks(dry_run)
    else:
        note("Not running as root — skipping NM exclusion + mt76 quirks.")

    # Phase 6 — WPA wordlists (SecLists probable-v2-wpa-top4800.txt for Crucible-managed runs)
    phase_wordlists(dry_run)

    # Verify
    phase_verify()

    print()
    cprint("  Aether installation complete.", GREEN, bold=True)
    cprint("  Run:  aether --help  to get started.\n", CYAN)


if __name__ == "__main__":
    main()
