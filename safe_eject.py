#!/usr/bin/env python3
"""
SafeEject: see what is keeping a macOS volume busy, close it, and eject the disk safely.

A single file that only uses the Python standard library. It runs as a CLI or
as a small dashboard served on 127.0.0.1.
"""

import argparse
import fcntl
import http.client
import json
import os
import plistlib
import pwd
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import unicodedata
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Callable, NamedTuple, Optional, Union
from urllib.parse import urlparse, parse_qs

__version__ = "1.2.0"

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

SCAN_TIMEOUT = 10
PROCESS_EXIT_TIMEOUT = 3
# Apps get longer: they may have to save and close many windows first
APP_QUIT_TIMEOUT = 10
# A slow disk can need a while to write what is still in memory
EJECT_TIMEOUT = 90
ADMIN_PROMPT_TIMEOUT = 120
MAX_REQUEST_BYTES = 64 * 1024
MAX_FILES_PER_PROCESS = 50
# The API can terminate processes, so the server only ever binds to loopback.
LOCAL_HOST = "127.0.0.1"
# Commands are looked up in the folders of macOS only, never in the user's own PATH
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


class LockScanError(RuntimeError):
    """The scan did not complete; it must never be read as an empty lock list."""


class LockList(list):
    """
    The locks a scan found, plus what the scan couldn't check. Notes are about other
    disks, and also_ejects lists the volumes that go together with the scanned one.
    """

    def __init__(self, locks=(), warnings=(), notes=(), also_ejects=()):
        super().__init__(locks)
        self.warnings = list(warnings)
        self.notes = list(notes)
        self.also_ejects = list(also_ejects)


class QuitResult(NamedTuple):
    """
    How a quit request ended. The reason tells failures apart:
    "timeout" ignored the signal, "waiting" is an app that was asked and is still
    open, "refused" and "changed" were never asked, "not_allowed" needs more rights,
    and "restarted" is a background service that macOS started again.
    """
    success: bool
    message: str
    reason: str = ""


# Keywords used to group processes by name
AI_PROCESSES = {
    "claude", "cursor", "cursor-agent", "ollama", "gemini", "chatgpt",
    "lmstudio", "lm studio", "jan", "copilot", "codex", "skycomputeruse", "openai",
    "antigravity"
}
DEV_PROCESSES = {
    "python", "python3", "node", "node_repl", "npm", "yarn", "pnpm", "bun", "deno",
    "git", "ruby", "go", "cargo", "rustc", "java", "docker", "dockerd",
    "code", "vscodium", "zed", "rg", "ripgrep", "make", "cmake", "swift",
    "language_server", "xcode"
}
TERMINAL_PROCESSES = {"zsh", "bash", "fish", "sh", "ssh", "iterm2", "terminal", "alacritty", "kitty", "warp"}
SYSTEM_PROCESSES = {
    "mds", "mds_stores", "mdworker", "mdworker_shared", "fseventsd",
    "finder", "quicklook", "diskarbitrationd", "kernel_task", "launchd",
    "coreservicesd", "securityd", "distnoted", "cfprefsd", "spotlight"
}
# Work that must not be cut short. These are matched as whole names: "cp" or "tar"
# somewhere in an app's name says nothing about what the app is doing.
COPY_PROCESSES = {
    "cp", "mv", "gcp", "gmv", "dd", "gdd", "rsync", "openrsync", "ditto", "tar", "bsdtar", "gtar",
    "cpio", "pax", "scp", "sftp", "sftp-server", "zip", "unzip", "7z", "7za", "7zz", "hdiutil", "asr",
    "rclone", "restic", "borg", "backupd", "desktopserviceshelper", "archive utility"
}
# These also wait for commands; they are only copying while they have a file open
INTERACTIVE_COPY_PROCESSES = {"sftp", "sftp-server"}
VM_PROCESSES = {
    "com.apple.virtualization.virtualmachine", "vmware-vmx", "prl_vm_app", "virtualboxvm",
    "vboxheadless", "qemulauncher", "hyperkit", "com.docker.hyperkit", "vfkit", "krunkit"
}
VM_PREFIXES = ("qemu-system-",)
# Programs that run virtual machines through a macOS service, which doesn't say whose
# virtual machine it is. While one is running, any of these may be the owner.
VM_HOSTS = {"utm", "limactl", "tart", "com.docker.backend"}
A_VIRTUAL_MACHINE = "a virtual machine"
THIS_TOOL = "SafeEject"
# The processes behind attached disk images
IMAGE_PROCESSES = {"diskimages-helper", "diskimagesiod"}
IGNORED_COMMANDS = {"lsof", "fuser", "safe_eject"}
# Ancestors that say nothing about who really started a process
LAUNCHER_PROCESSES = {"zsh", "bash", "fish", "sh", "login", "sudo", "tmux", "screen", "launchd"}
SHELLS = {"zsh", "bash", "fish", "sh", "dash", "ksh", "tcsh", "csh"}
# One of these may be showing the dashboard
BROWSERS = {"safari", "google chrome", "firefox", "microsoft edge", "arc", "brave browser", "opera", "vivaldi",
            "chromium", "orion", "duckduckgo", "zen", "dia", "comet", "chatgpt atlas"}

CATEGORY_LABELS = {
    "ai": "AI agent",
    "dev": "Developer tool",
    "terminal": "Terminal",
    "system": "macOS service",
    "app": "App",
    "copy": "Copy or backup",
    "vm": "Virtual machine",
    "image": "Disk image",
}
# Never closed in bulk, and never ejected over
WORK_CATEGORIES = {"copy", "vm", "image"}
# Unfinished work comes first, then AI agents and dev tools; macOS services come last
CATEGORY_ORDER = {c: i for i, c in enumerate(("copy", "vm", "image", "ai", "dev", "terminal", "app", "system"))}

DATABASE_SUFFIXES = ("-wal", "-shm", "-journal", ".db", ".sqlite", ".sqlite3")
CODE_SUFFIXES = (".dylib", ".so", ".node", ".bundle")
APP_BUNDLE_RE = re.compile(r"/([^/]+)\.app/")
# Programs that come with macOS live here; "Path Finder" or "SpotlightX" don't
MACOS_PATHS = ("/System/", "/usr/", "/sbin/", "/bin/")
# Everything in these folders is a background part of macOS, except the apps in the last ones
MACOS_SERVICE_PATHS = ("/System/Library/", "/System/Cryptexes/App/usr/libexec/", "/usr/libexec/")
MACOS_APP_PATHS = ("/System/Library/CoreServices/Applications/", "/System/Library/CoreServices/Installer.app/")
# Apps people open themselves live here; other bundles are tools shipped as .app
INSTALLED_APP_RE = re.compile(r"^(/System/|(/Users/[^/]+)?/Applications/)")
# Where an app keeps the helpers that are part of it. Other folders, like Xcode's
# Contents/Developer, hold separate tools, and login items are apps of their own.
APP_HELPER_RE = re.compile(r"Contents/(MacOS|Frameworks|PlugIns|XPCServices|Helpers|Library(?!/LoginItems/))/")
# Shared folders of other computers: there is no cable to unplug, and a lost server
# can block whoever reads them
NETWORK_FILESYSTEMS = {"smbfs", "afpfs", "nfs", "webdav", "cifs", "ftp"}
# Said wherever a disk is called ejected: other disks can hang on the same cable
UNPLUG_NOW = "You can unplug it now. If another disk uses the same cable, eject that one first."
VERSION_RE = re.compile(r"\d+(\.\d+)+")
# What lsof says about a disk or share that doesn't respond, followed by indented details
LSOF_STAT_WARNING_RE = re.compile(r"lsof: WARNING: can't stat\(\) \S+ file system (/.*)")


def utf8_env() -> dict[str, str]:
    """Without a UTF-8 locale, lsof and ps write "ü" as an escape code and paths don't match."""
    return {**os.environ, "LC_ALL": "en_US.UTF-8"}


def _nfc(path: str) -> str:
    """The same "ü" can be stored in two ways; some disks return the other one."""
    return unicodedata.normalize("NFC", path)


def mounted_path(path: str) -> str:
    """
    Resolves a volume path to the exact spelling macOS mounted it under. lsof doesn't
    find a volume when an accented letter in its name is stored in the other way.
    """
    path = os.path.realpath(path)
    if path.isascii():
        return path
    open_for_events_only, get_path = 0x8000, 50  # O_EVTONLY and F_GETPATH
    try:
        fd = os.open(path, open_for_events_only)
        try:
            return os.fsdecode(fcntl.fcntl(fd, get_path, bytes(1024)).split(b"\0")[0])
        finally:
            os.close(fd)
    except OSError:
        return path


def volume_of(path: str, volumes: list[str]) -> Optional[str]:
    """Returns which of the volumes a path is on, if any."""
    path = _nfc(path)
    for volume in sorted(volumes, key=len, reverse=True):
        if path == _nfc(volume) or path.startswith(_nfc(volume).rstrip("/") + "/"):
            return volume
    return None


def _matches_keyword(lowered: str, keyword: str) -> bool:
    """
    The keyword must start a word. Keywords shorter than 4 letters must match a
    whole word, so "go" doesn't catch Google Chrome and "sh" doesn't catch Photoshop.
    """
    end = "" if len(keyword) >= 4 else r"(?![a-z0-9])"
    return re.search(r"(?<![a-z0-9])" + re.escape(keyword) + end, lowered) is not None


def classify_process(name: str, pid: int, executable: str = "") -> tuple[str, str, bool]:
    """
    Groups a process by its name. A full path, when there is one, has to agree
    before something counts as a part of macOS.
    Returns: (category_id, category_label, is_system)
    """
    lowered = name.lower()
    if lowered in COPY_PROCESSES:
        return "copy", CATEGORY_LABELS["copy"], False
    if lowered in VM_PROCESSES or lowered.startswith(VM_PREFIXES):
        return "vm", CATEGORY_LABELS["vm"], False
    if lowered in IMAGE_PROCESSES:
        return "image", CATEGORY_LABELS["image"], False
    may_be_macos = not executable.startswith("/") or executable.startswith(MACOS_PATHS)
    if may_be_macos and (pid <= 100 or any(_matches_keyword(lowered, k) for k in SYSTEM_PROCESSES)):
        return "system", CATEGORY_LABELS["system"], True

    for category, keywords in (("ai", AI_PROCESSES), ("dev", DEV_PROCESSES), ("terminal", TERMINAL_PROCESSES)):
        if any(_matches_keyword(lowered, k) for k in keywords):
            return category, CATEGORY_LABELS[category], False

    if executable.startswith(MACOS_SERVICE_PATHS) and not executable.startswith(MACOS_APP_PATHS):
        return "system", CATEGORY_LABELS["system"], True
    return "app", CATEGORY_LABELS["app"], False


def display_name(executable: str) -> str:
    """
    Turns an executable path into a readable process name. Tools installed as
    versioned binaries (such as ~/.local/share/claude/versions/2.1.3) are named
    after their folder instead of the version number. Login shells lose their "-".
    """
    base = os.path.basename(executable.rstrip("/")) or executable
    if VERSION_RE.fullmatch(base) and "/versions/" in executable:
        base = os.path.basename(executable.split("/versions/")[0]) or base
    return base.lstrip("-")


def app_name(executable: str) -> Optional[str]:
    """Returns the outermost .app bundle an executable belongs to, if any."""
    match = APP_BUNDLE_RE.search(executable)
    return match.group(1) if match else None


def get_process_table() -> dict[int, tuple[int, str]]:
    """Maps each PID to (parent PID, executable path) with a single ps call. Best effort."""
    try:
        res = subprocess.run(["ps", "-axo", "pid=,ppid=,comm="], capture_output=True, encoding="utf-8",
                             errors="replace", env=utf8_env(), timeout=SCAN_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return {}
    table = {}
    for line in res.stdout.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            table[int(parts[0])] = (int(parts[1]), parts[2].strip())
    return table


def process_start_times(pids: list[int]) -> Optional[dict[int, str]]:
    """
    Maps the PIDs that are running to their start time. macOS hands PIDs out again,
    so only PID and start time together name a process. None when ps doesn't answer.
    """
    if not pids:
        return {}
    try:
        # The C locale keeps the format the same between two scans
        res = subprocess.run(["ps", "-o", "pid=,lstart=", "-p", ",".join(map(str, pids))], capture_output=True,
                             text=True, env={**os.environ, "LC_ALL": "C"}, timeout=SCAN_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    # ps exits with 1 when some of the PIDs are gone, which is an answer too
    if res.returncode not in (0, 1) or res.stderr.strip():
        return None
    found = {}
    for line in res.stdout.splitlines():
        pid, _, started = line.strip().partition(" ")
        if pid.isdigit():
            found[int(pid)] = " ".join(started.split())
    return found


class ProcessState(NamedTuple):
    parent: int
    status: str
    command: str


def process_states() -> dict[int, ProcessState]:
    """Maps each PID to its parent, its ps status and its full command line. Best effort."""
    try:
        res = subprocess.run(["ps", "-axo", "pid=,ppid=,stat=,args="], capture_output=True, encoding="utf-8",
                             errors="replace", env=utf8_env(), timeout=SCAN_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return {}
    states = {}
    for line in res.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
            states[int(parts[0])] = ProcessState(int(parts[1]), parts[2], parts[3] if len(parts) > 3 else "")
    return states


def is_interactive_shell(command: str) -> bool:
    """True for a shell that waits for typed commands, not for one that runs a script."""
    program, *arguments = command.split() or [""]
    if os.path.basename(program).lstrip("-") not in SHELLS:
        return False
    flags = "".join(a[1:] for a in arguments if re.fullmatch(r"-[A-Za-z]+", a))
    return "c" not in flags and ("i" in flags or all(a.startswith("-") for a in arguments))


def is_prompt_helper(pid: int, states: dict[int, ProcessState]) -> bool:
    """
    True for what a prompt theme such as Powerlevel10k keeps running behind an idle
    shell: gitstatusd, started from a copy of the shell itself.
    """
    state = states[pid]
    if os.path.basename(state.command.split(" ")[0]).startswith("gitstatusd"):
        return True
    children = [p for p, other in states.items() if other.parent == pid]
    return (bool(children) and state.parent in states and state.command == states[state.parent].command
            and all(is_prompt_helper(p, states) for p in children))


def service_labels() -> dict[int, str]:
    """Maps PIDs to the background services other software set up for this user. Best effort."""
    try:
        res = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=SCAN_TIMEOUT)
        rows = [line.split("\t", 2) for line in res.stdout.splitlines()]
        return {int(row[0]): row[2] for row in rows if len(row) == 3 and row[0].isdigit()
                and not row[2].startswith(("com.apple.", "application."))}
    except Exception:
        return {}


def describe_origin(pid: int, table: dict[int, tuple[int, str]]) -> dict:
    """
    Finds the app a process belongs to and the program that started it, so the
    user knows which window to close. Shells and launchers in between are skipped.
    """
    origin = {"app": None, "own_app": False, "parent": None}
    own_bundle = None
    seen = set()
    current = pid
    while current in table and current > 1 and current not in seen:
        seen.add(current)
        ppid, executable = table[current]
        bundle = app_name(executable)
        if current == pid:
            # Only a process named after its app (like "Cursor Helper" in Cursor) is
            # part of it. Tools shipped inside an app, like Xcode's Python, are not.
            name = display_name(executable).lower()
            own_bundle = bundle if bundle and name.startswith(bundle.lower()) else None
        elif bundle and bundle != own_bundle and INSTALLED_APP_RE.match(executable):
            # A tool shipped as its own .app (like Claude Code's CLI) still runs
            # inside another app, such as a terminal; that one is more useful.
            origin["app"] = bundle
            return origin
        elif (bundle is None or bundle != own_bundle) and origin["parent"] is None:
            name = display_name(executable)
            if name.lower() not in LAUNCHER_PROCESSES:
                origin["parent"] = name
        current = ppid
    if own_bundle:
        origin["app"], origin["own_app"] = own_bundle, True
    return origin


def app_bundle_path(executable: str) -> Optional[str]:
    """Returns the path of the outermost .app bundle an executable belongs to, if any."""
    match = APP_BUNDLE_RE.search(executable)
    return executable[:match.end() - 1] if match else None


def ancestors(pid: int, table: dict[int, tuple[int, str]]) -> list[int]:
    """Lists the parents of a process, the closest one first."""
    found = []
    current = table.get(pid, (0, ""))[0]
    while current > 1 and current != pid and current not in found:
        found.append(current)
        current = table.get(current, (0, ""))[0]
    return found


def own_ancestors(table: dict[int, tuple[int, str]]) -> set[int]:
    """The programs SafeEject was started from. Closing one of them can close SafeEject."""
    return {os.getppid(), *ancestors(os.getpid(), table)}


def main_app_pid(pid: int, table: dict[int, tuple[int, str]]) -> Optional[int]:
    """
    Finds the process to ask when an app has to quit: "Cursor Helper (Plugin)"
    leads to Cursor. Returns None for processes that aren't part of an app.
    """
    executable = table.get(pid, (0, ""))[1]
    bundle = app_bundle_path(executable)
    if not bundle or not APP_HELPER_RE.match(executable[len(bundle) + 1:]):
        return None
    main_dir = bundle + "/Contents/MacOS"
    # With several copies of an app open, the parents tell which one this belongs to
    for candidate in reversed(ancestors(pid, table)):
        if os.path.dirname(table.get(candidate, (0, ""))[1]) == main_dir:
            return candidate
    if os.path.dirname(executable) == main_dir:
        return pid
    running = [p for p, (_, path) in table.items() if os.path.dirname(path) == main_dir]
    return running[0] if len(running) == 1 else None


def lock_kind(fd: str, file_type: str, path: str, executable: str = "") -> str:
    """
    Names how a process uses a path, from lsof's file descriptor and type fields.
    macOS lsof marks both code and memory-mapped data files as "txt", so only the
    executable and libraries count as the program itself.
    """
    if fd in ("cwd", "rtd"):
        return "cwd"
    lowered = path.lower()
    if fd == "txt" and (path == executable or "/contents/macos/" in lowered
                        or ".framework/" in lowered or lowered.endswith(CODE_SUFFIXES)):
        return "program"
    if lowered.endswith(DATABASE_SUFFIXES):
        return "database"
    if fd in ("txt", "mem") or fd.startswith("mmap"):
        return "mapped"
    if file_type == "DIR":
        return "directory"
    return "file"


def get_username(uid_val: str) -> str:
    """Turns a UID into a user name."""
    try:
        return pwd.getpwuid(int(uid_val)).pw_name
    except Exception:
        return str(uid_val)


def is_network_mount(source: str, fs_type: str) -> bool:
    """
    True for what isn't on a disk of this Mac. macFUSE serves both: sshfs shows an
    address as its source, while a driver such as NTFS-3G shows the disk.
    """
    return fs_type in NETWORK_FILESYSTEMS or ("fuse" in fs_type and not source.startswith("/dev/"))


def get_volume_info(mount_point: str) -> Optional[dict]:
    """Reads volume details with diskutil info -plist."""
    try:
        cmd = ["diskutil", "info", "-plist", mount_point]
        res = subprocess.run(cmd, capture_output=True, check=True, timeout=SCAN_TIMEOUT)
        plist = plistlib.loads(res.stdout)

        total_size = plist.get("TotalSize") or plist.get("APFSContainerSize") or 0
        free_space = plist.get("FreeSpace") or plist.get("APFSContainerFree") or 0
        used_space = plist.get("CapacityInUse") or 0

        # Since Catalina the internal disk is split into a read-only system volume (/)
        # and a data volume (/System/Volumes/Data). Add the data volume's usage so the
        # total matches what Finder shows.
        if mount_point == "/" and os.path.exists("/System/Volumes/Data"):
            try:
                data_res = subprocess.run(["diskutil", "info", "-plist", "/System/Volumes/Data"],
                                          capture_output=True, timeout=SCAN_TIMEOUT)
                if data_res.returncode == 0:
                    data_plist = plistlib.loads(data_res.stdout)
                    data_used = data_plist.get("CapacityInUse", 0)
                    data_total = data_plist.get("APFSContainerSize", 0)
                    data_free = data_plist.get("APFSContainerFree", 0)

                    if data_total > 0:
                        total_size = data_total
                    if data_free > 0:
                        free_space = data_free

                    used_space = used_space + data_used
            except Exception:
                pass

        if used_space == 0 and total_size >= free_space:
            used_space = total_size - free_space

        used_percent = 0.0
        if total_size > 0:
            used_percent = round((used_space / total_size) * 100, 1)

        is_external = plist.get("Internal") is False or plist.get("BusProtocol") in {"USB", "Thunderbolt", "FireWire"}
        is_ejectable = plist.get("Ejectable", False)

        return {
            # Two disks can have the same name, but never the same folder in /Volumes. That one
            # also stays the same when the other disk is gone, and the commands accept it.
            "name": os.path.basename(mount_point) or plist.get("VolumeName") or "Untitled",
            "mount_point": mount_point,
            # Tells whether a disk that is connected again is the one from before
            "uuid": plist.get("VolumeUUID") or "",
            "fs_type": plist.get("FilesystemUserVisibleName") or plist.get("FilesystemName") or "APFS",
            "bus_protocol": plist.get("BusProtocol") or "Unknown",
            "total_size": total_size,
            "used_space": used_space,
            "used_percent": used_percent,
            "is_external": is_external,
            "is_ejectable": is_ejectable,
            "is_system_root": mount_point == "/",
        }
    except Exception:
        # Fall back to os.statvfs when diskutil fails
        try:
            st = os.statvfs(mount_point)
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            used = total - free
            pct = round((used / total) * 100, 1) if total > 0 else 0
            return {
                "name": os.path.basename(mount_point) or "Disk",
                "mount_point": mount_point,
                "fs_type": "Unknown",
                "bus_protocol": "External" if mount_point.startswith("/Volumes/") else "Internal",
                "total_size": total,
                "used_space": used,
                "used_percent": pct,
                "is_external": mount_point.startswith("/Volumes/"),
                "is_ejectable": mount_point.startswith("/Volumes/"),
                "is_system_root": mount_point == "/",
            }
        except Exception:
            return None


def list_all_volumes() -> list[dict]:
    """Lists every reachable volume mounted on this Mac, except network shares."""
    volumes = []
    seen_mounts = set()

    # 1. Find volumes under /Volumes/ and the root volume in `mount` output
    try:
        res = subprocess.run(["mount"], capture_output=True, text=True, check=True, timeout=SCAN_TIMEOUT)
        for line in res.stdout.splitlines():
            # Format: /dev/disk7s1 on /Volumes/MyDisk (apfs, ...)
            if " on " in line and " (" in line:
                try:
                    source, rest = line.split(" on ", 1)
                    after_on, _, options = rest.rpartition(" (")
                    mount_path = after_on.strip()
                    if is_network_mount(source, re.split(r"[,)]", options)[0]):
                        seen_mounts.add(mount_path)
                        continue
                    # Mounts that Finder hides too, such as older Time Machine backups
                    if mount_path != "/" and ("nobrowse" in re.split(r"[,) ]+", options) or "/." in mount_path):
                        seen_mounts.add(mount_path)
                        continue
                    if mount_path.startswith("/Volumes/") or mount_path == "/":
                        if mount_path not in seen_mounts and os.path.exists(mount_path):
                            info = get_volume_info(mount_path)
                            if info:
                                volumes.append(info)
                                seen_mounts.add(mount_path)
                except Exception:
                    continue
    except Exception as e:
        print(f"Couldn't read mount output: {e}", file=sys.stderr)

    # 2. Also look in /Volumes/ directly, when allowed
    volumes_dir = "/Volumes"
    if os.path.exists(volumes_dir):
        try:
            for entry in os.listdir(volumes_dir):
                full_path = os.path.join(volumes_dir, entry)
                if not entry.startswith(".") and full_path not in seen_mounts and os.path.ismount(full_path):
                    info = get_volume_info(full_path)
                    if info:
                        volumes.append(info)
                        seen_mounts.add(full_path)
        except Exception:
            pass

    # 3. Add the system disk (/) if it wasn't found
    if "/" not in seen_mounts and os.path.exists("/"):
        root_info = get_volume_info("/")
        if root_info:
            volumes.append(root_info)

    # External disks first, the system disk last
    volumes.sort(key=lambda v: (not v.get("is_external", False), v.get("is_system_root", False), v["name"]))
    return volumes


def unrelated_scan_notes(warnings: str, volumes: list[str]) -> Optional[list[str]]:
    """
    Turns lsof's complaints about other disks, such as a lost network share, into notes.
    Returns None when anything else was reported: then the scan can't be trusted.
    """
    paths = []
    for line in warnings.strip().splitlines():
        match = LSOF_STAT_WARNING_RE.fullmatch(line)
        if match:
            paths.append(match.group(1))
        elif not paths or not re.fullmatch(r'\s+(Output information may be incomplete\.|assuming "dev=\w+" from mount table)', line):
            return None
    if any(volume_of(path, volumes) or volume_of(volume, [path]) for path in paths for volume in volumes):
        return None
    return [f"'{path}' doesn't respond, so it was left out. This doesn't affect the disk you scanned." for path in paths]


def get_disk_locks(volume_path: str, others: Optional[list[str]] = ()) -> LockList:
    """
    Finds every process holding files on the given volume, and how it holds them.
    "others" are more volumes to scan with it, or None when they couldn't be found out.
    Scans with lsof; raises LockScanError when the command fails or is incomplete.
    """
    norm_path = mounted_path(volume_path)
    if not os.path.exists(norm_path):
        raise LockScanError("The volume path doesn't exist or can't be read.")
    if not os.path.ismount(norm_path):
        raise LockScanError("That isn't a mounted disk.")

    processes: dict[int, dict] = {}
    my_pid = os.getpid()
    volumes = [norm_path, *(others or [])]

    # List open files, working directories, file types and descriptors (-F pcuftn).
    # cwd="/" keeps lsof itself from holding the disk and showing up as a ghost PID.
    try:
        # -S keeps the wait for a lost network share shorter than the time limit below.
        cmd = ["lsof", "-S", "5", "-F", "pcuftn", "+f", "--", *volumes]
        res = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", env=utf8_env(),
                             cwd="/", timeout=SCAN_TIMEOUT)
        # lsof exits with 1 and an empty stderr when nothing matches.
        # Warnings can mean a partial scan, and a partial scan can't be trusted.
        notes = unrelated_scan_notes(res.stderr, volumes)
        if res.returncode not in (0, 1) or notes is None:
            raise LockScanError(res.stderr.strip() or f"lsof exited with code {res.returncode}")
        curr_pid: Optional[int] = None
        curr_fd = ""
        curr_type = ""

        for line in res.stdout.splitlines():
            if not line:
                continue
            tag = line[0]
            val = line[1:]

            if tag == "p":
                try:
                    curr_pid = int(val)
                except ValueError:
                    curr_pid = None
                    continue

                # The parent shell can be a real lock; only leave out our own process.
                if curr_pid == my_pid:
                    curr_pid = None
                    continue

                # Drop processes that have already exited (ghost PIDs)
                try:
                    os.kill(curr_pid, 0)
                except ProcessLookupError:
                    curr_pid = None
                    continue
                except PermissionError:
                    pass

                if curr_pid not in processes:
                    processes[curr_pid] = {"pid": curr_pid, "name": "", "user": "", "files": {}}
                curr_fd = curr_type = ""
            elif curr_pid is None:
                continue
            elif tag == "c":
                processes[curr_pid]["name"] = val
            elif tag == "u":
                processes[curr_pid]["user"] = get_username(val)
            elif tag == "f":
                curr_fd, curr_type = val, ""
            elif tag == "t":
                curr_type = val
            elif tag == "n":
                if volume_of(val, volumes):
                    processes[curr_pid]["files"].setdefault(val, (curr_fd, curr_type))

    except LockScanError:
        raise
    except Exception as e:
        raise LockScanError(f"The lock scan couldn't finish: {e}") from e

    table = get_process_table() if processes else {}
    # The system disk is never ejected, so nobody needs to finish anything on it
    images = [] if norm_path == "/" else attached_image_locks(volumes)
    backups = [] if norm_path == "/" else time_machine_locks(volumes, table)
    warnings = []
    if others is None:
        warnings.append("Couldn't check for other volumes on the same disk.")
    if images is None:
        warnings.append("Couldn't check for attached disk images. Look for them in Finder before you eject.")
    if backups is None:
        warnings.append("Couldn't check for a running Time Machine backup.")
    unseen = [*(images or []), *(backups or [])]
    # What macOS itself reports is more precise than the helper process lsof may show
    known = {lock["pid"] for lock in unseen}
    started = process_start_times(list(processes)) or {}
    results = LockList(warnings=warnings, notes=notes, also_ejects=others or [])

    for pid, data in processes.items():
        if pid in known:
            continue
        # Make sure the process is still alive
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            continue
        except PermissionError:
            pass

        executable = table.get(pid, (0, ""))[1]
        name = (display_name(executable) if executable else "") or data["name"] or f"PID {pid}"

        # Skip short-lived inspection commands
        if name.lower() in IGNORED_COMMANDS:
            continue

        cat_id, cat_label, is_system = classify_process(name, pid, executable)
        main_pid = None if is_system else main_app_pid(pid, table)
        paths = sorted(data["files"])
        kinds = {path: lock_kind(fd, file_type, path, executable) for path, (fd, file_type) in data["files"].items()}
        if name.lower() in INTERACTIVE_COPY_PROCESSES and not {"file", "database", "mapped"} & set(kinds.values()):
            cat_id, cat_label = "terminal", CATEGORY_LABELS["terminal"]

        results.append({
            "pid": pid,
            "name": name,
            "executable": executable,
            # Empty when unknown; such a process is never sent anything
            "started": started.get(pid, ""),
            "user": data["user"] or "n/a",
            "category_id": cat_id,
            "category_label": cat_label,
            "is_system": is_system,
            "origin": describe_origin(pid, table),
            # The app that is asked to quit when this is only one of its helpers
            "quits_app": app_name(executable) if main_pid not in (None, pid) else None,
            "runs_work": None,
            "can_quit": cat_id != "image",
            "is_browser": (app_name(executable) or name).lower() in BROWSERS,
            "mounts": [],
            "volumes": sorted({volume_of(path, volumes) for path in paths}) or [norm_path],
            "kinds": sorted(set(kinds.values())),
            "file_count": len(paths),
            "files": [{"path": p, "kind": kinds[p]} for p in paths[:MAX_FILES_PER_PROCESS]],
        })

    mark_work_owners(results, table)
    results += unseen
    add_advice(results)
    sort_locks(results)
    return results


def sort_locks(locks: list[dict]) -> None:
    locks.sort(key=lambda x: (CATEGORY_ORDER.get(x["category_id"], 99), -x["file_count"], x["name"]))


def add_advice(locks: list[dict]) -> None:
    for lock in locks:
        if lock["category_id"] in WORK_CATEGORIES:
            lock["advice"] = work_message(lock)
        else:
            lock["advice"] = owner_message(lock) if lock.get("runs_work") else None
            if lock["is_system"] and lock["name"] == "Finder":
                lock["advice"] = ("Finder lets go of the disk by itself, but not while it is copying files. "
                                  "Check that no copy is running.")
            elif lock.get("is_browser") and not lock["advice"]:
                lock["advice"] = (f"If this page is open in {lock['quits_app'] or lock['name']}, quitting it closes the page "
                                  "before the disk is ejected. Open the page in another browser first.")


def mark_work_owners(locks: list[dict], table: dict[int, tuple[int, str]]) -> None:
    """
    Marks programs that would take a running copy or virtual machine down with
    them: the shell or agent that started it, or the app it is a part of. For
    virtual machines this includes the known programs that could be the owner.
    The programs SafeEject itself runs in are marked in the same way.
    """
    own = own_ancestors(table)
    work = [lock for lock in locks if lock["category_id"] in WORK_CATEGORIES]
    has_vm = any(lock["category_id"] == "vm" for lock in work)
    for lock in locks:
        if lock["is_system"] or lock["category_id"] in WORK_CATEGORIES:
            continue
        target = main_app_pid(lock["pid"], table) or lock["pid"]
        bundle = app_bundle_path(lock["executable"])
        for item in work:
            if target in ancestors(item["pid"], table) or (bundle and bundle == app_bundle_path(item["executable"])):
                lock["runs_work"] = item["name"]
                break
        else:
            if has_vm and lock["name"].lower() in VM_HOSTS:
                lock["runs_work"] = A_VIRTUAL_MACHINE
            elif target in own or lock["pid"] in own:
                lock["runs_work"] = THIS_TOOL


def _reported_lock(pid: int, name: str, user: str, category: str, path: str, volume: str,
                   mounts: list[str]) -> dict:
    """A lock macOS reports itself. There is no process here the user could sensibly quit."""
    return {
        "pid": pid, "name": name, "executable": "", "started": "", "user": user,
        "category_id": category, "category_label": CATEGORY_LABELS[category], "is_system": False,
        "origin": {"app": None, "own_app": False, "parent": None},
        "quits_app": None, "runs_work": None, "can_quit": False, "is_browser": False, "mounts": mounts,
        "volumes": [volume], "kinds": ["file"], "file_count": 1, "files": [{"path": path, "kind": "file"}],
    }


def attached_image_locks(volumes: list[str]) -> Optional[list[dict]]:
    """
    Finds attached disk images whose file is on one of the volumes. The process behind an
    image can belong to macOS, and then lsof doesn't show it. Returns None when
    macOS doesn't answer, which must not be read as "no images".
    """
    locks = []
    try:
        res = subprocess.run(["hdiutil", "info", "-plist"], capture_output=True, timeout=SCAN_TIMEOUT)
        for image in plistlib.loads(res.stdout).get("images", []):
            path = os.path.realpath(image.get("image-path") or "/")
            volume = volume_of(path, volumes)
            if not volume:
                continue
            mounts = [e["mount-point"] for e in image.get("system-entities", []) if e.get("mount-point")]
            locks.append(_reported_lock(int(image.get("hdid-pid") or 0), os.path.basename(path),
                                        get_username(image.get("owner-uid", "n/a")), "image", path, volume, mounts))
    except Exception:
        return None
    return locks


def time_machine_locks(volumes: list[str], table: dict[int, tuple[int, str]]) -> Optional[list[dict]]:
    """
    Reports a Time Machine backup that is writing to one of the volumes right now. backupd
    runs as root, so lsof doesn't show it to a normal user. None means unknown.
    """
    try:
        res = subprocess.run(["tmutil", "status", "-X"], capture_output=True, timeout=SCAN_TIMEOUT)
        status = plistlib.loads(res.stdout)
        if not status.get("Running"):
            return []
        # A backup that is just starting doesn't have to name its disk yet
        if not status.get("DestinationMountPoint"):
            return None
        target = os.path.realpath(status["DestinationMountPoint"])
        volume = volume_of(target, volumes)
        if not volume:
            return []
    except Exception:
        return None
    table = table or get_process_table()
    pid = next((p for p, (_, path) in table.items() if display_name(path) == "backupd"), 0)
    return [_reported_lock(pid, "Time Machine", "root", "copy", target, volume, [])]


def work_message(lock: dict) -> str:
    """Says what is still running and what to do about it."""
    who = lock["name"] + (f" (PID {lock['pid']})" if lock["pid"] and lock["can_quit"] else "")
    if lock["category_id"] == "vm":
        return f"{who} is running a virtual machine from this disk. Shut the virtual machine down first."
    if lock["name"].lower() in IMAGE_PROCESSES:
        return "A disk image stored on this disk is attached. Eject it in Finder first."
    if lock["category_id"] == "image":
        mounts = " and ".join(f"'{os.path.basename(m)}'" for m in lock["mounts"]) or "it"
        return f"The disk image {who} is attached. Eject {mounts} first."
    return f"{who} is still copying or backing up files. Let it finish first."


def owner_message(lock: dict) -> str:
    """Says why a program is left out of a bulk close."""
    if lock["runs_work"] == THIS_TOOL:
        return own_message(f"{lock['name']} (PID {lock['pid']})")
    runs = "may be running" if lock["runs_work"] == A_VIRTUAL_MACHINE else "is running"
    return (f"{lock['name']} (PID {lock['pid']}) {runs} {lock['runs_work']}, which would stop with it. "
            "Let that finish or shut it down first.")


def own_message(who: str) -> str:
    return (f"SafeEject was started from {who}, so it leaves that open. Start SafeEject from a window that isn't on "
            "this disk, or run cd ~ there first.")


class RunningApp(NamedTuple):
    pid: int
    name: str
    bundle: str


# Lists the apps macOS knows about as [pid, policy, bundle path, name] rows. Policy 0
# is an app with windows, 1 one without a Dock icon, 2 a background process.
LIST_APPS_SCRIPT = """
ObjC.import('AppKit');
function run() {
  const apps = $.NSWorkspace.sharedWorkspace.runningApplications;
  const rows = [];
  for (let i = 0; i < apps.count; i++) {
    const app = apps.objectAtIndex(i);
    const bundle = app.bundleURL.isNil() ? '' : ObjC.unwrap(app.bundleURL.path);
    rows.push([app.processIdentifier, app.activationPolicy, bundle, ObjC.unwrap(app.localizedName) || '']);
  }
  return JSON.stringify(rows);
}
"""

# Sends the same quit event as the Dock's Quit and prints the app's answer: 0 or an
# error code. NSRunningApplication.terminate isn't used because it reports success
# even when macOS blocks the event.
QUIT_APP_SCRIPT = """
ObjC.import('Foundation');
function run(argv) {
  const target = $.NSAppleEventDescriptor.descriptorWithProcessIdentifier(Number(argv[0]));
  const event = $.NSAppleEventDescriptor
    .appleEventWithEventClassEventIDTargetDescriptorReturnIDTransactionID(0x61657674, 0x71756974, target, -1, 0);
  const error = $();
  const waitForReply = 3;
  const reply = event.sendEventWithOptionsTimeoutError(waitForReply, Number(argv[1]), error);
  if (reply.isNil()) return String(error.code);
  const code = reply.paramDescriptorForKeyword(0x6572726e);
  return String(code.isNil() ? 0 : code.int32Value);
}
"""
APPLE_EVENT_CANCELED = -128
APPLE_EVENT_FAILED = -10000
# Not permitted, consent needed, privilege violation, or the request couldn't be sent at all
APPLE_EVENT_DENIED = {-1743, -1744, -10004, APPLE_EVENT_FAILED}


def list_running_apps() -> Optional[list[RunningApp]]:
    """
    Lists the apps that can be asked to quit. Returns None when macOS doesn't say,
    which must not be read as "nothing here is an app".
    """
    try:
        res = subprocess.run(["osascript", "-l", "JavaScript", "-e", LIST_APPS_SCRIPT],
                             capture_output=True, text=True, cwd="/", timeout=SCAN_TIMEOUT)
        rows = json.loads(res.stdout)
        # Finder is always there, so a list without a single normal app is not a real answer
        if not any(int(policy) == 0 for _, policy, _, _ in rows):
            return None
        return [RunningApp(int(pid), name, bundle) for pid, policy, bundle, name in rows
                if int(policy) == 0 or (int(policy) == 1 and bundle.endswith(".app"))]
    except (OSError, subprocess.SubprocessError, ValueError, TypeError):
        return None


class QuitRequest:
    """Asks an app to quit. The answer comes when the app has decided, which can take a while."""

    def __init__(self, pid: int):
        self._answer: Optional[int] = None
        self._process = subprocess.Popen(
            ["osascript", "-l", "JavaScript", "-e", QUIT_APP_SCRIPT, str(pid), str(APP_QUIT_TIMEOUT)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, cwd="/")

    def answer(self) -> Optional[int]:
        """0 or an Apple event error code, or None while the app hasn't answered."""
        if self._answer is None and self._process.poll() is not None:
            try:
                self._answer = int(self._process.communicate()[0])
            except ValueError:
                self._answer = APPLE_EVENT_FAILED
        return self._answer

    def close(self) -> None:
        """Stops waiting. This only ends the messenger: the app keeps its question open."""
        if self.answer() is None:
            self._process.kill()
            self._process.communicate()


def _is_part_of_macos(pid: int, executable: str) -> bool:
    """macOS restarts its own agents after a signal, but not always after a normal quit."""
    return (classify_process(display_name(executable), pid, executable)[2]
            or (executable.startswith("/System/Library/") and not executable.startswith(MACOS_APP_PATHS)))


def find_app_to_quit(pid: int, table: dict[int, tuple[int, str]],
                     apps: Optional[list[RunningApp]]) -> Union[RunningApp, QuitResult, None]:
    """
    Decides who gets the quit request. Returns the app to ask, None for a
    command-line tool that gets a signal, or a QuitResult when neither is safe.
    """
    executable = table.get(pid, (0, ""))[1]
    if executable and _is_part_of_macos(pid, executable):
        return None
    if apps is None:
        # Python itself is a .app inside a framework; that one is a tool
        if executable and (not app_bundle_path(executable) or ".framework/" in executable):
            return None
        return QuitResult(False, f"Couldn't check whether PID {pid} is an app with open windows, so it wasn't stopped. "
                                 "Quit it yourself, then try again.", "refused")

    by_pid = {app.pid: app for app in apps}
    app = by_pid.get(main_app_pid(pid, table) or pid)
    if app is None:
        bundle = app_bundle_path(executable)
        if bundle and APP_HELPER_RE.match(executable[len(bundle) + 1:]):
            copies = [a for a in apps if a.bundle == bundle]
            if len(copies) > 1:
                return QuitResult(False, f"More than one copy of {copies[0].name} is open. "
                                         "Quit the one that uses the disk yourself.", "refused")
            app = copies[0] if copies else None
    app = app or by_pid.get(pid)
    if app and app.pid in ancestors(os.getpid(), table):
        return QuitResult(False, f"SafeEject is running inside {app.name}, so it didn't quit it. "
                                 "Quit it yourself, or start SafeEject from another app.", "refused")
    return app


def _is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    return True


def _identity_problem(pid: int, expected: str, running: Optional[dict[int, str]]) -> Optional[QuitResult]:
    """Checks that a PID still belongs to the process that was scanned."""
    if running is None or not expected:
        return QuitResult(False, f"Couldn't confirm that PID {pid} is still the same program, so nothing was sent to it. "
                                 "Rescan and try again.", "refused")
    if pid not in running:
        return QuitResult(True, f"PID {pid} isn't running anymore.")
    if running[pid] != expected:
        return QuitResult(False, f"PID {pid} belongs to another program now, so nothing was sent to it. "
                                 "Rescan and try again.", "changed")
    return None


def terminate_processes(pids: list[int], force: bool = False,
                        started: Optional[dict[int, str]] = None) -> dict[int, QuitResult]:
    """
    Closes processes. Apps are asked to quit the way the Dock does it, so they can
    offer to save open documents; command-line tools get SIGTERM. An app never gets
    a signal instead of the request: only force=True does that, with SIGKILL.
    A shell at an empty prompt ignores SIGTERM and gets SIGHUP, as if its window closed.
    "started" holds the start times from the scan; a PID that has been handed to
    another program since then is left alone.
    """
    results: dict[int, QuitResult] = {}
    waiting: dict[int, Optional[RunningApp]] = {}
    requests: dict[int, QuitRequest] = {}
    targets = [pid for pid in dict.fromkeys(pids) if pid > 1 and pid != os.getpid()]
    table = get_process_table() if targets else {}
    own = own_ancestors(table)
    services = service_labels() if targets else {}
    apps = list_running_apps() if targets and not force else []
    # Checked last, right before anything is sent
    running = process_start_times(targets) if started is not None else None

    for pid in dict.fromkeys(pids):
        if pid <= 1:
            results[pid] = QuitResult(False, "The root system process (PID <= 1) can't be terminated.", "refused")
            continue
        if pid == os.getpid():
            results[pid] = QuitResult(False, "SafeEject can't terminate itself.", "refused")
            continue
        problem = _identity_problem(pid, started.get(pid) or "", running) if started is not None else None
        if problem:
            results[pid] = problem
            continue
        app = None if force else find_app_to_quit(pid, table, apps)
        if isinstance(app, QuitResult):
            results[pid] = app
            continue
        if app is None and pid in own:
            name = display_name(table.get(pid, (0, ""))[1]) or "another program"
            results[pid] = QuitResult(False, own_message(f"{name} (PID {pid})"), "refused")
            continue
        try:
            if app is None:
                os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
            elif app.pid not in requests:
                requests[app.pid] = QuitRequest(app.pid)
            waiting[pid] = app
        except ProcessLookupError:
            results[pid] = QuitResult(True, f"PID {pid} isn't running anymore.")
        except PermissionError:
            results[pid] = QuitResult(False, f"Not allowed to terminate PID {pid}. It may need root.", "not_allowed")
        except Exception as e:
            results[pid] = QuitResult(False, f"Couldn't terminate PID {pid}: {e}", "refused")

    start = time.monotonic()
    leftover_helpers: set[int] = set()
    next_look = 0.2
    hung_up: dict[int, float] = {}
    busy_shells: dict[int, str] = {}
    while waiting:
        for pid, app in list(waiting.items()):
            result = _check_exit(pid, app, requests, leftover_helpers, force)
            if result:
                results[pid] = result
                del waiting[pid]
        if not waiting:
            break
        elapsed = time.monotonic() - start
        if elapsed >= next_look and None in waiting.values():
            next_look = elapsed + 0.5
            states = process_states()
            for pid in [pid for pid, app in waiting.items() if app is None and pid in states]:
                running = [p for p, state in states.items() if state.parent == pid
                           and not state.status.startswith("Z") and not is_prompt_helper(p, states)]
                if states[pid].status.startswith("Z"):
                    # It has exited and let go of the disk; only its parent hasn't noticed
                    results[pid] = QuitResult(True, f"PID {pid} {'force quit' if force else 'quit normally'}.")
                    del waiting[pid]
                elif not force and pid not in hung_up and is_interactive_shell(states[pid].command):
                    others = [p for p in running if p not in targets]
                    busy_shells[pid] = display_name(states[others[0]].command.split(" ")[0]) if others else ""
                    if not running:
                        hung_up[pid] = elapsed
                        try:
                            os.kill(pid, signal.SIGHUP)
                        except (ProcessLookupError, PermissionError):
                            pass
        for pid, app in list(waiting.items()):
            if app and elapsed >= APP_QUIT_TIMEOUT:
                results[pid] = QuitResult(False, f"{app.name} was asked to quit but is still open. It may be asking "
                                                 "whether to save your work. Answer it, then try again.", "waiting")
                del waiting[pid]
            elif not app and elapsed >= PROCESS_EXIT_TIMEOUT and busy_shells.get(pid):
                results[pid] = QuitResult(False, f"The shell with PID {pid} is still running {busy_shells[pid]}. Finish that "
                                                 "in its window, or run cd ~ there. Then try again.", "waiting")
                del waiting[pid]
            elif not app and elapsed >= hung_up.get(pid, 0) + PROCESS_EXIT_TIMEOUT:
                results[pid] = QuitResult(False, f"PID {pid} got the signal but didn't exit within "
                                                 f"{PROCESS_EXIT_TIMEOUT} seconds.", "timeout")
                del waiting[pid]
        if waiting:
            time.sleep(0.05)

    for request in requests.values():
        request.close()
    return report_restarts(results, table, services)


def report_restarts(results: dict[int, QuitResult], table: dict[int, tuple[int, str]],
                    services: dict[int, str]) -> dict[int, QuitResult]:
    """
    Finds the closed programs that belong to a background service macOS starts again,
    such as one from "brew services". Closing those over and over leads nowhere.
    """
    labels = {}
    for pid, result in results.items():
        label = next((services[p] for p in [pid, *ancestors(pid, table)] if p in services), None)
        if result.success and label:
            labels[pid] = label
    deadline = time.monotonic() + 1 if labels else 0
    while labels:
        back = {label for pid, label in service_labels().items() if pid not in services}
        for pid in [pid for pid, label in labels.items() if label in back]:
            label = labels.pop(pid)
            name = display_name(table.get(pid, (0, ""))[1]) or f"PID {pid}"
            if label.startswith("homebrew.mxcl."):
                command = f"brew services stop {label[len('homebrew.mxcl.'):]}"
            else:
                command = f"launchctl bootout {f'gui/{os.getuid()}' if os.getuid() else 'system'}/{label}"
            results[pid] = QuitResult(False, f"{name} is a background service that starts again by itself. "
                                             f"Stop it in Terminal, then try again: {command}", "restarted")
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    return results


def _check_exit(pid: int, app: Optional[RunningApp], requests: dict[int, QuitRequest],
                leftover_helpers: set[int], force: bool) -> Optional[QuitResult]:
    """Returns the outcome once a process has exited or its app has said no."""
    app_running = app is not None and _is_running(app.pid)
    if not app_running:
        if not _is_running(pid):
            if app:
                return QuitResult(True, f"{app.name} quit normally.")
            return QuitResult(True, f"PID {pid} {'force quit' if force else 'quit normally'}.")
        if app and pid != app.pid and pid not in leftover_helpers:
            # The app itself is gone, so its helper has nothing left to save
            leftover_helpers.add(pid)
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        return None

    answer = requests[app.pid].answer()
    if answer == APPLE_EVENT_CANCELED:
        return QuitResult(False, f"{app.name} is still open because quitting was canceled there. "
                                 "Quit it yourself, then try again.", "waiting")
    if answer in APPLE_EVENT_DENIED:
        return QuitResult(False, f"macOS didn't let SafeEject ask {app.name} to quit, so it is still open. Quit it "
                                 "yourself, or allow it in System Settings > Privacy & Security > Automation.", "refused")
    return None


def terminate_process(pid: int, force: bool = False, started: Optional[str] = None) -> QuitResult:
    """Closes a single process, or leaves it alone when it didn't start at the given time."""
    return terminate_processes([pid], force=force, started=None if started is None else {pid: started})[pid]


def close_locks(locks: list[dict], only: Optional[dict[int, Optional[str]]],
                close: Callable[[list[dict]], dict[int, QuitResult]]) -> dict:
    """
    Closes the given locks in one go. macOS services, copies, virtual machines and disk
    images are always left alone, together with the programs that would take them down.
    With "only", nothing but these processes (PID and start time) is closed: those
    are the ones the user saw and agreed to.
    """
    killed, skipped, failed, held, unapproved, closing = [], [], [], [], [], []
    for item in locks:
        entry = {"pid": item["pid"], "name": item["name"]}
        if item["is_system"]:
            skipped.append({**entry, "reason": "macOS service"})
        elif item.get("category_id") in WORK_CATEGORIES:
            held.append({**entry, "category_id": item["category_id"], "reason": work_message(item)})
        elif item.get("runs_work"):
            held.append({**entry, "category_id": item["category_id"], "reason": owner_message(item)})
        elif only is None or (item["pid"] in only and only[item["pid"]] in (None, item.get("started"))):
            closing.append(item)
        else:
            unapproved.append(entry)

    results = close(closing) if closing else {}
    for item in closing:
        success, message, reason = results[item["pid"]]
        entry = {"pid": item["pid"], "name": item["name"]}
        if success:
            killed.append({**entry, "msg": message})
        else:
            failed.append({**entry, "app": item.get("quits_app"), "error": message, "reason": reason})

    return {
        "success": not failed and not held and not unapproved,
        "killed_count": len(killed), "killed": killed,
        "skipped_count": len(skipped), "skipped": skipped,
        "held_count": len(held), "held": held,
        "unapproved_count": len(unapproved), "unapproved": unapproved,
        "failed_count": len(failed), "failed": failed,
    }


def scan_failure(error: Exception) -> dict:
    """The result of a bulk close that never started."""
    return {
        "success": False, "stage": "scan_failed", "message": str(error),
        "killed_count": 0, "killed": [], "skipped_count": 0, "skipped": [],
        "held_count": 0, "held": [], "unapproved_count": 0, "unapproved": [], "failed_count": 0, "failed": [],
    }


BULK_CLOSE_REFUSED = "Programs can only be closed all at once on a disk under /Volumes, never on the system disk."


def terminate_all_locks(volume_path: str, force: bool = False,
                        only: Optional[dict[int, Optional[str]]] = None) -> dict:
    """Closes the processes holding the volume, except work that must not be cut short."""
    try:
        norm_path = mounted_path(volume_path)
        if not is_external_mount(norm_path):
            raise LockScanError(BULK_CLOSE_REFUSED)
        # Programs on another volume of the same disk are only closed when the user agreed to them
        locks = get_whole_disk_locks(volume_path) if only else get_disk_locks(volume_path)
        locks = [lock for lock in locks if norm_path in lock.get("volumes", [norm_path]) or lock["pid"] in (only or {})]
    except LockScanError as e:
        return scan_failure(e)
    return close_locks(locks, only, lambda items: terminate_processes(
        [item["pid"] for item in items], force=force, started={item["pid"]: item.get("started", "") for item in items}))


def volumes_on_same_disk(mount_point: str) -> Optional[list[str]]:
    """
    Lists where the other volumes of the same physical disk are mounted: ejecting one
    of them ejects them all. Returns None when macOS doesn't say.
    """
    try:
        res = subprocess.run(["diskutil", "list", "-plist"], capture_output=True, timeout=SCAN_TIMEOUT)
        entries = plistlib.loads(res.stdout).get("AllDisksAndPartitions", [])
    except Exception:
        return None
    disks: dict[str, set] = {}
    for entry in entries:
        # An APFS container is listed as a disk of its own; its store names the real one
        stores = [store["DeviceIdentifier"] for store in entry.get("APFSPhysicalStores", [])]
        disk = re.sub(r"(?<=\d)s\d.*", "", (stores or [entry.get("DeviceIdentifier", "")])[0])
        volumes = [entry, *entry.get("Partitions", []), *entry.get("APFSVolumes", [])]
        disks.setdefault(disk, set()).update(v["MountPoint"] for v in volumes if v.get("MountPoint"))
    for mounts in disks.values():
        others = sorted(mounted_path(m) for m in mounts if _nfc(m) != _nfc(mount_point))
        # The disk macOS runs from is never ejected as a whole
        if len(others) < len(mounts) and "/" not in mounts:
            return others
    return []


def count_processes(count: int) -> str:
    return f"{count} process{'' if count == 1 else 'es'}"


def get_whole_disk_locks(volume_path: str) -> LockList:
    """Scans a volume together with the other volumes that are ejected with it."""
    return get_disk_locks(volume_path, volumes_on_same_disk(mounted_path(volume_path)))


def eject_blocked(blocking: list[dict]) -> dict:
    """The result of an eject that was stopped by programs still using the disk."""
    work = [lock for lock in blocking if lock.get("category_id") in WORK_CATEGORIES]
    if work:
        return {"success": False, "stage": "work_in_progress", "remaining_locks": blocking,
                "message": "The disk wasn't ejected. " + " ".join(work_message(lock) for lock in work)}
    return {"success": False, "stage": "locks_detected", "remaining_locks": blocking,
            "message": f"{count_processes(len(blocking))} {'is' if len(blocking) == 1 else 'are'} still using the disk. "
                       f"Close {'it' if len(blocking) == 1 else 'them'} first."}


def unmounted_only(volume_path: str, others: list[str], detail: str) -> dict:
    """The volume is gone from Finder, but the disk is still connected and may be in use."""
    if others:
        names = ", ".join(f"'{os.path.basename(m)}'" for m in others)
        advice = f"Still mounted from the same disk: {names}. Eject {'it' if len(others) == 1 else 'them'} as well."
    else:
        advice = "Eject it in Disk Utility, or shut down the Mac before you unplug it."
    return {
        "success": False,
        "stage": "unmounted_only",
        "message": f"Don't unplug the cable yet. '{os.path.basename(volume_path.rstrip('/'))}' was unmounted, but macOS couldn't eject the disk. {advice}",
        "still_mounted": others,
        "detail": detail,
    }


def still_writing(volume_path: str) -> dict:
    """macOS took too long, so the disk may still be in use, or be ejected any moment."""
    return {
        "success": False,
        "stage": "still_writing",
        "message": f"Don't unplug the cable yet. macOS didn't finish with '{os.path.basename(volume_path)}' in time and may "
                   "still be writing to it. Wait until the disk is gone from Finder and Disk Utility, or try again in a few minutes.",
    }


def name_blockers(result: dict, blocking: list[dict], norm_path: str) -> dict:
    """Adds what the user can't see in a plain count: other volumes, and SafeEject's own window."""
    for lock in blocking:
        elsewhere = [os.path.basename(v) for v in lock.get("volumes", []) if v != norm_path]
        if elsewhere and norm_path not in lock["volumes"]:
            result["message"] += f" {lock['name']} (PID {lock['pid']}) uses '{elsewhere[0]}', which is on the same disk."
        if lock.get("runs_work") == THIS_TOOL:
            result["message"] += " " + owner_message(lock)
    return result


def safe_eject_volume(volume_path: str) -> dict:
    """
    1. Checks the target and any remaining locks.
    2. Flushes disk caches (sync).
    3. Runs diskutil eject, or diskutil unmount as a fallback. Only an ejected disk
       counts as a success: after an unmount it still isn't safe to unplug.
    """
    norm_path = mounted_path(volume_path)

    if norm_path == "/" or norm_path.startswith("/System/") or not os.path.ismount(norm_path):
        return {"success": False, "stage": "invalid_volume", "message": "Pick a mounted external disk. The system disk can't be ejected."}

    # Don't run sync or diskutil until a lock scan has completed.
    others = volumes_on_same_disk(norm_path)
    try:
        remaining_locks = get_disk_locks(norm_path, others)
    except LockScanError as e:
        return {"success": False, "stage": "scan_failed", "message": str(e)}
    # macOS services such as Spotlight and fseventsd let go of a volume by
    # themselves when it is ejected, so only other processes block.
    blocking = [lock for lock in remaining_locks if not lock.get("is_system")]
    if blocking:
        return name_blockers(eject_blocked(blocking), blocking, norm_path)

    others = others or []
    try:
        subprocess.run(["sync"], check=True, timeout=EJECT_TIMEOUT)
        # Try eject first
        cmd_eject = ["diskutil", "eject", norm_path]
        res = subprocess.run(cmd_eject, capture_output=True, text=True, timeout=EJECT_TIMEOUT)
        if res.returncode == 0:
            return {
                "success": True,
                "message": f"'{os.path.basename(norm_path)}' was ejected. {UNPLUG_NOW}",
                "output": res.stdout.strip(),
                "also_ejected": others,
            }

        # A failed eject can still have unmounted some volumes, this one included
        error = res.stderr.strip()
        unmounted = not os.path.ismount(norm_path)
        if not unmounted:
            res_un = subprocess.run(["diskutil", "unmount", norm_path], capture_output=True, text=True,
                                    timeout=EJECT_TIMEOUT)
            unmounted = res_un.returncode == 0
            error = error or res_un.stderr.strip()
        if unmounted:
            return unmounted_only(volume_path, [m for m in others if os.path.ismount(m)], error)

        return {
            "success": False,
            "stage": "eject_failed",
            "message": f"Couldn't eject the disk: {error or 'unknown error'}",
        }
    except subprocess.TimeoutExpired:
        return still_writing(norm_path)
    except Exception as e:
        return {
            "success": False,
            "stage": "exception",
            "message": f"The eject command failed: {e}",
        }


def is_external_mount(path: str) -> bool:
    """True for a volume mounted under /Volumes/; the system disk never qualifies."""
    return path != "/" and path.startswith("/Volumes/") and os.path.ismount(path)


def get_spotlight_status(volume_path: str) -> Optional[bool]:
    """Returns whether Spotlight indexes the volume, or None when macOS doesn't say."""
    try:
        res = subprocess.run(["mdutil", "-s", volume_path], capture_output=True, text=True, timeout=SCAN_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return None
    output = res.stdout.lower()
    if "indexing enabled" in output:
        return True
    if "indexing disabled" in output:
        return False
    return None


# Runs mdutil through the standard macOS administrator password dialog.
# Arguments are passed via argv so the path is never part of the script text.
ADMIN_MDUTIL_SCRIPT = (
    "on run argv",
    'do shell script "/usr/bin/mdutil -i " & item 1 of argv & " " & quoted form of item 2 of argv'
    " with administrator privileges",
    "end run",
)


def set_spotlight(volume_path: str, enabled: bool) -> dict:
    """
    Turns Spotlight indexing on or off for an external volume. macOS usually
    needs an administrator for this, so a failed attempt is retried through
    the system password dialog.
    """
    norm_path = os.path.realpath(volume_path)
    if not is_external_mount(norm_path):
        return {"success": False, "message": "Spotlight can only be changed for a mounted external disk."}

    state = "on" if enabled else "off"
    try:
        res = subprocess.run(["mdutil", "-i", state, norm_path], capture_output=True, text=True, timeout=SCAN_TIMEOUT)
        if res.returncode != 0 or get_spotlight_status(norm_path) is not enabled:
            args = ["osascript"]
            for line in ADMIN_MDUTIL_SCRIPT:
                args += ["-e", line]
            res = subprocess.run(args + [state, norm_path], capture_output=True, text=True,
                                 timeout=ADMIN_PROMPT_TIMEOUT)
            if res.returncode != 0:
                if "-128" in res.stderr:
                    return {"success": False, "message": "Cancelled. Spotlight wasn't changed."}
                return {"success": False, "message": f"Couldn't change Spotlight: {res.stderr.strip() or 'unknown error'}"}
    except (OSError, subprocess.SubprocessError) as e:
        return {"success": False, "message": f"Couldn't change Spotlight: {e}"}

    status = get_spotlight_status(norm_path)
    if status is not enabled:
        return {"success": False, "indexing": status, "message": "macOS didn't apply the Spotlight change."}
    return {"success": True, "indexing": status,
            "message": f"Spotlight indexing is now {state} for '{os.path.basename(norm_path)}'."}


def reveal_in_finder(path: str) -> dict:
    """Shows a file from a mounted external volume in Finder."""
    norm_path = os.path.realpath(path)
    if not norm_path.startswith("/Volumes/") or not os.path.exists(norm_path):
        return {"success": False, "message": "Only files on a mounted disk can be shown in Finder."}
    try:
        res = subprocess.run(["open", "-R", norm_path], capture_output=True, text=True, timeout=SCAN_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        return {"success": False, "message": f"Couldn't open Finder: {e}"}
    if res.returncode != 0:
        return {"success": False, "message": f"Couldn't open Finder: {res.stderr.strip() or 'unknown error'}"}
    return {"success": True, "message": f"Showing '{os.path.basename(norm_path)}' in Finder."}


def notify(title: str, message: str) -> None:
    """Shows a macOS notification. Best effort: failures are ignored."""
    script = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
              "-e", "end run"]
    try:
        subprocess.run(["osascript", *script, title, message], capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


# The disk may look ejected, but must not be unplugged yet
UNPLUG_WARNING_STAGES = {"unmounted_only", "still_writing"}


def notify_eject(result: dict) -> None:
    """Announces an ejected disk, and warns when it only looks ejected."""
    if result.get("success"):
        notify("SafeEject", result["message"])
    elif result.get("stage") in UNPLUG_WARNING_STAGES:
        notify("Don't unplug the disk yet", result["message"])


class LiveBackend:
    """Runs real scans and commands on this Mac."""

    demo = False

    def volumes(self) -> list[dict]:
        return list_all_volumes()

    def locks(self, volume: str) -> list[dict]:
        return get_whole_disk_locks(volume)

    def kill(self, pid: int, force: bool, started: Optional[str] = None) -> QuitResult:
        return terminate_process(pid, force=force, started=started)

    def kill_all(self, volume: str, force: bool, only: Optional[dict[int, Optional[str]]] = None) -> dict:
        return terminate_all_locks(volume, force=force, only=only)

    def eject(self, volume: str) -> dict:
        result = safe_eject_volume(volume)
        notify_eject(result)
        return result

    def spotlight_status(self, volume: str) -> Optional[bool]:
        return get_spotlight_status(os.path.realpath(volume))

    def set_spotlight(self, volume: str, enabled: bool) -> dict:
        return set_spotlight(volume, enabled)

    def reveal(self, path: str) -> dict:
        return reveal_in_finder(path)


def _demo_lock(pid, executable, user, origin, files, quits_app=None):
    name = display_name(executable)
    cat_id, cat_label, is_system = classify_process(name, pid)
    return {
        "pid": pid, "name": name, "executable": executable, "started": "demo", "user": user,
        "category_id": cat_id, "category_label": cat_label, "is_system": is_system,
        "origin": {"app": None, "own_app": False, "parent": None, **origin},
        "quits_app": quits_app, "runs_work": None, "can_quit": True, "is_browser": False, "mounts": [], "volumes": [],
        "kinds": sorted({kind for _, kind in files}),
        "file_count": len(files),
        "files": [{"path": path, "kind": kind} for path, kind in files],
    }


class DemoBackend:
    """
    Serves made-up disks and processes, so the dashboard can be tried or
    screenshotted without touching any real disk or process.
    """

    demo = True
    # This process ignores a normal quit, to show the force quit step.
    STUBBORN_PIDS = {52110}

    def __init__(self):
        t7 = "/Volumes/T7 Shield"
        app = f"{t7}/projects/storefront"
        self._volumes = [
            {"name": "T7 Shield", "mount_point": t7, "fs_type": "APFS", "bus_protocol": "USB",
             "total_size": 1_000_204_886_016, "used_space": 612_400_000_000, "used_percent": 61.2,
             "is_external": True, "is_ejectable": True, "is_system_root": False},
            {"name": "Archive", "mount_point": "/Volumes/Archive", "fs_type": "ExFAT", "bus_protocol": "Thunderbolt",
             "total_size": 4_000_787_030_016, "used_space": 2_910_000_000_000, "used_percent": 72.7,
             "is_external": True, "is_ejectable": True, "is_system_root": False},
            {"name": "Macintosh HD", "mount_point": "/", "fs_type": "APFS", "bus_protocol": "Apple Fabric",
             "total_size": 494_384_795_648, "used_space": 301_200_000_000, "used_percent": 60.9,
             "is_external": False, "is_ejectable": False, "is_system_root": True},
        ]
        self._locks = {
            t7: [
                _demo_lock(48211, "/Users/alex/.local/share/claude/versions/2.1.3", "alex",
                           {"app": "iTerm"}, [(app, "cwd")]),
                _demo_lock(48377, "/opt/homebrew/bin/node", "alex", {"app": "iTerm", "parent": "claude"},
                           [(app, "cwd"), (f"{app}/node_modules/.vite/deps/_metadata.json", "file"),
                            (f"{app}/src", "directory")]),
                _demo_lock(51022, "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Plugin).app/"
                           "Contents/MacOS/Cursor Helper (Plugin)", "alex", {"app": "Cursor", "own_app": True},
                           [(f"{app}/.git", "directory"), (f"{app}/src", "directory")], quits_app="Cursor"),
                _demo_lock(52110, "/opt/homebrew/bin/python3.12", "alex", {"app": "iTerm"},
                           [(f"{t7}/projects/analytics/data/events.sqlite", "database"),
                            (f"{t7}/projects/analytics/data/events.sqlite-wal", "database")]),
                _demo_lock(47950, "-zsh", "alex", {"app": "Terminal"}, [(f"{t7}/photos/2026", "cwd")]),
                _demo_lock(389, "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/"
                           "Support/mds_stores", "root", {}, [(f"{t7}/.Spotlight-V100/Store-V2/store.db", "database")]),
            ],
            "/Volumes/Archive": [
                _demo_lock(53340, "/usr/bin/rsync", "alex", {"app": "Terminal"},
                           [("/Volumes/Archive/Backups/2026-12/photos.tar", "file")]),
            ],
            "/": [],
        }
        self._spotlight = {t7: True, "/Volumes/Archive": False}

    def _find_volume(self, volume: str) -> dict:
        for vol in self._volumes:
            if vol["mount_point"] == volume:
                return vol
        raise LockScanError("The volume path doesn't exist or can't be read.")

    def volumes(self) -> list[dict]:
        return [dict(v) for v in self._volumes]

    def locks(self, volume: str) -> list[dict]:
        self._find_volume(volume)
        locks = [dict(lock) for lock in self._locks.get(volume, [])]
        sort_locks(locks)
        add_advice(locks)
        return locks

    def kill(self, pid: int, force: bool, started: Optional[str] = None) -> QuitResult:
        if pid in self.STUBBORN_PIDS and not force:
            return QuitResult(False, f"PID {pid} got the signal but didn't exit within {PROCESS_EXIT_TIMEOUT} seconds.",
                              "timeout")
        for locks in self._locks.values():
            for lock in locks:
                if lock["pid"] == pid:
                    locks.remove(lock)
                    who = lock["quits_app"] if lock["quits_app"] and not force else f"PID {pid}"
                    return QuitResult(True, f"{who} {'force quit' if force else 'quit normally'}.")
        return QuitResult(True, f"PID {pid} isn't running anymore.")

    def kill_all(self, volume: str, force: bool, only: Optional[dict[int, Optional[str]]] = None) -> dict:
        try:
            locks = self.locks(volume)
        except LockScanError as e:
            return scan_failure(e)
        return close_locks(locks, only,
                           lambda items: {item["pid"]: self.kill(item["pid"], force) for item in items})

    def eject(self, volume: str) -> dict:
        try:
            vol = self._find_volume(volume)
        except LockScanError as e:
            return {"success": False, "stage": "invalid_volume", "message": str(e)}
        if vol["is_system_root"]:
            return {"success": False, "stage": "invalid_volume", "message": "The system disk can't be ejected."}
        blocking = [lock for lock in self.locks(volume) if not lock["is_system"]]
        if blocking:
            return eject_blocked(blocking)
        self._volumes.remove(vol)
        self._locks.pop(volume, None)
        return {"success": True, "message": f"'{vol['name']}' was ejected. {UNPLUG_NOW}"}

    def spotlight_status(self, volume: str) -> Optional[bool]:
        return self._spotlight.get(volume)

    def set_spotlight(self, volume: str, enabled: bool) -> dict:
        if volume not in self._spotlight:
            return {"success": False, "message": "Spotlight can only be changed for a mounted external disk."}
        self._spotlight[volume] = enabled
        return {"success": True, "indexing": enabled,
                "message": f"Spotlight indexing is now {'on' if enabled else 'off'} for '{os.path.basename(volume)}'."}

    def reveal(self, path: str) -> dict:
        return {"success": True, "message": "Demo mode: nothing to show in Finder."}


class SafeEjectHandler(SimpleHTTPRequestHandler):
    """Serves the local API and the static dashboard."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def handle(self):
        # A tab that is closed or reloaded doesn't wait for the scan it asked for
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _validate_source(self) -> bool:
        """Checks Host, Origin and the browser's fetch site against the server address."""
        host = self.headers.get("Host", "")
        try:
            authority = urlparse("//" + host)
            hostname = authority.hostname
            port = authority.port or 80
            if (not hostname or authority.username is not None or authority.path
                    or authority.query or authority.fragment
                    or hostname.lower() not in self.server.allowed_hosts
                    or port != self.server.server_address[1]):
                raise ValueError("Invalid Host")
            origin = self.headers.get("Origin")
            if origin:
                parsed = urlparse(origin)
                if (parsed.scheme != "http" or parsed.netloc.lower() != host.lower()
                        or parsed.path or parsed.query or parsed.fragment
                        or parsed.username is not None):
                    raise ValueError("Invalid Origin")
            if self.headers.get("Sec-Fetch-Site") == "cross-site":
                raise ValueError("Cross-site request")
        except (ValueError, AttributeError):
            self._send_json({"error": "Requests from this origin aren't allowed."}, status=403)
            return False
        return True

    def _validate_token(self) -> bool:
        """
        Checks the token of this launch. It is only handed out in the address that is
        opened and printed at the start, so other users of this Mac can't get it here.
        """
        token = self.headers.get("X-SafeEject-Token", "")
        if secrets.compare_digest(token.encode("utf-8"), self.server.csrf_token.encode("utf-8")):
            return True
        self._send_json({"error": "This page isn't connected to SafeEject. Reload it, or open the address shown "
                                  "in the terminal window where SafeEject runs."}, status=403)
        return False

    def _send_json(self, data: Union[dict, list], status: int = 200):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def end_headers(self):
        # Never let the browser cache anything: after an update, or when another
        # version used this port before, stale scripts would mix old and new UI.
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        # No other page may show this one in a frame and trick the user into clicking it
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
        super().end_headers()

    @staticmethod
    def _valid_path(value) -> bool:
        return isinstance(value, str) and bool(value.strip()) and "\x00" not in value

    def do_OPTIONS(self):
        if not self._validate_source():
            return
        self.send_response(204)
        self.send_header("Allow", "GET, POST, OPTIONS")
        self.end_headers()

    def do_HEAD(self):
        if self._validate_source():
            super().do_HEAD()

    def do_GET(self):
        if not self._validate_source():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        backend = self.server.backend

        # The page and the status say nothing about this Mac; everything else needs the token
        if path.startswith("/api/") and path != "/api/status" and not self._validate_token():
            return

        if path == "/api/volumes":
            volumes = backend.volumes()
            self._send_json({"volumes": volumes, "count": len(volumes)})
            return

        elif path == "/api/locks":
            volume = query.get("volume", [""])[0]
            if not self._valid_path(volume):
                self._send_json({"error": "The volume parameter is required."}, status=400)
                return
            try:
                locks = backend.locks(volume)
            except LockScanError as e:
                self._send_json({"error": str(e), "stage": "scan_failed"}, status=503)
                return
            self._send_json({"volume": volume, "locks": locks, "count": len(locks),
                             "warnings": getattr(locks, "warnings", []), "notes": getattr(locks, "notes", []),
                             "also_ejects": getattr(locks, "also_ejects", [])})
            return

        elif path == "/api/spotlight":
            volume = query.get("volume", [""])[0]
            if not self._valid_path(volume):
                self._send_json({"error": "The volume parameter is required."}, status=400)
                return
            self._send_json({"volume": volume, "indexing": backend.spotlight_status(volume)})
            return

        elif path == "/api/status":
            self._send_json({"status": "running", "version": __version__, "demo": backend.demo})
            return

        # Serve static files (web/index.html and so on)
        return super().do_GET()

    def do_POST(self):
        if not self._validate_source() or not self._validate_token():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        backend = self.server.backend

        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            self._send_json({"error": "Content-Type must be application/json."}, status=415)
            return
        if self.headers.get("Transfer-Encoding"):
            self._send_json({"error": "Transfer-Encoding isn't supported."}, status=400)
            return
        try:
            content_len = int(self.headers.get("Content-Length", "0"))
            if content_len <= 0:
                raise ValueError("Invalid Content-Length")
            if content_len > MAX_REQUEST_BYTES:
                self._send_json({"error": "The request body is too large."}, status=413)
                return
            post_data = self.rfile.read(content_len)
            if len(post_data) != content_len:
                raise ValueError("Incomplete request body")
            payload = json.loads(post_data.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
        except (ValueError, RecursionError):
            self._send_json({"error": "A valid JSON object and Content-Length are required."}, status=400)
            return

        for flag in ("force", "enabled"):
            if flag in payload and type(payload[flag]) is not bool:
                self._send_json({"error": f"{flag} must be a boolean."}, status=400)
                return

        if path == "/api/kill":
            pid = payload.get("pid")
            force = payload.get("force", False)
            if type(pid) is not int or pid <= 1:
                self._send_json({"error": "Invalid or missing PID."}, status=400)
                return
            volume, started = payload.get("volume"), payload.get("started")
            if not self._valid_path(volume) or type(started) is not str:
                self._send_json({"error": "The volume and started parameters are required."}, status=400)
                return
            # This closes what keeps a disk busy; it is not a way to close any program
            try:
                holds_disk = any((lock["pid"], lock["started"]) == (pid, started) for lock in backend.locks(volume))
            except LockScanError as e:
                self._send_json({"error": str(e), "stage": "scan_failed"}, status=503)
                return
            if holds_disk:
                result = backend.kill(pid, force, started)
            else:
                result = QuitResult(False, f"PID {pid} isn't using this disk anymore, so nothing was sent to it.", "changed")
            self._send_json(result._asdict(), status=200 if result.success else 400)
            return

        elif path == "/api/kill_all":
            volume = payload.get("volume")
            if not self._valid_path(volume):
                self._send_json({"error": "The volume parameter is required."}, status=400)
                return
            pids = payload.get("pids")
            if pids is not None and (type(pids) is not list or any(type(pid) is not int for pid in pids)):
                self._send_json({"error": "pids must be a list of numbers."}, status=400)
                return
            started = payload.get("started", {})
            if type(started) is not dict or any(type(value) is not str for value in started.values()):
                self._send_json({"error": "started must map PIDs to text."}, status=400)
                return
            only = None if pids is None else {pid: started.get(str(pid)) for pid in pids}
            result = backend.kill_all(volume, payload.get("force", False), only)
            self._send_json(result)
            return

        elif path == "/api/eject":
            volume = payload.get("volume")
            if not self._valid_path(volume):
                self._send_json({"error": "The volume parameter is required."}, status=400)
                return
            result = backend.eject(volume)
            # "Unmounted, but not ejected" is a result to act on, not a failed request
            done = result.get("success") or result.get("stage") in UNPLUG_WARNING_STAGES
            self._send_json(result, status=200 if done else 400)
            return

        elif path == "/api/spotlight":
            volume = payload.get("volume")
            if not self._valid_path(volume) or "enabled" not in payload:
                self._send_json({"error": "The volume and enabled parameters are required."}, status=400)
                return
            result = backend.set_spotlight(volume, payload["enabled"])
            self._send_json(result, status=200 if result.get("success") else 400)
            return

        elif path == "/api/reveal":
            target = payload.get("path")
            if not self._valid_path(target):
                self._send_json({"error": "The path parameter is required."}, status=400)
                return
            result = backend.reveal(target)
            self._send_json(result, status=200 if result.get("success") else 400)
            return

        elif path == "/api/quit":
            self._send_json({"success": True})
            # Waits for the server loop to end, so it can't run in the request itself
            threading.Thread(target=self.server.shutdown).start()
            return

        self._send_json({"error": "Not found."}, status=404)

    def log_message(self, format, *args):
        # Quiet mode: don't flood the console with request logs
        pass


KIND_LABELS = {
    "cwd": "working directory",
    "program": "runs from disk",
    "mapped": "mapped in memory",
    "database": "open database",
    "directory": "open folder",
    "file": "open file",
}


def confirm(prompt: str) -> bool:
    """Asks a yes/no question in the terminal; refuses when there is no terminal."""
    if not sys.stdin.isatty():
        print("Can't ask for confirmation without a terminal. Add --yes to skip it.", file=sys.stderr)
        return False
    try:
        return input(prompt).strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def format_origin(origin: dict) -> str:
    """Describes where a process came from, such as "started by claude, in iTerm"."""
    parts = []
    if origin.get("parent"):
        parts.append(f"started by {origin['parent']}")
    if origin.get("app") and not origin.get("own_app"):
        parts.append(f"in {origin['app']}")
    return ", ".join(parts)


def open_in_browser(url: str) -> None:
    """
    Opens the dashboard. The address holds the token, so it goes through stdin:
    other users of this Mac can read the arguments of every command.
    """
    try:
        res = subprocess.run(["osascript"], input=f'open location "{url}"', capture_output=True, text=True,
                             timeout=SCAN_TIMEOUT)
        opened = res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        opened = False
    if not opened:
        print("Couldn't open the browser. Open the address above yourself.", file=sys.stderr)


def run_cli(args) -> int:
    """Runs a terminal command without the dashboard; returns the exit code."""
    if args.list:
        vols = list_all_volumes()
        print(f"\nMounted volumes ({len(vols)}):")
        print("-" * 60)
        for v in vols:
            tag = "[external]" if v["is_external"] else "[internal]"
            print(f"• {v['name']:<18} {tag:<10} {v['fs_type']:<6} {v['used_percent']:>5}%  -> {v['mount_point']}")
        print()

    target = args.scan or args.eject or args.kill_all
    if target:
        if args.kill_all and not is_external_mount(target):
            print(BULK_CLOSE_REFUSED, file=sys.stderr)
            return 1
        try:
            # Ejecting takes the other volumes of the disk along, so their programs count too.
            # A bulk close only covers the named volume, and so does the list shown before it.
            whole_disk = args.eject or (args.scan and not args.kill_all)
            locks = get_whole_disk_locks(target) if whole_disk else get_disk_locks(target)
        except LockScanError as e:
            print(f"Lock scan failed: {e}", file=sys.stderr)
            return 1
        print(f"\n'{target}': {count_processes(len(locks))} using the disk")
        print("-" * 65)
        warnings = getattr(locks, "warnings", [])
        for warning in warnings:
            print(f"! {warning}")
        for note in getattr(locks, "notes", []):
            print(f"Note: {note}")
        also_ejects = ", ".join(f"'{os.path.basename(path)}'" for path in getattr(locks, "also_ejects", []))
        if also_ejects:
            print(f"Ejecting this disk also ejects {also_ejects}.")
        if not locks:
            print("Nothing else was found." if warnings else "SafeEject found nothing that is using this disk.")
            if args.scan and os.geteuid() != 0:
                print("Run the same scan with sudo to include the programs of macOS and of other users.")
        else:
            for item in locks:
                origin = format_origin(item["origin"])
                print(f"[{item['pid']}] {item['name']} ({item['user']}) · {item['category_label']}"
                      + (f" · {origin}" if origin else ""))
                for f in item["files"][:3]:
                    print(f"     ↳ {KIND_LABELS.get(f['kind'], f['kind']):<18} {f['path']}")
                if item["file_count"] > 3:
                    print(f"     ↳ ...and {item['file_count'] - 3} more")
                # The advice about browsers is for people who look at the dashboard
                if item.get("advice") and (item.get("runs_work") or not item.get("is_browser")):
                    print(f"     ! {item['advice']}")
        print()

        exit_code = 0
        if args.kill_all and locks:
            question = ("Force quit these processes? Unsaved work in them will be lost. [y/N] " if args.force
                        else "Close these processes? [y/N] ")
            if not args.yes and not confirm(question):
                print("Cancelled.")
                return 1
            print("Force quitting processes..." if args.force else "Closing processes...")
            # An answer only covers what was listed above it
            approved = None if args.yes else {item["pid"]: item.get("started") for item in locks}
            res = terminate_all_locks(target, force=args.force, only=approved)
            print(f"Closed: {res['killed_count']}, skipped: {res['skipped_count']}, failed: {res['failed_count']}, "
                  f"left running: {res['held_count']}")
            for item in res["failed"]:
                step = (" Add --force to force quit it. Unsaved work in it will be lost."
                        if item.get("reason") == "timeout" and not args.force else "")
                print(f"  Not closed: {item['name']} (PID {item['pid']}). {item['error']}{step}")
            for item in res["held"]:
                print(f"  Left running: {item['reason']}")
            for item in res["unapproved"]:
                print(f"  Left running: {item['name']} (PID {item['pid']}) started using the disk after you were asked.")
            if res.get("message"):
                print(f"  {res['message']}")
            if not res["success"]:
                exit_code = 1

        if args.eject:
            print("Ejecting the disk...")
            res = safe_eject_volume(target)
            print(res["message"])
            if res.get("detail"):
                print(f"macOS said: {res['detail']}")
            notify_eject(res)
            if not res["success"]:
                exit_code = 1
        return exit_code
    return 0


HELP_EXAMPLES = """\
VOLUME is the name of a disk, such as MyDisk, or its full path, such as /Volumes/MyDisk.

examples:
  safe-eject                       open the dashboard in your browser
  safe-eject --list                list the disks and their paths
  safe-eject --scan MyDisk         show what is using a disk, and why
  safe-eject --kill-all MyDisk     ask everything using it to quit
  safe-eject --eject "My Disk"     eject it

From a source copy, use "python3 safe_eject.py" in place of "safe-eject".
"""


def disk_argument(value: str) -> str:
    """Accepts the bare name of a mounted disk next to its full path."""
    def plain(name):
        return unicodedata.normalize("NFC", name).casefold()

    if value.strip() and "/" not in value:
        try:
            for entry in os.listdir("/Volumes"):
                path = os.path.join("/Volumes", entry)
                if plain(entry) == plain(value) and os.path.ismount(path):
                    return path
        except OSError:
            pass
    return value


def port_number(value: str) -> int:
    if not value.isdigit() or not 1 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError(f"'{value}' isn't a port. Use a number from 1 to 65535.")
    return int(value)


def running_copy(port: int) -> Optional[dict]:
    """Asks whoever uses the port whether it is SafeEject. Returns its status, or None."""
    connection = http.client.HTTPConnection(LOCAL_HOST, port, timeout=2)
    try:
        connection.request("GET", "/api/status")
        status = json.loads(connection.getresponse().read(4096))
        known = status.get("status") == "running" and isinstance(status.get("version"), str) and "demo" in status
        return status if known else None
    except (OSError, http.client.HTTPException, ValueError, AttributeError):
        return None
    finally:
        connection.close()


def port_in_use(port: int, demo: bool, reason: str) -> tuple[str, bool]:
    """Explains why the port isn't free, and whether the copy that uses it can simply be opened."""
    other = f"use another port: --port {port + 1 if port != 65535 else 5005}"
    copy = running_copy(port)
    if copy is None:
        return f"Couldn't open port {port} ({reason}). You can {other}", False
    if copy["version"] != __version__:
        return (f"SafeEject {copy['version']} is already running on port {port}, and this is {__version__}. "
                f"Stop the other one with Ctrl+C in its window, or {other}"), False
    if copy["demo"] != demo:
        what = "in demo mode, with made-up disks" if copy["demo"] else "with your real disks"
        return (f"SafeEject is already running on port {port} {what}. "
                f"Stop it with Ctrl+C in its window, or {other}"), False
    return (f"SafeEject is already running: http://{LOCAL_HOST}:{port}\nIf the page can't use it, open the full address "
            "shown in the window where it was started."), True


def main():
    parser = argparse.ArgumentParser(
        prog="safe-eject", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=HELP_EXAMPLES,
        description="SafeEject: see what keeps a macOS disk busy and eject it safely.")
    parser.add_argument("--port", type=port_number, default=5005, help="Dashboard port (default: 5005)")
    parser.add_argument("--no-browser", action="store_true", help="Don't open the browser on start")
    parser.add_argument("--demo", action="store_true", help="Run the dashboard with made-up disks and processes")
    parser.add_argument("--list", action="store_true", help="List mounted volumes")
    parser.add_argument("--scan", type=disk_argument, metavar="VOLUME", help="Show the processes holding a volume")
    parser.add_argument("--kill-all", type=disk_argument, metavar="VOLUME", help="Ask the apps and tools holding a volume to quit; copies, backups, virtual machines "
                             "and attached disk images are left running")
    parser.add_argument("--eject", type=disk_argument, metavar="VOLUME", help="Eject a volume safely; fails if the disk was only unmounted")
    parser.add_argument("--force", action="store_true", help="Force quit (SIGKILL) with --kill-all; unsaved work is lost")
    parser.add_argument("--yes", "-y", action="store_true", help="Don't ask for confirmation with --kill-all")
    parser.add_argument("--version", action="version", version=f"SafeEject {__version__}")

    args = parser.parse_args()
    os.environ["PATH"] = SYSTEM_PATH

    if args.force and args.kill_all is None:
        print("--force only works together with --kill-all, so it is ignored.", file=sys.stderr)

    # Terminal commands run without the dashboard
    paths = {name: getattr(args, name) for name in ("scan", "kill_all", "eject") if getattr(args, name) is not None}
    if args.list or paths:
        if args.demo:
            parser.error("--demo only works with the dashboard")
        if not all(path.strip() for path in paths.values()):
            parser.error("the path of the disk is empty")
        for name, path in paths.items():
            setattr(args, name, os.path.realpath(path))
        if len({getattr(args, name) for name in paths}) > 1:
            parser.error("--scan, --kill-all and --eject have to name the same disk when you use them together")
        # Started from a folder on the disk, SafeEject would hold the disk itself
        os.chdir("/")
        try:
            raise SystemExit(run_cli(args))
        except KeyboardInterrupt:
            print("\nStopped." + (" Don't unplug the disk until it is gone from Finder." if args.eject else ""), file=sys.stderr)
            raise SystemExit(130)

    if os.geteuid() == 0 and not args.demo:
        parser.exit(1, "The dashboard doesn't run as root, because it would act on the whole Mac. Start it without sudo.\n"
                       "To see the processes of other users too, use: sudo safe-eject --scan /Volumes/MyDisk\n")

    # Dashboard. Only change the working directory when serving, not on import:
    # a server standing in its own folder would hold the disk it lives on.
    os.chdir("/")
    port = args.port
    try:
        server = ThreadingHTTPServer((LOCAL_HOST, port), SafeEjectHandler)
    except OSError as e:
        message, can_open = port_in_use(port, args.demo, e.strerror)
        print(message, file=sys.stdout if can_open else sys.stderr)
        if can_open and not args.no_browser:
            # The browser that was used before still has the token of that copy
            open_in_browser(f"http://{LOCAL_HOST}:{port}")
        raise SystemExit(0 if can_open else 1)
    server.csrf_token = secrets.token_urlsafe(32)
    server.allowed_hosts = {LOCAL_HOST, "localhost"}
    server.backend = DemoBackend() if args.demo else LiveBackend()
    # Browsers never send the part after "#", and the page removes it from the address bar
    url = f"http://{LOCAL_HOST}:{port}/#{server.csrf_token}"
    print("\n" + "=" * 55)
    print(f"  SafeEject {__version__}" + (" (demo mode)" if args.demo else ""))
    print(f"  Dashboard: {url}")
    print("  Press Ctrl+C to stop")
    # Without a terminal, Python would keep the address to itself until the server stops
    print("=" * 55 + "\n", flush=True)

    if not args.no_browser:
        open_in_browser(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    print("\nSafeEject stopped.")


if __name__ == "__main__":
    main()
