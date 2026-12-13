#!/usr/bin/env python3
"""WysseTemp: temporary root for HONOR Pad 10 (HEY3-W09).

Exploit is one-shot per boot: if it fails, the process parks and holds kernel
memory, so the only clean reset is a reboot.  This runner reboots, deploys the
engine, waits for the verdict, and repeats until KernelSU is loaded.

Usage (Windows, from the repo root):

    python wyssetemp\\wyssetemp.py                 # 8 attempts, fake cred + KSU
    python wyssetemp\\wyssetemp.py --attempts 3
    python wyssetemp\\wyssetemp.py --no-reboot     # reuse the current boot
    python wyssetemp\\wyssetemp.py --real          # uid-0 shell only, no KSU

No third-party packages: only the adb executable is needed.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

DEVICE_DIR = "/data/local/tmp/wyssetemp"
VERDICTS = ("KSU_LOADED", "KSU_MISSING", "ROOT_SHELL_OK", "parking without reap")

ADB_CANDIDATES = [
    r"C:\Program Files\SuperDisplay\adb\adb.exe",
    r"C:\platform-tools\adb.exe",
    r"C:\adb\adb.exe",
    "adb",
]


def log(msg: str) -> None:
    print(msg, flush=True)


def find_adb(explicit: str | None) -> str:
    if explicit:
        if Path(explicit).exists() or shutil.which(explicit):
            return explicit
        raise SystemExit(f"adb not found: {explicit}")
    for candidate in ADB_CANDIDATES:
        if Path(candidate).exists():
            return candidate
        if candidate == "adb" and shutil.which(candidate):
            return candidate
    raise SystemExit("adb not found; pass --adb PATH")


class Adb:
    def __init__(self, exe: str, serial: str | None, timeout: int = 60) -> None:
        self.exe = exe
        self.serial = serial
        self.timeout = timeout

    def _base(self) -> list[str]:
        cmd = [self.exe]
        if self.serial:
            cmd += ["-s", self.serial]
        return cmd

    def run(self, *args: str, timeout: int | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            self._base() + list(args),
            capture_output=True,
            text=True,
            timeout=timeout or self.timeout,
        )

    def shell(self, command: str, timeout: int | None = None) -> str:
        try:
            res = self.run("shell", command, timeout=timeout)
            return (res.stdout or "") + (res.stderr or "")
        except subprocess.TimeoutExpired:
            return ""

    def restart_server(self) -> None:
        self.run("kill-server", timeout=30)
        time.sleep(2)
        self.run("start-server", timeout=60)
        time.sleep(2)

    def wait_online(self, max_seconds: int = 240) -> bool:
        deadline = time.time() + max_seconds
        while time.time() < deadline:
            try:
                out = self.run("get-state", timeout=15).stdout.strip()
            except Exception:
                out = ""
            if out == "device":
                boot = self.shell("getprop sys.boot_completed").strip()
                if boot == "1":
                    return True
            time.sleep(3)
        return False


def deploy(adb: Adb, binary: Path) -> None:
    adb.shell(f"mkdir -p {DEVICE_DIR}")
    res = adb.run("push", str(binary), f"{DEVICE_DIR}/timer", timeout=180)
    if res.returncode != 0:
        raise SystemExit(f"push failed: {res.stderr.strip()}")
    adb.shell(f"chmod 755 {DEVICE_DIR}/timer")


def start_engine(adb: Adb, mode: str) -> str:
    log_name = "fake.log" if mode == "fake" else "real.log"
    command = "./timer fake" if mode == "fake" else "./timer"
    adb.shell(f"rm -f {DEVICE_DIR}/{log_name}")
    adb.shell(
        f"cd {DEVICE_DIR} && setsid {command} > {log_name} 2>&1 </dev/null &"
    )
    return f"{DEVICE_DIR}/{log_name}"


def wait_verdict(adb: Adb, log_path: str, max_seconds: int) -> tuple[bool, str]:
    deadline = time.time() + max_seconds
    text = ""
    while time.time() < deadline:
        time.sleep(5)
        text = adb.shell(f"cat {log_path} 2>/dev/null")
        if any(marker in text for marker in VERDICTS):
            return True, text
    return False, text


def tail(adb: Adb, log_path: str, lines: int = 25) -> str:
    return adb.shell(f"tail -{lines} {log_path} 2>/dev/null")


def verify(adb: Adb, mode: str) -> bool:
    if mode == "fake":
        modules = adb.shell("grep -i kernelsu /proc/modules").strip()
        log(f"[host] /proc/modules: {modules or '(no kernelsu)'}")
        out = adb.shell("su -c id").strip()
        log(f"[host] su -c id: {out}")
        return "uid=0" in out
    out = adb.shell("id").strip()
    return "uid=0" in out


def main() -> int:
    parser = argparse.ArgumentParser(description="WysseTemp temporary root runner")
    parser.add_argument("--adb", help="path to adb.exe")
    parser.add_argument("--serial", help="device serial (adb -s)")
    parser.add_argument("--binary", help="engine binary (default: backup timer)")
    parser.add_argument("--attempts", type=int, default=8, help="boots to try")
    parser.add_argument("--no-reboot", action="store_true", help="reuse current boot")
    parser.add_argument("--real", action="store_true", help="uid-0 shell, skip KSU")
    parser.add_argument("--wait", type=int, default=600, help="seconds per attempt")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parent
    binary = Path(args.binary) if args.binary else (
        repo / "backup" / "hey3-w09-ab15936612" / "timer"
    )
    if not binary.exists():
        raise SystemExit(f"engine binary not found: {binary}")

    mode = "real" if args.real else "fake"
    adb = Adb(find_adb(args.adb), args.serial)
    log(f"[host] adb: {adb.exe}")
    adb.restart_server()
    if not adb.wait_online(120):
        raise SystemExit("device is not online (check USB debugging)")

    for attempt in range(1, args.attempts + 1):
        if not (args.no_reboot and attempt == 1):
            log(f"[host] попытка {attempt}/{args.attempts}: перезагрузка")
            adb.shell("reboot")
            time.sleep(20)
            adb.restart_server()
            if not adb.wait_online(300):
                log("[host] пад не поднялся, пропускаю попытку")
                continue
        else:
            log(f"[host] попытка {attempt}/{args.attempts}: без ребута")

        deploy(adb, binary)
        log_path = start_engine(adb, mode)
        log("[host] движок запущен, ждём вердикт")

        got, text = wait_verdict(adb, log_path, args.wait)
        log(tail(adb, log_path))
        if not got:
            log("[host] вердикта нет за отведённое время")
            continue

        if mode == "fake" and "KSU_LOADED" in text:
            log(f"[host] KSU_LOADED на попытке {attempt}")
            ok = verify(adb, mode)
            log("[host] ГОТОВО: рут работает" if ok else "[host] модуль загружен, но su не ответил")
            return 0 if ok else 2
        if mode == "real" and "ROOT_SHELL_OK" in text:
            log(f"[host] ROOT_SHELL_OK на попытке {attempt}")
            return 0 if verify(adb, mode) else 2

        log(f"[host] попытка {attempt} не удалась")

    log("[host] все попытки исчерпаны")
    return 1


if __name__ == "__main__":
    sys.exit(main())
