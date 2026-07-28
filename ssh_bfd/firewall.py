from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from dataclasses import dataclass


class FirewallError(RuntimeError):
    pass


@dataclass
class Firewall:
    backend: str
    enabled: bool

    def _validate(self, ip: str) -> str:
        return str(ipaddress.ip_address(ip))

    def _run(self, command: list[str]) -> str:
        if not self.enabled or self.backend == "dry-run":
            return "dry-run: " + " ".join(command)
        if os.name != "posix" or os.geteuid() != 0:
            raise FirewallError("firewall changes require root on Linux")
        if not shutil.which(command[0]):
            raise FirewallError(f"firewall command not found: {command[0]}")
        proc = subprocess.run(command, capture_output=True, text=True, timeout=15)
        if proc.returncode:
            raise FirewallError(proc.stderr.strip() or "firewall command failed")
        return proc.stdout.strip() or "ok"

    @staticmethod
    def _iptables_binary(ip: str) -> str:
        return "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"

    def _iptables_rate_rule(self, ip: str, insert: bool) -> list[str]:
        operation = "-I" if insert else "-D"
        position = ["1"] if insert else []
        safe_name = "ssh_bfd_" + ip.replace(".", "_").replace(":", "_")
        return [
            self._iptables_binary(ip), operation, "INPUT", *position,
            "-p", "tcp", "-s", ip, "--dport", "22",
            "-m", "conntrack", "--ctstate", "NEW",
            "-m", "hashlimit", "--hashlimit-above", "3/minute",
            "--hashlimit-burst", "3", "--hashlimit-mode", "srcip",
            "--hashlimit-name", safe_name, "-j", "DROP",
        ]

    def rate_limit(self, ip: str) -> str:
        ip = self._validate(ip)
        if self.backend == "ufw":
            return self._run(["ufw", "limit", "from", ip, "to", "any", "port", "22"])
        if self.backend == "iptables":
            return self._run(self._iptables_rate_rule(ip, True))
        return self._run(["firewall", "rate-limit", ip])

    def remove_rate_limit(self, ip: str) -> str:
        ip = self._validate(ip)
        if self.backend == "ufw":
            return self._run(
                ["ufw", "--force", "delete", "limit", "from", ip,
                 "to", "any", "port", "22"]
            )
        if self.backend == "iptables":
            return self._run(self._iptables_rate_rule(ip, False))
        return self._run(["firewall", "remove-rate-limit", ip])

    def block(self, ip: str) -> str:
        ip = self._validate(ip)
        if self.backend == "ufw":
            return self._run(["ufw", "insert", "1", "deny", "from", ip])
        if self.backend == "iptables":
            return self._run(
                [self._iptables_binary(ip), "-I", "INPUT", "1", "-s", ip, "-j", "DROP"]
            )
        return self._run(["firewall", "block", ip])

    def unblock(self, ip: str) -> str:
        ip = self._validate(ip)
        if self.backend == "ufw":
            return self._run(["ufw", "--force", "delete", "deny", "from", ip])
        if self.backend == "iptables":
            return self._run(
                [self._iptables_binary(ip), "-D", "INPUT", "-s", ip, "-j", "DROP"]
            )
        return self._run(["firewall", "unblock", ip])
