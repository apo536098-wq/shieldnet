from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from typing import Deque

from .models import Alert, Event


class Detector:
    """Small sliding-window detector; accepts normalized events for easy testing."""

    def __init__(self, config: dict):
        self.scan_threshold = int(config.get("scan_ports_threshold", 10))
        self.scan_window = float(config.get("scan_window_seconds", 60))
        self.syn_threshold = int(config.get("syn_threshold", 100))
        self.syn_window = float(config.get("syn_window_seconds", 10))
        self.ssh_threshold = int(config.get("ssh_failures_threshold", 5))
        self.ssh_window = float(config.get("ssh_window_seconds", 300))
        self.cooldown = float(config.get("alert_cooldown_seconds", 60))
        self.ignored = {str(ipaddress.ip_address(ip)) for ip in config.get("ignore_ips", [])}
        self._ports: dict[str, Deque[tuple[float, int]]] = defaultdict(deque)
        self._syns: dict[str, Deque[float]] = defaultdict(deque)
        self._ssh: dict[str, Deque[float]] = defaultdict(deque)
        self._arp: dict[str, str] = {}
        self._last_alert: dict[tuple[str, str], float] = {}

    def process(self, event: Event) -> list[Alert]:
        try:
            source = str(ipaddress.ip_address(event.source_ip))
        except ValueError:
            return []
        if source in self.ignored or ipaddress.ip_address(source).is_multicast:
            return []
        now = event.timestamp
        found: list[tuple[str, str]] = []
        if event.kind == "tcp_syn" and event.destination_port is not None:
            ports = self._ports[source]
            self._prune(ports, now, self.scan_window)
            ports.append((now, event.destination_port))
            distinct_ports = len({port for _, port in ports})
            if distinct_ports >= self.scan_threshold:
                found.append(("port_scan", f"{distinct_ports} destination ports in {self.scan_window:g}s"))
            syns = self._syns[source]
            self._prune(syns, now, self.syn_window)
            syns.append(now)
            if len(syns) >= self.syn_threshold:
                found.append(("syn_flood", f"{len(syns)} SYN packets in {self.syn_window:g}s"))
        elif event.kind == "ssh_auth_failure":
            failures = self._ssh[source]
            self._prune(failures, now, self.ssh_window)
            failures.append(now)
            if len(failures) >= self.ssh_threshold:
                found.append(("ssh_bruteforce", f"{len(failures)} authentication failures in {self.ssh_window:g}s"))
        elif event.kind == "arp_claim" and event.mac:
            prior = self._arp.get(event.claimed_ip or "")
            if prior and prior.lower() != event.mac.lower():
                found.append(("arp_mac_change", f"{event.claimed_ip} changed MAC from {prior} to {event.mac}"))
            self._arp[event.claimed_ip or ""] = event.mac

        alerts = []
        for kind, details in found:
            key = (source, kind)
            if now - self._last_alert.get(key, float("-inf")) >= self.cooldown:
                self._last_alert[key] = now
                alerts.append(Alert(source, kind, now, details))
        return alerts

    @staticmethod
    def _prune(items: deque, now: float, window: float) -> None:
        while items:
            oldest = items[0][0] if isinstance(items[0], tuple) else items[0]
            if now - oldest > window:
                items.popleft()
            else:
                break
