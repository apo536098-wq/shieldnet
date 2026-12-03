# ShieldNet-IPS

A small, defensive Linux network monitor for administrators who want visibility into common noisy traffic and an **optional** local firewall response. ShieldNet observes traffic; it does not generate network traffic or attempt to access remote systems.

## What it detects

- **TCP SYN bursts** from one source (default: 100 SYNs in 10 seconds).
- **Port scans** (default: 10 distinct destination ports in 60 seconds).
- **Repeated SSH authentication failures** from `journalctl` (default: 5 in 5 minutes).
- **ARP address changes** where the same IPv4 address is observed with different MAC addresses.

Thresholds are configurable. Alerts are logged as JSON lines. Telegram notifications are optional. Automatic blocking is off by default and, when explicitly enabled, adds the source to a dedicated nftables set with a finite timeout. Review your firewall policy before enabling it.

## Install

On a supported Linux host with Python 3.11+, nftables, and systemd:

```bash
sudo ./install.sh
```

The installer creates an isolated virtual environment, installs ShieldNet, installs a dedicated nftables rules file and systemd unit, and enables the service. It does not enable automatic blocking by default. Review `/etc/shieldnet/config.json`, then restart with `sudo systemctl restart shieldnet`.

For development:

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -v
python -m shieldnet --help
```

## Configuration

Copy `config.example.json` to `/etc/shieldnet/config.json`. Set `interface` to the interface to monitor, or leave it `null` to use Scapy's default interface. To enable enforcement, set `auto_block` to `true` and carefully choose `block_timeout_seconds`. The service needs root privileges to capture packets, read the system journal, and modify nftables.

Telegram is opt-in: set `telegram_bot_token` and `telegram_chat_id` in the protected config file (mode `0600`). Keep secrets out of source control. The token can alternatively be provided as `SHIELDNET_TELEGRAM_BOT_TOKEN`.

```json
{
  "interface": null,
  "auto_block": false,
  "block_timeout_seconds": 3600,
  "scan_ports_threshold": 10,
  "scan_window_seconds": 60,
  "syn_threshold": 100,
  "syn_window_seconds": 10,
  "ssh_failures_threshold": 5,
  "ssh_window_seconds": 300,
  "alert_cooldown_seconds": 60,
  "ignore_ips": ["127.0.0.1", "::1"],
  "telegram_bot_token": null,
  "telegram_chat_id": null
}
```

Inspect service logs with `sudo journalctl -u shieldnet -f`. nftables rules are in `/etc/nftables.d/shieldnet.nft`; the dedicated `inet shieldnet` table is intended to be managed by ShieldNet. Do not edit or flush unrelated firewall tables.

## Safe detector test

`python -m shieldnet.simulate` feeds fabricated events directly to the detector and prints the resulting alerts. It does not open sockets, craft packets, sniff traffic, or change firewall rules.

## Safety and limitations

This is a starter defensive tool, not a replacement for a maintained firewall, IDS, or incident-response process. Packet thresholds can produce false positives, especially behind NAT or on busy services. Start with `auto_block: false`, observe logs, tune thresholds, and test rules in a maintenance window. SSH detection depends on matching common OpenSSH failure messages from the system journal. ARP observations are local-link only. IPv6 and IPv4 sources are supported by the nftables backend.

## License

MIT. See `LICENSE`.
