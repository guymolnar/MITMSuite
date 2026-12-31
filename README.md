# MITMSuite

A modular man-in-the-middle framework in Python, built with Scapy to learn how these attacks work by building one.

> **For educational use only.** Run it only on networks you own or have explicit permission to test.

## What it does

MITMSuite poisons the ARP caches of its targets so their traffic routes through your machine, forwards that traffic transparently so the targets stay connected, and runs it through modules you load at runtime.

The flow is: **learn** (scan the network for devices), **lie** (send forged ARP replies), **relay** (forward the intercepted traffic through the active modules).

## Modules

| Module | What it does |
|---|---|
| `logger` | Logs intercepted packets to a file |
| `dns` | Answers chosen domains with a spoofed IP |
| `proxy` | Rewrites fields in HTTP POST bodies in transit |

## Requirements

- Python 3
- Scapy
- Npcap (Windows) or libpcap (Linux)
- Administrator / root privileges, for raw packet access

## Install

```bash
git clone https://github.com/guymolnar/MITMSuite.git
cd MITMSuite
pip install scapy
```

## Usage

```bash
sudo python main.py
```

| Command | Description |
|---|---|
| `scan` | Scan the network for devices |
| `show_devices` | List the devices found |
| `add_target <index>` | Add a device as a target by its index |
| `targets` | Show the current targets |
| `add_module <name>` | Load a module: `logger`, `dns` or `proxy` |
| `dns_add <domain> <ip>` | Add a DNS spoof rule (needs the `dns` module) |
| `proxy_add <host> <path> key=value` | Add an HTTP rewrite rule (needs the `proxy` module) |
| `spoof` | Start ARP spoofing |
| `stop` | Stop and restore the ARP tables |

ARP tables are restored automatically when you stop or exit.

## How it's built

```
main.py            command loop
engine/core.py     the engine: scan, targets, spoof, modules
engine/arp.py      ARP poisoning and restore
engine/forwarder.py  packet capture and forwarding
engine/modules/    logger, dns, proxy
```

## Limitations

- HTTPS traffic can't be rewritten
- A network that inspects ARP will detect the spoofing
- DNS spoofing depends on winning a race against the real server
- It is noisy on a monitored network
