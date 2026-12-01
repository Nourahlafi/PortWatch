# 🛡️ PortWatch

A simple, safe port scanner written in Python that shows **which doors are open on your device and what they mean**, with a risk level and a fix for every open port.

> Educational project. Use only on systems you own. See [DISCLAIMER.md](DISCLAIMER.md).

![PortWatch screenshot](docs/screenshot.png)

## Why this project?

Every device has thousands of network ports. Open ports are how programs talk to the network, but they are also how attackers get in. Tools like Nmap are powerful but hard for beginners to read. PortWatch scans your own machine or home network and explains the results in plain language.

## Features

- **Multi-threaded TCP scan** (fast, with a thread cap so it does not flood the network)
- **Safety by design**: only accepts `127.0.0.1`, private networks (192.168.x.x, 10.x.x.x) and `scanme.nmap.org`. Public targets are refused.
- **Risk levels** (Low / Medium / High) for 21 common ports, with *why it matters* and *how to fix it*
- **Banner grabbing** to identify the service and its version
- **Scan history**: compares with your previous scan and tells you when a **new port opens**
- **Reports** in HTML and JSON
- **Web interface** built with Streamlit
- **12 automated tests**

## Install

```bash
git clone https://github.com/Nourahlafi/PortWatch.git
cd PortWatch
python -m pip install -r requirements.txt
```

## Usage

### Web interface

```bash
python -m streamlit run app.py
```

### Command line

```bash
# Scan your own machine
python scanner.py 127.0.0.1 -p 1-1024

# Scan your home network device, and export reports
python scanner.py 192.168.1.23 -p 1-1024 --html report.html --json report.json

# Options
#   -p, --ports      1-1024 or 22,80,443
#   -t, --timeout    connection timeout in seconds (default 0.5)
#   -w, --workers    number of threads (default 100, max 200)
#   --no-history     do not save or compare scans
```

### Example output

```
[MEDIUM ] 445    SMB
    Why : Windows file sharing. It was the target of WannaCry.
    Fix : Keep Windows updated, firewall on, and turn off file sharing if unused.

Compared with previous scan (2026-12-01 12:37:45):
  [NEW]    Port 8080 is now OPEN (was closed). Check if you opened it.
```

## How it works

1. `resolve_target` checks the target is allowed (the safety rule).
2. `scan_port` tries a TCP connection to each port using a thread pool.
3. `grab_banner` reads a short text reply from open services.
4. `build_report` adds the risk level and advice from `ports.json`.
5. The scan is saved to `scans/` and compared with the previous one.

## Project structure

```
PortWatch/
├── scanner.py        # scanning engine + command line
├── app.py            # Streamlit interface
├── ports.json        # port knowledge base (service, risk, why, fix)
├── tests/            # unit tests
├── requirements.txt
├── LICENSE
└── DISCLAIMER.md
```

## Run the tests

```bash
python -m unittest discover -s tests -v
```

## Limitations

- TCP connect scan only (no UDP, no stealth scan)
- Banner grabbing is basic
- The port database covers common ports only (unknown ports show a hint to find the program with `netstat`)

## Roadmap

- [ ] UDP scanning
- [ ] Scan all devices on the home network
- [ ] Scheduled scans with alerts
- [ ] Connect with my Log Analyzer project

## Author

Made by [Nourahlafi](https://github.com/Nourahlafi) as part of learning cybersecurity.

## License

MIT, see [LICENSE](LICENSE).
