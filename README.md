# 🎯 PORTVIEW
> A multi-threaded TCP port scanner with a dark-mode desktop GUI built using Python, `socket`, `concurrent.futures`, and `pywebview`.

## ⚡ Features
- **Host Resolution & Port Parsing:** Resolves hostnames/IPs and scans custom port lists, ranges (`1-1024`), or quick presets (`Common`, `1-1024`, `Full`).
- **Multi-Threaded Scanning:** Uses `ThreadPoolExecutor` with configurable worker threads and live scan cancellation.
- **Service & Banner Grabbing:** Identifies common/system TCP services and captures lightweight banners where available.
- **Audit Report Export:** Saves timestamped scan reports into a local `logs/` directory.

## 🚀 Quick Start (From Source)
1. **Clone the Repository:**
   ```bash
   git clone [https://github.com/build-with-yashvi/portview.git](https://github.com/build-with-yashvi/portview.git)
   cd portview