import json
import os
import sys
import socket
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import webview

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def get_app_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


class PortViewApi:
    def __init__(self):
        self._window = None
        self._stop_event = threading.Event()
        self._scanning = False
        self._results = []
        self._lock = threading.Lock()

    def set_window(self, window):
        self._window = window

    def _emit(self, event_name: str, payload):
        if self._window:
            js_code = (
                f"window.onPortViewEvent && "
                f"window.onPortViewEvent({json.dumps(event_name)}, {json.dumps(payload)})"
            )
            self._window.evaluate_js(js_code)

    @staticmethod
    def _parse_ports(ports_text: str) -> list[int]:
        ports = set()
        for part in (ports_text or "").split(","):
            item = part.strip()
            if not item:
                continue
            if "-" in item:
                start_s, end_s = item.split("-", 1)
                start_p, end_p = int(start_s.strip()), int(end_s.strip())
                if start_p > end_p:
                    start_p, end_p = end_p, start_p
                for p in range(max(1, start_p), min(65535, end_p) + 1):
                    ports.add(p)
            else:
                p = int(item)
                if 1 <= p <= 65535:
                    ports.add(p)
        return sorted(ports)

    @staticmethod
    def _grab_banner(host: str, port: int, timeout: float) -> str:
        if port not in (21, 22, 25, 80, 110, 143, 8080):
            return ""
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                if port in (80, 8080):
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
                data = sock.recv(128)
                cleaned = data.decode("utf-8", errors="ignore").splitlines()
                return cleaned[0][:80] if cleaned else ""
        except Exception:
            return ""

    def _scan_single_port(self, target_ip: str, port: int, timeout: float):
        if self._stop_event.is_set():
            return None
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                if sock.connect_ex((target_ip, port)) == 0:
                    service = COMMON_PORTS.get(port)
                    if not service:
                        try:
                            service = socket.getservbyport(port, "tcp").upper()
                        except OSError:
                            service = "UNKNOWN"
                    banner = self._grab_banner(target_ip, port, timeout)
                    return {
                        "port": port,
                        "state": "OPEN",
                        "service": service,
                        "banner": banner,
                    }
        except Exception:
            pass
        return None

    def start_scan(self, target: str, ports_text: str, threads: int = 100, timeout: float = 0.6):
        if self._scanning:
            return {"ok": False, "message": "A scan is already running."}

        host = (target or "").strip()
        if not host:
            return {"ok": False, "message": "Please enter a target host or IP."}

        try:
            target_ip = socket.gethostbyname(host)
        except socket.gaierror as exc:
            return {"ok": False, "message": f"Could not resolve '{host}': {exc}"}

        ports = self._parse_ports(ports_text)
        if not ports:
            return {"ok": False, "message": "Enter valid ports (e.g., 1-1024 or 22,80,443)."}

        workers = max(1, min(int(threads or 100), 300))
        sock_timeout = max(0.1, min(float(timeout or 0.6), 5.0))

        with self._lock:
            self._results = []
        self._stop_event.clear()
        self._scanning = True

        threading.Thread(
            target=self._run_worker,
            args=(host, target_ip, ports, workers, sock_timeout),
            daemon=True,
        ).start()
        return {"ok": True, "resolved_ip": target_ip, "total_ports": len(ports)}

    def _run_worker(self, host: str, target_ip: str, ports: list[int], workers: int, timeout: float):
        total = len(ports)
        completed = 0
        self._emit("scan_started", {"host": host, "ip": target_ip, "total": total})

        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(self._scan_single_port, target_ip, p, timeout) for p in ports]
                for fut in as_completed(futures):
                    if self._stop_event.is_set():
                        break
                    completed += 1
                    res = fut.result()
                    if res:
                        with self._lock:
                            self._results.append(res)
                        self._emit("port_open", res)
                    if completed % 25 == 0 or completed == total:
                        self._emit("progress", {"checked": completed, "total": total})
        finally:
            stopped = self._stop_event.is_set()
            self._scanning = False
            with self._lock:
                open_count = len(self._results)
            self._emit("scan_finished", {"stopped": stopped, "open_count": open_count, "checked": completed})

    def stop_scan(self):
        self._stop_event.set()
        return {"ok": True}

    def export_report(self, host: str):
        with self._lock:
            rows = sorted(self._results, key=lambda r: r["port"])
        logs_dir = os.path.join(get_app_dir(), "logs")
        os.makedirs(logs_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_host = "".join(c if c.isalnum() or c in ".-_" else "_" for c in (host or "target"))
        out_path = os.path.join(logs_dir, f"portview_{safe_host}_{stamp}.txt")

        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"PortView Scan Report\nTarget: {host}\nGenerated: {datetime.now().isoformat()}\n")
            f.write("-" * 64 + "\n")
            if not rows:
                f.write("No open ports detected.\n")
            for r in rows:
                banner_part = f" | {r['banner']}" if r["banner"] else ""
                f.write(f"Port {r['port']:<5} | {r['state']:<4} | {r['service']}{banner_part}\n")

        return {"ok": True, "path": out_path}


def main():
    api = PortViewApi()
    ui_path = os.path.join(get_app_dir(), "ui", "index.html")
    if not os.path.exists(ui_path) and getattr(sys, "_MEIPASS", None):
        ui_path = os.path.join(sys._MEIPASS, "ui", "index.html")

    window = webview.create_window(
        "PortView — Network Port Scanner",
        url=f"file:///{ui_path.replace(os.sep, '/')}",
        js_api=api,
        width=920,
        height=620,
        min_size=(760, 520),
    )
    api.set_window(window)
    webview.start()


if __name__ == "__main__":
    main()