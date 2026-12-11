import base64
import hashlib
import ipaddress
import json
import os
import queue
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from urllib.parse import urlsplit

REMOTE_SERVER = """
import os, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

address, port, token = sys.argv[1:]
size = 50 * 1024 * 1024

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/' + token:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Length', str(size))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        try:
            for _ in range(50):
                self.wfile.write(os.urandom(1024 * 1024))
        except OSError:
            pass

    def log_message(self, *args):
        pass

server = ThreadingHTTPServer((address, int(port)), Handler)
def stop_on_disconnect():
    sys.stdin.buffer.read(1)
    os._exit(0)

threading.Thread(target=stop_on_disconnect, daemon=True).start()
timer = threading.Timer(210, os._exit, args=(0,))
timer.daemon = True
timer.start()
print('READY', flush=True)
server.serve_forever()
"""


def no_window():
    return getattr(subprocess, "CREATE_NO_WINDOW", 0)


def download(curl, url, proxy=None):
    command = [curl, "-q", "--silent", "--show-error", "--connect-timeout", "8",
               "--max-time", "25", "-o", os.devnull, "-w",
               "%{http_code} %{size_download} %{speed_download}"]
    if proxy:
        command += ["--noproxy", "", "--proxy", proxy]
    else:
        command += ["--noproxy", "*", "--proxy", ""]
    result = subprocess.run(command + [url], capture_output=True, text=True,
                            timeout=32, creationflags=no_window())
    fields = result.stdout.split()
    if len(fields) == 3 and fields[0] == "200" and result.returncode in (0, 28):
        size, speed = map(float, fields[1:])
        if size >= 128 * 1024 and speed > 0:
            return speed * 8 / 1_000_000, size / 1024**2, result.returncode == 0
    raise RuntimeError(f"دانلود قابل اندازه‌گیری نبود (HTTP {fields[0] if fields else '—'}، curl {result.returncode}).")


def xray_settings(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    outbound = data["outbounds"][0] if "outbounds" in data else data
    if not isinstance(outbound, dict):
        raise ValueError("ساختار خروجی Xray معتبر نیست.")
    if outbound.get("protocol") not in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}:
        raise ValueError("پروتکل خروجی اول در فایل Xray پشتیبانی نمی‌شود.")
    if outbound.get("proxySettings") or outbound.get("streamSettings", {}).get("sockopt", {}).get("dialerProxy"):
        raise ValueError("این فایل Xray به خروجی دیگری وابسته است.")
    return outbound


def start_xray(executable, outbound, folder):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [outbound],
    }
    path = Path(folder) / "client.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    process = subprocess.Popen([executable, "run", "-config", str(path)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, creationflags=no_window())
    try:
        until = time.monotonic() + 8
        while time.monotonic() < until and process.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    return process, f"socks5h://127.0.0.1:{port}"
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("Xray اجرا نشد. نسخهٔ کلاینت و فایل کانفیگ را بررسی کن.")
    except BaseException:
        stop_process(process)
        raise


def stop_process(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_ready(stdout):
    channel = stdout.channel
    deadline = time.monotonic() + 12
    response = bytearray()
    while time.monotonic() < deadline:
        if channel.recv_ready():
            response.extend(channel.recv(1024))
            if b"READY" in response.splitlines():
                return
        if channel.exit_status_ready() and not channel.recv_ready():
            details = channel.recv_stderr(2048).decode(errors="replace") if channel.recv_stderr_ready() else ""
            if "Address already in use" in details:
                raise RuntimeError("پورت HTTP روی VPS اشغال است.")
            if "python3" in details and "not found" in details:
                raise RuntimeError("روی VPS باید python3 نصب باشد.")
            raise RuntimeError("وب‌سرور موقت روی VPS اجرا نشد.")
        time.sleep(0.1)
    raise RuntimeError("وب‌سرور موقت در زمان مقرر آماده نشد.")


def run_test(options, events):
    import paramiko

    def log(message):
        events.put(("log", message))

    class ConfirmHostKey(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self, client, hostname, key):
            fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            answer = queue.Queue()
            events.put(("host_key", (hostname, key.get_name(), "SHA256:" + fingerprint, answer)))
            if not answer.get():
                raise RuntimeError("کلید SSH سرور تأیید نشد.")

    curl = shutil.which("curl.exe" if os.name == "nt" else "curl")
    if not curl:
        raise RuntimeError("curl.exe در دسترس نیست.")
    ip, username, password, ssh_port, http_port, proxy, config, executable = options
    outbound = xray_settings(config) if config else None
    remote = paramiko.SSHClient()
    remote.load_system_host_keys()
    known_hosts = Path.home() / ".ssh" / "known_hosts"
    if known_hosts.is_file():
        remote.load_host_keys(str(known_hosts))
    remote.set_missing_host_key_policy(ConfirmHostKey())
    stdin = None
    try:
        log("ورود به VPS و راه‌اندازی وب‌سرور موقت…")
        remote.connect(str(ip), port=ssh_port, username=username, password=password,
                       allow_agent=False, look_for_keys=False, timeout=10,
                       banner_timeout=10, auth_timeout=10)
        token = secrets.token_urlsafe(24)
        bind = "::" if ip.version == 6 else "0.0.0.0"
        source = REMOTE_SERVER
        if ip.version == 6:
            source = "import socket\n" + source.replace(
                "server = ThreadingHTTPServer", "ThreadingHTTPServer.address_family = socket.AF_INET6\nserver = ThreadingHTTPServer")
        command = shlex.join(["python3", "-u", "-c", source, bind, str(http_port), token])
        stdin, stdout, _stderr = remote.exec_command(command, timeout=10)
        wait_ready(stdout)
        host = f"[{ip}]" if ip.version == 6 else str(ip)
        url = f"http://{host}:{http_port}/{token}"
        results = []
        with tempfile.TemporaryDirectory(prefix="confogtest-") as folder:
            process = None
            try:
                for name, via_config in (("مستقیم", False), ("با کانفیگ", True)):
                    log(f"تست {name} در حال اجراست…")
                    try:
                        if via_config and outbound:
                            process, proxy = start_xray(executable, outbound, folder)
                        speed, mib, complete = download(curl, url, proxy if via_config else None)
                        results.append(speed)
                        detail = "کامل" if complete else "نمونهٔ ۲۵ ثانیه‌ای"
                        log(f"{name}   {speed:.2f} Mbps   |   {mib:.2f} MiB   ({detail})")
                    except (RuntimeError, OSError, subprocess.SubprocessError) as error:
                        results.append(None)
                        log(f"{name} — {error}")
            finally:
                stop_process(process)
        direct, configured = results
        if direct is not None and configured is not None:
            log(f"سرعت با کانفیگ {configured / direct:.0%} سرعت مستقیم بود.")
            log("این مقایسه سرعت دو مسیر را نشان می‌دهد. برای تشخیص محدودیت IP، نتیجه را با اپراتور یا مسیر دیگری مقایسه کن.")
        else:
            log("برای مقایسهٔ عددی، هر دو تست باید سرعت قابل اندازه‌گیری داشته باشند.")
            if direct is None:
                log(f"دسترسی به {http_port}/TCP را در فایروال VPS و پنل دیتاسنتر بررسی کن.")
    finally:
        try:
            if stdin is not None:
                stdin.channel.shutdown_write()
                stdin.channel.close()
        finally:
            remote.close()


def application():
    root = tk.Tk()
    root.title("ConfogTest | تست سرعت VPS")
    root.geometry("730x590")
    root.minsize(630, 545)
    panel = ttk.Frame(root, padding=18)
    panel.pack(fill="both", expand=True)
    panel.columnconfigure(0, weight=1)
    panel.rowconfigure(11, weight=1)
    events = queue.Queue()
    fields = {}

    def add_field(row, key, label, default="", password=False, picker=None):
        value = tk.StringVar(value=default)
        fields[key] = value
        entry = ttk.Entry(panel, textvariable=value, show="●" if password else "")
        entry.grid(row=row, column=0, sticky="ew", pady=4)
        ttk.Label(panel, text=label).grid(row=row, column=2, sticky="e", padx=(12, 0))
        if picker:
            def choose():
                choice = filedialog.askopenfilename(filetypes=picker)
                if choice:
                    value.set(choice)
            ttk.Button(panel, text="انتخاب", command=choose).grid(row=row, column=1, padx=5)

    add_field(0, "ip", "آی‌پی عمومی VPS")
    add_field(1, "user", "نام کاربری SSH", "root")
    add_field(2, "password", "رمز SSH", password=True)
    add_field(3, "ssh_port", "پورت SSH", "22")
    add_field(4, "http_port", "پورت HTTP تست", "18080")
    add_field(5, "proxy", "پروکسی محلی کانفیگ", "socks5h://127.0.0.1:10808")
    add_field(6, "config", "یا فایل JSON کانفیگ Xray", picker=[("JSON", "*.json")])
    add_field(7, "exe", "مسیر xray.exe", picker=[("Xray", "*.exe")])
    ttk.Label(panel, text="برای مسیر مستقیم حالت VPN/TUN را خاموش کن. برای مسیر دوم، پروکسی محلی یا فایل Xray را بده.",
              wraplength=590, justify="right").grid(row=8, column=0, columnspan=3, sticky="e", pady=(9, 6))
    output = tk.Text(panel, height=10, wrap="word", state="disabled", font=("Segoe UI", 10))
    output.grid(row=11, column=0, columnspan=3, sticky="nsew", pady=(10, 0))
    output.tag_configure("right", justify="right")

    def append(message):
        output.configure(state="normal")
        output.insert("end", message + "\n", "right")
        output.see("end")
        output.configure(state="disabled")

    def worker(options):
        try:
            run_test(options, events)
        except Exception as error:
            events.put(("log", f"خطا — {error}"))
        finally:
            events.put(("done", None))

    def start():
        values = {key: value.get() for key, value in fields.items()}
        try:
            ip = ipaddress.ip_address(values["ip"].strip())
            if "%" in str(ip):
                raise ValueError("از آی‌پی عمومی بدون شناسهٔ رابط استفاده کن.")
            ssh_port, http_port = (int(values[key]) for key in ("ssh_port", "http_port"))
            if not 1 <= ssh_port <= 65535 or not 1024 <= http_port <= 65535 or ssh_port == http_port:
                raise ValueError("پورت HTTP باید بین ۱۰۲۴ و ۶۵۵۳۵ و جدا از پورت SSH باشد.")
            if not values["user"].strip() or not values["password"]:
                raise ValueError("نام کاربری و رمز SSH را وارد کن.")
            config = values["config"].strip()
            proxy = values["proxy"].strip()
            executable = values["exe"].strip()
            if config:
                executable = executable or shutil.which("xray.exe") or shutil.which("xray")
                if not executable or not Path(executable).is_file():
                    raise ValueError("مسیر فایل اجرایی Xray را انتخاب کن.")
            else:
                parsed = urlsplit(proxy)
                if (parsed.scheme not in {"socks5", "socks5h", "http"}
                        or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}
                        or not parsed.port or parsed.username is not None
                        or parsed.path or parsed.query or parsed.fragment):
                    raise ValueError("یک آدرس پروکسی محلی HTTP یا SOCKS5 با پورت وارد کن.")
        except ValueError as error:
            messagebox.showerror("ورودی نامعتبر", str(error))
            return
        output.configure(state="normal")
        output.delete("1.0", "end")
        output.configure(state="disabled")
        start_button.configure(state="disabled")
        threading.Thread(target=worker, args=((ip, values["user"].strip(), values["password"],
                                                ssh_port, http_port, proxy, config, executable),),
                         daemon=True).start()

    def poll():
        try:
            while True:
                kind, value = events.get_nowait()
                if kind == "log":
                    append(value)
                elif kind == "host_key":
                    host, key_type, fingerprint, answer = value
                    answer.put(messagebox.askyesno("تأیید کلید SSH",
                               f"{host}\n{key_type}\n{fingerprint}\n\n"
                               "اثر انگشت را با پنل سرور مقایسه کن. مطابقت دارد؟"))
                else:
                    start_button.configure(state="normal")
        except queue.Empty:
            pass
        root.after(100, poll)

    start_button = ttk.Button(panel, text="شروع تست", command=start)
    start_button.grid(row=9, column=0, columnspan=3, sticky="ew")
    def close():
        if start_button.instate(["disabled"]):
            messagebox.showinfo("تست در حال اجراست", "برای بستن برنامه صبر کن تا تست تمام شود.")
        else:
            root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    root.after(100, poll)
    root.mainloop()


if __name__ == "__main__":
    application()
