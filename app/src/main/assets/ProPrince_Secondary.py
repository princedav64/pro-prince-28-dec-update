#!/usr/bin/env python3
"""
Pro Prince — Secondary Screen & Private Mirror Launcher (scrcpy)
Strictly Python 3 standard library (zero pip installs required).
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox
import urllib.error
import urllib.request

DASHBOARD_PORT = 8081
APP_PACKAGE = "com.proprince.proxy"
DEFAULT_SCRCPY_DIR = r"C:\scrcpy"
DEFAULT_START_APP = "org.fossify.home"
CONFIG_PATH = Path(__file__).resolve().parent / "proprince_config.json"

# Bypass Windows System Proxy completely so local LAN/hotspot calls never time out
NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def load_config() -> dict:
    defaults = {
        "last_ip": "",
        "last_port": "",
        "scrcpy_dir": DEFAULT_SCRCPY_DIR,
        "start_app": DEFAULT_START_APP,
        "move_to_phone_on_close": False,
    }
    try:
        if CONFIG_PATH.is_file():
            raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for key in defaults:
                    if key in raw:
                        defaults[key] = raw[key]
    except Exception:
        pass
    return defaults


def save_config(cfg: dict) -> None:
    safe_cfg = {
        "last_ip": str(cfg.get("last_ip", "")).strip(),
        "last_port": str(cfg.get("last_port", "")).strip(),
        "scrcpy_dir": str(cfg.get("scrcpy_dir", DEFAULT_SCRCPY_DIR)).strip() or DEFAULT_SCRCPY_DIR,
        "start_app": str(cfg.get("start_app", DEFAULT_START_APP)).strip(),
        "move_to_phone_on_close": bool(cfg.get("move_to_phone_on_close", False)),
    }
    try:
        CONFIG_PATH.write_text(json.dumps(safe_cfg, indent=2), encoding="utf-8")
    except Exception:
        pass


class ProPrinceSecondaryApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Pro Prince • Secondary Screen Launcher")
        self.root.geometry("780x700")
        self.root.minsize(680, 580)
        self.root.configure(bg="#0B1120")

        cfg = load_config()
        self.ip_var = tk.StringVar(value=cfg["last_ip"])
        self.port_var = tk.StringVar(value=cfg["last_port"])
        self.pin_var = tk.StringVar(value="")
        self.scrcpy_dir_var = tk.StringVar(value=cfg["scrcpy_dir"])
        self.start_app_var = tk.StringVar(value=cfg["start_app"])
        self.move_on_close_var = tk.BooleanVar(value=bool(cfg["move_to_phone_on_close"]))

        self.pair_endpoint_var = tk.StringVar(value="")
        self.pair_code_var = tk.StringVar(value="")

        self._detect_lock = threading.Lock()
        self._build_ui()

        # Run Auto-Detect automatically on startup
        self.root.after(250, self._start_auto_detect)

    def _build_ui(self) -> None:
        bg = "#0B1120"
        card_bg = "#151F32"
        border = "#25334D"
        fg = "#F8FAFC"
        muted = "#94A3B8"
        cyan = "#38BDF8"
        green = "#22C55E"
        amber = "#F59E0B"
        red = "#F87171"

        outer = tk.Frame(self.root, bg=bg, padx=18, pady=14)
        outer.pack(fill="both", expand=True)

        # Header row
        hdr = tk.Frame(outer, bg=bg)
        hdr.pack(fill="x", pady=(0, 10))
        hdr_left = tk.Frame(hdr, bg=bg)
        hdr_left.pack(side="left", fill="x", expand=True)
        tk.Label(
            hdr_left,
            text="Pro Prince • Secondary Screen & Private Mirror",
            font=("Segoe UI", 15, "bold"),
            fg=fg,
            bg=bg,
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            hdr_left,
            text="Auto-detects Phone IP & Wireless ADB • Direct LAN (bypasses Windows System Proxy)",
            font=("Segoe UI", 9),
            fg=muted,
            bg=bg,
            anchor="w",
        ).pack(fill="x", pady=(2, 0))

        hdr_btns = tk.Frame(hdr, bg=bg)
        hdr_btns.pack(side="right")
        tk.Button(
            hdr_btns,
            text="Auto-Detect",
            command=self._start_auto_detect,
            bg=cyan,
            fg="#0B1120",
            activebackground="#7DD3FC",
            activeforeground="#0B1120",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="left", padx=(0, 6))
        tk.Button(
            hdr_btns,
            text="Disconnect ADB",
            command=self._disconnect_adb,
            bg="#2A1620",
            fg=red,
            activebackground="#3F1D2C",
            activeforeground=red,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=6,
            cursor="hand2",
        ).pack(side="left")

        # Card 1: Connection, PIN & scrcpy Path
        card1 = tk.Frame(
            outer,
            bg=card_bg,
            highlightbackground=border,
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        card1.pack(fill="x", pady=(0, 10))

        row1 = tk.Frame(card1, bg=card_bg)
        row1.pack(fill="x", pady=(0, 8))

        ip_col = tk.Frame(row1, bg=card_bg)
        ip_col.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(ip_col, text="Phone IP (Auto-Detected)", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            ip_col,
            textvariable=self.ip_var,
            font=("Consolas", 11),
            bg="#0B1120",
            fg=fg,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        port_col = tk.Frame(row1, bg=card_bg)
        port_col.pack(side="left", padx=(0, 8))
        tk.Label(port_col, text="ADB Port (mDNS / 5555)", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            port_col,
            textvariable=self.port_var,
            width=16,
            font=("Consolas", 11),
            bg="#0B1120",
            fg=fg,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        pin_col = tk.Frame(row1, bg=card_bg)
        pin_col.pack(side="left")
        tk.Label(pin_col, text="4-Digit PIN (Never Saved)", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            pin_col,
            textvariable=self.pin_var,
            show="*",
            width=14,
            font=("Consolas", 11, "bold"),
            bg="#0B1120",
            fg=cyan,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        row2 = tk.Frame(card1, bg=card_bg)
        row2.pack(fill="x")

        scrcpy_col = tk.Frame(row2, bg=card_bg)
        scrcpy_col.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(scrcpy_col, text="scrcpy Folder Path", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        scrcpy_inner = tk.Frame(scrcpy_col, bg=card_bg)
        scrcpy_inner.pack(fill="x", pady=(2, 0))
        tk.Entry(
            scrcpy_inner,
            textvariable=self.scrcpy_dir_var,
            font=("Consolas", 10),
            bg="#0B1120",
            fg=fg,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
        tk.Button(
            scrcpy_inner,
            text="Browse...",
            command=self._browse_scrcpy,
            bg="#1E293B",
            fg=fg,
            activebackground="#26354D",
            activeforeground=fg,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(side="left")

        app_col = tk.Frame(row2, bg=card_bg)
        app_col.pack(side="left", fill="x", expand=True)
        tk.Label(app_col, text="Mode 1 Start App Package", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            app_col,
            textvariable=self.start_app_var,
            font=("Consolas", 10),
            bg="#0B1120",
            fg=fg,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        # Card 2: Launch Modes
        card2 = tk.Frame(
            outer,
            bg=card_bg,
            highlightbackground=border,
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        card2.pack(fill="x", pady=(0, 10))

        m_head = tk.Frame(card2, bg=card_bg)
        m_head.pack(fill="x", pady=(0, 6))
        tk.Label(m_head, text="LAUNCH MODES (VERIFIES PIN FIRST)", font=("Segoe UI", 9, "bold"), fg=muted, bg=card_bg, anchor="w").pack(side="left")
        tk.Checkbutton(
            m_head,
            text="Move app to phone on close (--no-vd-destroy-content)",
            variable=self.move_on_close_var,
            command=self._persist_settings,
            bg=card_bg,
            fg=muted,
            activebackground=card_bg,
            activeforeground=fg,
            selectcolor="#0B1120",
            font=("Segoe UI", 8),
        ).pack(side="right")

        btn_row = tk.Frame(card2, bg=card_bg)
        btn_row.pack(fill="x")

        tk.Button(
            btn_row,
            text="1. True Secondary Screen\n(Independent Virtual Display)",
            command=lambda: self._start_mode("secondary"),
            bg=cyan,
            fg="#0B1120",
            activebackground="#7DD3FC",
            activeforeground="#0B1120",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            pady=9,
            cursor="hand2",
        ).pack(side="left", fill="x", expand=True, padx=(0, 8))

        tk.Button(
            btn_row,
            text="2. Screen-Off Mirror\n(Privacy Mode — Display Black)",
            command=lambda: self._start_mode("privacy"),
            bg="#1E293B",
            fg=fg,
            activebackground="#26354D",
            activeforeground=fg,
            relief="flat",
            font=("Segoe UI", 10, "bold"),
            pady=9,
            cursor="hand2",
        ).pack(side="left", fill="x", expand=True)

        # Card 3: 1-Time Wireless Pairing (No USB - Wi-Fi Only) + USB Fallback
        card3 = tk.Frame(
            outer,
            bg=card_bg,
            highlightbackground=border,
            highlightthickness=1,
            padx=14,
            pady=10,
        )
        card3.pack(fill="x", pady=(0, 10))

        tk.Label(
            card3,
            text="1-TIME WIRELESS PAIRING (NO USB — WI-FI ONLY, SURVIVES REBOOT)",
            font=("Segoe UI", 9, "bold"),
            fg=muted,
            bg=card_bg,
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        pair_row = tk.Frame(card3, bg=card_bg)
        pair_row.pack(fill="x", pady=(0, 8))

        p_ep = tk.Frame(pair_row, bg=card_bg)
        p_ep.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(p_ep, text="Pairing IP:Port (from Wireless Debugging)", font=("Segoe UI", 8), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            p_ep,
            textvariable=self.pair_endpoint_var,
            font=("Consolas", 10),
            bg="#0B1120",
            fg=fg,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        p_code = tk.Frame(pair_row, bg=card_bg)
        p_code.pack(side="left", padx=(0, 8))
        tk.Label(p_code, text="6-Digit Code", font=("Segoe UI", 8), fg=muted, bg=card_bg, anchor="w").pack(fill="x")
        tk.Entry(
            p_code,
            textvariable=self.pair_code_var,
            width=12,
            font=("Consolas", 10, "bold"),
            bg="#0B1120",
            fg=amber,
            insertbackground=fg,
            relief="flat",
            highlightbackground=border,
            highlightthickness=1,
        ).pack(fill="x", ipady=4, pady=(2, 0))

        p_btn_wrap = tk.Frame(pair_row, bg=card_bg)
        p_btn_wrap.pack(side="left", anchor="s")
        tk.Button(
            p_btn_wrap,
            text="Pair Now",
            command=self._pair_wireless,
            bg="#1E3A5F",
            fg=cyan,
            activebackground="#264C7D",
            activeforeground=cyan,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=6,
            cursor="hand2",
        ).pack(pady=(14, 0))

        tk.Button(
            card3,
            text="Hotspot Fallback: Setup Port 5555 (USB Connected)",
            command=self._setup_usb_fallback,
            bg="#0F291E",
            fg=green,
            activebackground="#143D2C",
            activeforeground=green,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            pady=7,
            cursor="hand2",
        ).pack(fill="x")

        # Card 4: Scrollable Status Log
        tk.Label(outer, text="STATUS LOG", font=("Segoe UI", 9, "bold"), fg=muted, bg=bg, anchor="w").pack(fill="x", pady=(0, 4))
        log_frame = tk.Frame(outer, bg="#060A13", highlightbackground=border, highlightthickness=1)
        log_frame.pack(fill="both", expand=True)

        scrollbar = tk.Scrollbar(log_frame)
        scrollbar.pack(side="right", fill="y")

        self.log_box = tk.Text(
            log_frame,
            height=9,
            bg="#060A13",
            fg="#CBD5E1",
            font=("Consolas", 9),
            relief="flat",
            state="disabled",
            wrap="word",
            yscrollcommand=scrollbar.set,
        )
        self.log_box.pack(side="left", fill="both", expand=True, padx=6, pady=6)
        scrollbar.config(command=self.log_box.yview)

        self._log("Ready. Running Auto-Detect for Pro Prince phone IP & Wireless ADB...")

    def _persist_settings(self) -> None:
        save_config({
            "last_ip": self.ip_var.get().strip(),
            "last_port": self.port_var.get().strip(),
            "scrcpy_dir": self.scrcpy_dir_var.get().strip(),
            "start_app": self.start_app_var.get().strip(),
            "move_to_phone_on_close": self.move_on_close_var.get(),
        })

    def _browse_scrcpy(self) -> None:
        chosen = filedialog.askdirectory(title="Select scrcpy Folder")
        if chosen:
            self.scrcpy_dir_var.set(chosen)
            self._persist_settings()

    def _log(self, msg: str) -> None:
        def append() -> None:
            self.log_box.configure(state="normal")
            self.log_box.insert("end", msg + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        self.root.after(0, append)

    def _resolve_tool(self, exe_name: str) -> str:
        folder = self.scrcpy_dir_var.get().strip()
        if folder:
            for name in (exe_name + ".exe", exe_name):
                candidate = os.path.join(folder, name)
                if os.path.isfile(candidate):
                    return candidate
        return exe_name

    def _run_cmd(self, args: list, timeout: int = 12) -> tuple:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=creationflags,
            )
            return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
        except FileNotFoundError:
            return -1, "", f"Executable not found: {args[0]}"
        except subprocess.TimeoutExpired:
            return -2, "", f"Command timed out: {' '.join(args)}"
        except Exception as exc:
            return -1, "", str(exc)

    def _probe_proprince(self, ip: str, timeout: float = 0.7) -> bool:
        ping_url = f"http://{ip}:{DASHBOARD_PORT}/api/ping"
        try:
            req = urllib.request.Request(ping_url, method="GET")
            with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if isinstance(data, dict) and data.get("app") == "ProPrince":
                        return True
        except Exception:
            pass

        # Fallback check on root page (older versions without /api/ping)
        root_url = f"http://{ip}:{DASHBOARD_PORT}/"
        try:
            req = urllib.request.Request(root_url, method="GET")
            with NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
                body = resp.read(2048).decode("utf-8", errors="replace")
                if "Pro Prince" in body:
                    return True
        except Exception:
            pass
        return False

    def _collect_candidate_ips(self) -> list:
        ordered = []
        seen = set()

        def add_ip(candidate: str) -> None:
            candidate = candidate.strip()
            if not candidate or candidate in seen:
                return
            try:
                obj = ipaddress.IPv4Address(candidate)
                if obj.is_loopback or obj.is_multicast or obj.is_link_local or obj.is_unspecified:
                    return
                if candidate.endswith(".0") or candidate.endswith(".255"):
                    return
                seen.add(candidate)
                ordered.append(candidate)
            except Exception:
                pass

        # 1. Previously used IP first
        last_ip = self.ip_var.get().strip()
        if last_ip:
            add_ip(last_ip)

        # 2. Default gateways & local IPs from ipconfig / route
        local_ips = []
        rc, out, _ = self._run_cmd(["ipconfig"], timeout=5)
        if rc == 0 and out:
            for m in re.finditer(r"Default Gateway[^\r\n:]*:\s*(\d+\.\d+\.\d+\.\d+)", out):
                add_ip(m.group(1))
            for m in re.finditer(r"IPv4 Address[^\r\n:]*:\s*(\d+\.\d+\.\d+\.\d+)", out):
                local_ips.append(m.group(1))

        # Socket fallback for local IP on non-Windows or restricted env
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ips.append(s.getsockname()[0])
            s.close()
        except Exception:
            pass

        # 3. ARP table neighbors
        rc, arp_out, _ = self._run_cmd(["arp", "-a"], timeout=5)
        if rc == 0 and arp_out:
            for m in re.finditer(r"\b(\d+\.\d+\.\d+\.\d+)\b", arp_out):
                add_ip(m.group(1))

        # 4. Local /24 subnet sweep (prioritizing .1 gateway first)
        for lip in local_ips:
            try:
                net = ipaddress.IPv4Network(f"{lip}/24", strict=False)
                add_ip(str(net.network_address + 1))
                for host in net.hosts():
                    hs = str(host)
                    if hs != lip:
                        add_ip(hs)
            except Exception:
                pass

        return ordered

    def _start_auto_detect(self) -> None:
        threading.Thread(target=self._auto_detect_worker, daemon=True).start()

    def _auto_detect_worker(self) -> None:
        if not self._detect_lock.acquire(blocking=False):
            return
        try:
            adb_bin = self._resolve_tool("adb")
            self._log("--- Auto-Detect started ---")

            # Step 1: adb start-server + adb mdns services
            self._run_cmd([adb_bin, "start-server"], timeout=8)
            rc_mdns, out_mdns, _ = self._run_cmd([adb_bin, "mdns", "services"], timeout=6)
            found_connect = None
            found_pairing = None
            if rc_mdns == 0 and out_mdns:
                for line in out_mdns.splitlines():
                    m_ep = re.search(r"(\d+\.\d+\.\d+\.\d+):(\d+)", line)
                    if not m_ep:
                        continue
                    ep_ip, ep_port = m_ep.group(1), m_ep.group(2)
                    if "_adb-tls-connect._tcp" in line and found_connect is None:
                        found_connect = (ep_ip, ep_port)
                    elif "_adb-tls-pairing._tcp" in line and found_pairing is None:
                        found_pairing = (ep_ip, ep_port)

            if found_connect:
                self.root.after(0, lambda: self.ip_var.set(found_connect[0]))
                self.root.after(0, lambda: self.port_var.set(found_connect[1]))
                self._log(f"[mDNS] Found Wireless Debugging connect: {found_connect[0]}:{found_connect[1]}")

            if found_pairing:
                pair_str = f"{found_pairing[0]}:{found_pairing[1]}"
                self.root.after(0, lambda: self.pair_endpoint_var.set(pair_str))
                self._log(f"[mDNS] Found Wireless Pairing endpoint: {pair_str}")

            # Step 2: Check adb devices for already-connected TCP ADB device
            rc_dev, out_dev, _ = self._run_cmd([adb_bin, "devices"], timeout=6)
            if rc_dev == 0 and out_dev:
                for line in out_dev.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == "device":
                        m_tcp = re.match(r"^(\d+\.\d+\.\d+\.\d+):(\d+)$", parts[0])
                        if m_tcp:
                            self._log(f"[ADB] Already connected TCP device: {parts[0]}")
                            if not found_connect:
                                found_connect = (m_tcp.group(1), m_tcp.group(2))
                                self.root.after(0, lambda ip=m_tcp.group(1): self.ip_var.set(ip))
                                self.root.after(0, lambda pt=m_tcp.group(2): self.port_var.set(pt))
                            break

            # Step 3: Parallel LAN/gateway/ARP scan for Port 8081 /api/ping
            detected_http_ip = None
            if found_connect and self._probe_proprince(found_connect[0], timeout=0.9):
                detected_http_ip = found_connect[0]
            else:
                candidates = self._collect_candidate_ips()
                if candidates:
                    self._log(f"[SCAN] Probing {len(candidates)} local IP(s) for Pro Prince Port {DASHBOARD_PORT}...")
                    with ThreadPoolExecutor(max_workers=64) as pool:
                        futures = {pool.submit(self._probe_proprince, ip, 0.65): ip for ip in candidates}
                        for fut in as_completed(futures):
                            ip = futures[fut]
                            try:
                                if fut.result():
                                    detected_http_ip = ip
                                    break
                            except Exception:
                                pass

            if detected_http_ip:
                self._log(f"[OK] Found Pro Prince Web Server at http://{detected_http_ip}:{DASHBOARD_PORT}")
                self.root.after(0, lambda ip=detected_http_ip: self.ip_var.set(ip))
                if not found_connect and not self.port_var.get().strip():
                    self.root.after(0, lambda: self.port_var.set("5555"))
            else:
                self._log(f"[INFO] Pro Prince Port {DASHBOARD_PORT} not found on LAN yet. Start Web Server (8081) on phone & click Auto-Detect.")

            self.root.after(100, self._persist_settings)
        finally:
            self._detect_lock.release()

    def _verify_pin(self, ip: str, pin: str) -> bool:
        url = f"http://{ip}:{DASHBOARD_PORT}/api/verify-pin"
        payload = json.dumps({"pin": pin}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with NO_PROXY_OPENER.open(req, timeout=6) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw)
                return bool(data.get("ok"))
        except urllib.error.URLError as exc:
            self._log(f"[ERROR] Could not reach {url}: {exc}")
            return False
        except Exception as exc:
            self._log(f"[ERROR] PIN verification failed: {exc}")
            return False

    def _get_adb_device_state(self, adb_bin: str, serial: str) -> str:
        rc, out, _ = self._run_cmd([adb_bin, "devices"], timeout=6)
        if rc != 0:
            return "error"
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == serial:
                return parts[1]
        return "missing"

    def _pair_wireless(self) -> None:
        endpoint = self.pair_endpoint_var.get().strip()
        code = self.pair_code_var.get().strip()
        if not endpoint or ":" not in endpoint:
            messagebox.showerror("Missing Pairing IP:Port", "Enter Pairing IP:Port from Android Wireless Debugging (or click Auto-Detect).")
            return
        if not code or not code.isdigit():
            messagebox.showerror("Missing Pairing Code", "Enter the 6-digit Wi-Fi pairing code shown on your phone.")
            return
        threading.Thread(target=self._pair_worker, args=(endpoint, code), daemon=True).start()

    def _pair_worker(self, endpoint: str, code: str) -> None:
        adb_bin = self._resolve_tool("adb")
        self._log(f"Pairing wireless ADB with {endpoint} ...")
        rc, out, err = self._run_cmd([adb_bin, "pair", endpoint, code], timeout=20)
        if out:
            self._log(out)
        if err:
            self._log(err)
        if rc == 0 and "successfully paired" in (out + " " + err).lower():
            self._log("[SUCCESS] Wireless ADB paired! Re-running Auto-Detect to pick up your connect port...")
            self.root.after(0, lambda: self.pair_code_var.set(""))
            self._start_auto_detect()
        else:
            self._log("[ERROR] Pairing failed. Check that the Pairing dialog is still open on your phone and the IP:Port/code match.")

    def _setup_usb_fallback(self) -> None:
        threading.Thread(target=self._usb_fallback_worker, daemon=True).start()

    def _usb_fallback_worker(self) -> None:
        adb_bin = self._resolve_tool("adb")
        self._log("Running USB Hotspot Fallback: adb tcpip 5555 ...")
        rc1, out1, err1 = self._run_cmd([adb_bin, "tcpip", "5555"], timeout=12)
        if out1:
            self._log(out1)
        if err1:
            self._log(err1)

        self._log(f"Granting WRITE_SECURE_SETTINGS to {APP_PACKAGE} ...")
        rc2, out2, err2 = self._run_cmd(
            [adb_bin, "shell", "pm", "grant", APP_PACKAGE, "android.permission.WRITE_SECURE_SETTINGS"],
            timeout=12,
        )
        if out2:
            self._log(out2)
        if err2:
            self._log(err2)

        if rc1 == 0 and rc2 == 0:
            self.root.after(0, lambda: self.port_var.set("5555"))
            self._log("[SUCCESS] Port 5555 enabled & 1-click Developer Options permission granted!")
            self._log("[REMINDER] Unplug the USB cable now before clicking Launch.")
        else:
            self._log("[NOTICE] Ensure USB Debugging is ON, phone is connected via USB, and 'Allow USB Debugging' is accepted.")

    def _disconnect_adb(self) -> None:
        threading.Thread(target=self._disconnect_worker, daemon=True).start()

    def _disconnect_worker(self) -> None:
        adb_bin = self._resolve_tool("adb")
        rc, out, err = self._run_cmd([adb_bin, "disconnect"], timeout=8)
        if out:
            self._log(out)
        if err:
            self._log(err)
        if rc == 0:
            self._log("[OK] Disconnected all wireless ADB sessions.")

    def _start_mode(self, mode: str) -> None:
        ip = self.ip_var.get().strip()
        port = self.port_var.get().strip()
        pin = self.pin_var.get().strip()
        start_app = self.start_app_var.get().strip()
        move_on_close = self.move_on_close_var.get()

        if not ip:
            messagebox.showerror("Missing Phone IP", "Click Auto-Detect or enter your phone's local IP address.")
            return
        if not port or not port.isdigit():
            messagebox.showerror("Missing ADB Port", "Enter the Wireless ADB port (auto-detected via mDNS, or 5555 for hotspot fallback).")
            return
        if len(pin) != 4 or not pin.isdigit():
            messagebox.showerror("Invalid PIN", "Please enter your 4-digit Pro Prince PIN.")
            return

        self._persist_settings()
        threading.Thread(
            target=self._launch_worker,
            args=(mode, ip, port, pin, start_app, move_on_close),
            daemon=True,
        ).start()

    def _launch_worker(
        self,
        mode: str,
        ip: str,
        port: str,
        pin: str,
        start_app: str,
        move_on_close: bool,
    ) -> None:
        self._log(f"Verifying PIN with http://{ip}:{DASHBOARD_PORT}/api/verify-pin ...")
        if not self._verify_pin(ip, pin):
            self._log("[DENIED] Incorrect PIN or Pro Prince Port 8081 Web Server is not running.")
            self.root.after(
                0,
                lambda: messagebox.showerror(
                    "PIN Verification Failed",
                    "Incorrect PIN or unable to reach Pro Prince on Port 8081.\nMake sure Web Server (Port 8081) is ON in Pro Prince.",
                ),
            )
            return

        self._log("[OK] PIN verified.")
        adb_bin = self._resolve_tool("adb")
        scrcpy_bin = self._resolve_tool("scrcpy")
        serial = f"{ip}:{port}"

        self._log(f"Connecting wireless ADB to {serial} ...")
        rc_conn, out_conn, err_conn = self._run_cmd([adb_bin, "connect", serial], timeout=12)
        if out_conn:
            self._log(out_conn)
        if err_conn:
            self._log(err_conn)

        state = self._get_adb_device_state(adb_bin, serial)
        if state != "device":
            self._log(f"[ERROR] ADB target {serial} is '{state}' (not ready). Check Wireless Debugging port or re-run Auto-Detect.")
            self.root.after(
                0,
                lambda: messagebox.showerror(
                    "ADB Device Not Ready",
                    f"Target {serial} is '{state}'.\n\nOn Wi-Fi: Turn on Wireless Debugging and click Auto-Detect.\nOn Hotspot: Connect USB once and click 'Hotspot Fallback: Setup Port 5555'.",
                ),
            )
            return

        # Quietly grant WRITE_SECURE_SETTINGS once connected
        rc_grant, out_grant, err_grant = self._run_cmd(
            [adb_bin, "-s", serial, "shell", "pm", "grant", APP_PACKAGE, "android.permission.WRITE_SECURE_SETTINGS"],
            timeout=8,
        )
        if rc_grant == 0:
            self._log("[ADB] WRITE_SECURE_SETTINGS verified (1-Click Dev Options toggle ready).")
        else:
            grant_msg = (err_grant or out_grant).strip()
            if grant_msg:
                self._log(f"[ADB] Note (WRITE_SECURE_SETTINGS): {grant_msg}")

        if mode == "secondary":
            if start_app:
                rc_pkg, out_pkg, _ = self._run_cmd(
                    [adb_bin, "-s", serial, "shell", "pm", "path", start_app],
                    timeout=8,
                )
                if rc_pkg != 0 or not out_pkg.strip():
                    self._log(f"[WARN] Start app '{start_app}' is not installed on phone.")
                    self.root.after(
                        0,
                        lambda: messagebox.showwarning(
                            "Launcher App Not Installed",
                            f"Package '{start_app}' was not found on your phone.\n\n"
                            "Install 'Fossify Launcher' from Google Play Store (you do NOT need to set it as your phone's default launcher), "
                            "or enter another installed package name in 'Mode 1 Start App Package'.",
                        ),
                    )
                    return

            cmd = [
                scrcpy_bin,
                "-s",
                serial,
                "--new-display=1080x1920/320",
                "--no-vd-system-decorations",
                "--display-ime-policy=local",
            ]
            if start_app:
                cmd.append(f"--start-app={start_app}")
            if move_on_close:
                cmd.append("--no-vd-destroy-content")
            cmd.extend([
                "--video-bit-rate=8M",
                "--max-fps=60",
                "--window-title=Pro Prince Secondary Screen",
            ])
            self._log("Launching Mode 1: True Secondary Screen (1080x1920/320)...")
        else:
            cmd = [
                scrcpy_bin,
                "-s",
                serial,
                "--turn-screen-off",
                "--stay-awake",
                "--video-bit-rate=8M",
                "--max-fps=60",
                "--window-title=Pro Prince Private Mirror",
            ]
            self._log("Launching Mode 2: Screen-Off Mirror (Privacy Mode)...")

        try:
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                creationflags=creationflags,
            )
            if mode == "secondary":
                self._log("[TIPS] Right-click / Alt+B = Back | Middle-click / Alt+H = Home | Alt+S = Recents | Alt+O = Phone screen off")
            else:
                self._log("[NOTE] If lockscreen is black (FLAG_SECURE), swipe up & blind-type PIN + Enter; press Alt+O to turn screen off again.")

            # Monitor briefly for immediate scrcpy crash
            threading.Thread(target=self._watch_scrcpy_startup, args=(proc,), daemon=True).start()
        except FileNotFoundError:
            self._log(f"[ERROR] scrcpy not found at: {scrcpy_bin}")
            self.root.after(
                0,
                lambda: messagebox.showerror(
                    "scrcpy Not Found",
                    f"Could not find scrcpy at:\n{scrcpy_bin}\n\nClick 'Browse...' to select your scrcpy folder.",
                ),
            )
        except Exception as exc:
            self._log(f"[ERROR] Failed to launch scrcpy: {exc}")

    def _watch_scrcpy_startup(self, proc: subprocess.Popen) -> None:
        time.sleep(2.0)
        code = proc.poll()
        if code is not None and code != 0:
            out, err = proc.communicate()
            details = (err or out or "").strip()
            self._log(f"[SCRCPY ERROR] Exited immediately (code {code}):")
            if details:
                self._log(details)


def main() -> None:
    root = tk.Tk()
    ProPrinceSecondaryApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
