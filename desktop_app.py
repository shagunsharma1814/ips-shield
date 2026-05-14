# =============================================================================
# IPS SHIELD — DESKTOP APPLICATION (REAL NSL-KDD VERSION)
# desktop_app.py
# =============================================================================

import tkinter as tk
from tkinter import scrolledtext
import threading
import random
import datetime
import joblib
import numpy as np
import os

# =============================================================================
# LOAD REAL MODEL
# =============================================================================

MODEL_PATH    = "model/ips_model_real.pkl"
SCALER_PATH   = "model/ips_scaler_real.pkl"
FEATURES_PATH = "model/ips_features_real.pkl"

if not os.path.exists(MODEL_PATH):
    print("[ERROR] Real model not found!")
    print("[INFO]  Run: python real_train_model.py first!")
    exit(1)

model    = joblib.load(MODEL_PATH)
scaler   = joblib.load(SCALER_PATH)
FEATURES = joblib.load(FEATURES_PATH)

le_protocol = joblib.load("model/le_protocol.pkl")
le_service  = joblib.load("model/le_service.pkl")
le_flag     = joblib.load("model/le_flag.pkl")

PROTOCOLS = le_protocol.classes_.tolist()
SERVICES  = le_service.classes_.tolist()
FLAGS     = le_flag.classes_.tolist()

# =============================================================================
# COLORS AND FONTS
# =============================================================================

BG     = "#050d14"
PANEL  = "#0a1628"
BORDER = "#0f3460"
ACCENT = "#00d4ff"
DANGER = "#ff3a3a"
SAFE   = "#00ff88"
WARN   = "#ffaa00"
TEXT   = "#c9e0f0"
DIM    = "#4a6fa5"

FONT_TITLE = ("Courier New", 18, "bold")
FONT_HEAD  = ("Courier New", 11, "bold")
FONT_BODY  = ("Courier New", 10)
FONT_STAT  = ("Courier New", 28, "bold")
FONT_BTN   = ("Courier New", 11, "bold")

DEMO_IPS = [
    "192.168.1.10", "10.0.0.55",    "172.16.0.8",
    "203.0.113.5",  "198.51.100.2", "192.168.0.22",
    "45.33.32.156", "104.21.14.87", "185.220.101.3"
]

ATTACK_TYPES = [
    "DoS Attack", "Port Scan",
    "Brute Force", "R2L Attack", "U2R Attack"
]

# =============================================================================
# MAIN APP CLASS
# =============================================================================

class IPSApp:
    def __init__(self, root):
        self.root    = root
        self.running = False
        self.stats   = {"total": 0, "normal": 0, "attack": 0}
        self.blocked = set()
        self.thread  = None

        self.root.title("IPS Shield — Real NSL-KDD Intrusion Prevention")
        self.root.geometry("900x700")
        self.root.configure(bg=BG)
        self.root.resizable(True, True)

        self._build_ui()

    def _build_ui(self):
        self._build_header()
        self._build_stats()
        self._build_threat_bar()
        self._build_log()
        self._build_blocked()
        self._build_controls()

    def _build_header(self):
        frm = tk.Frame(self.root, bg=PANEL, pady=12)
        frm.pack(fill="x")

        tk.Label(frm, text="🛡️  IPS SHIELD",
                 font=FONT_TITLE, bg=PANEL,
                 fg=ACCENT).pack(side="left", padx=20)

        tk.Label(frm, text="NSL-KDD REAL DATASET — LIVE MONITOR",
                 font=("Courier New", 9),
                 bg=PANEL, fg=DIM).pack(side="left")

        self.status_var = tk.StringVar(value="● STOPPED")
        self.status_lbl = tk.Label(
            frm, textvariable=self.status_var,
            font=FONT_HEAD, bg=PANEL, fg=DANGER
        )
        self.status_lbl.pack(side="right", padx=20)

        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

    def _build_stats(self):
        frm = tk.Frame(self.root, bg=BG, pady=16)
        frm.pack(fill="x", padx=20)

        self.total_var  = tk.StringVar(value="0")
        self.normal_var = tk.StringVar(value="0")
        self.attack_var = tk.StringVar(value="0")

        self._stat_box(frm, "TOTAL ANALYZED",
                       self.total_var, ACCENT).pack(
            side="left", expand=True, fill="both", padx=6)

        self._stat_box(frm, "NORMAL TRAFFIC",
                       self.normal_var, SAFE).pack(
            side="left", expand=True, fill="both", padx=6)

        self._stat_box(frm, "ATTACKS DETECTED",
                       self.attack_var, DANGER).pack(
            side="left", expand=True, fill="both", padx=6)

    def _stat_box(self, parent, label, var, color):
        box = tk.Frame(
            parent, bg=PANEL, bd=0,
            highlightthickness=1,
            highlightbackground=BORDER
        )
        tk.Label(box, textvariable=var,
                 font=FONT_STAT, bg=PANEL,
                 fg=color).pack(pady=(14, 2))
        tk.Label(box, text=label,
                 font=("Courier New", 8),
                 bg=PANEL, fg=DIM).pack(pady=(0, 12))
        return box

    def _build_threat_bar(self):
        frm = tk.Frame(self.root, bg=BG, padx=20, pady=4)
        frm.pack(fill="x")

        top = tk.Frame(frm, bg=BG)
        top.pack(fill="x")

        tk.Label(top, text="THREAT LEVEL",
                 font=("Courier New", 9),
                 bg=BG, fg=DIM).pack(side="left")

        self.threat_lbl = tk.Label(
            top, text="LOW",
            font=("Courier New", 9, "bold"),
            bg=BG, fg=SAFE
        )
        self.threat_lbl.pack(side="right")

        bar_bg = tk.Frame(frm, bg=BORDER, height=8)
        bar_bg.pack(fill="x", pady=4)

        self.threat_canvas = tk.Canvas(
            bar_bg, height=8, bg=PANEL,
            highlightthickness=0
        )
        self.threat_canvas.pack(fill="x")

        self.threat_fill = self.threat_canvas.create_rectangle(
            0, 0, 0, 8, fill=SAFE, outline=""
        )

    def _build_log(self):
        frm = tk.Frame(self.root, bg=BG, padx=20)
        frm.pack(fill="both", expand=True)

        hdr = tk.Frame(frm, bg=BG)
        hdr.pack(fill="x", pady=(8, 4))

        tk.Label(hdr, text="📡  LIVE TRAFFIC FEED — NSL-KDD MODEL",
                 font=("Courier New", 9),
                 bg=BG, fg=DIM).pack(side="left")

        tk.Button(
            hdr, text="CLEAR",
            font=("Courier New", 8, "bold"),
            bg=PANEL, fg=DIM, relief="flat",
            bd=0, cursor="hand2",
            command=self._clear_log,
            activebackground=BORDER,
            activeforeground=ACCENT
        ).pack(side="right")

        tk.Frame(frm, bg=BORDER, height=1).pack(fill="x", pady=2)

        self.log_box = scrolledtext.ScrolledText(
            frm, font=FONT_BODY, bg=PANEL, fg=TEXT,
            relief="flat", bd=0, height=14,
            insertbackground=ACCENT,
            selectbackground=BORDER
        )
        self.log_box.pack(fill="both", expand=True, pady=4)
        self.log_box.configure(state="disabled")

        self.log_box.tag_config("normal",  foreground=SAFE)
        self.log_box.tag_config("attack",  foreground=DANGER)
        self.log_box.tag_config("blocked", foreground=WARN)

    def _build_blocked(self):
        frm = tk.Frame(self.root, bg=BG, padx=20, pady=6)
        frm.pack(fill="x")

        tk.Label(frm, text="🔒  BLOCKED IPs",
                 font=("Courier New", 9),
                 bg=BG, fg=DIM).pack(anchor="w")

        tk.Frame(frm, bg=BORDER, height=1).pack(fill="x", pady=3)

        self.blocked_var = tk.StringVar(value="None blocked yet")
        tk.Label(
            frm, textvariable=self.blocked_var,
            font=FONT_BODY, bg=BG, fg=DANGER,
            wraplength=860, justify="left"
        ).pack(anchor="w", pady=4)

    def _build_controls(self):
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")
        frm = tk.Frame(self.root, bg=PANEL, pady=12)
        frm.pack(fill="x")

        self.start_btn = tk.Button(
            frm, text="▶  START MONITORING",
            font=FONT_BTN, bg="#004d2a", fg=SAFE,
            relief="flat", bd=0, padx=30, pady=8,
            cursor="hand2", command=self.start_monitor,
            activebackground="#006b3a",
            activeforeground=SAFE
        )
        self.start_btn.pack(side="left", padx=20)

        self.stop_btn = tk.Button(
            frm, text="■  STOP",
            font=FONT_BTN, bg="#3a0000", fg=DANGER,
            relief="flat", bd=0, padx=30, pady=8,
            cursor="hand2", command=self.stop_monitor,
            activebackground="#5a0000",
            activeforeground=DANGER
        )
        self.stop_btn.pack(side="left", padx=4)

        tk.Label(
            frm,
            text="Real NSL-KDD Model Active — 125,973 Training Samples",
            font=("Courier New", 8),
            bg=PANEL, fg=DIM
        ).pack(side="right", padx=20)

    # ── MONITORING LOGIC ──────────────────────────────────────────────────────

    def start_monitor(self):
        if self.running:
            return
        self.running = True
        self.status_var.set("● ACTIVE")
        self.status_lbl.config(fg=SAFE)
        self.thread = threading.Thread(
            target=self._monitor_loop, daemon=True
        )
        self.thread.start()

    def stop_monitor(self):
        self.running = False
        self.status_var.set("● STOPPED")
        self.status_lbl.config(fg=DANGER)

    def _monitor_loop(self):
        import time
        while self.running:
            self._simulate_packet()
            time.sleep(1.0)

    def _simulate_packet(self):
        is_attack = random.random() < 0.30
        ip        = random.choice(DEMO_IPS)
        ts        = datetime.datetime.now().strftime("%H:%M:%S")

        proto_enc = random.randint(0, len(PROTOCOLS)-1)
        svc_enc   = random.randint(0, len(SERVICES)-1)
        flg_enc   = random.randint(0, len(FLAGS)-1)

        if is_attack:
            features = {
                "duration":               round(random.uniform(0,0.5),3),
                "protocol_type":          proto_enc,
                "service":                svc_enc,
                "flag":                   flg_enc,
                "src_bytes":              random.randint(3000,50000),
                "dst_bytes":              random.randint(0,200),
                "land":                   random.randint(0,1),
                "wrong_fragment":         random.randint(0,5),
                "urgent":                 random.randint(0,3),
                "hot":                    random.randint(5,30),
                "num_failed_logins":      random.randint(1,10),
                "logged_in":              0,
                "num_compromised":        random.randint(1,50),
                "root_shell":             random.randint(0,1),
                "num_root":               random.randint(0,10),
                "num_file_creations":     random.randint(0,5),
                "num_shells":             random.randint(0,2),
                "num_access_files":       random.randint(0,5),
                "is_guest_login":         random.randint(0,1),
                "count":                  random.randint(200,511),
                "srv_count":              random.randint(200,511),
                "serror_rate":            round(random.uniform(0.5,1.0),2),
                "rerror_rate":            round(random.uniform(0.5,1.0),2),
                "same_srv_rate":          round(random.uniform(0.0,0.3),2),
                "diff_srv_rate":          round(random.uniform(0.5,1.0),2),
                "srv_diff_host_rate":     round(random.uniform(0.5,1.0),2),
                "dst_host_count":         random.randint(200,255),
                "dst_host_srv_count":     random.randint(200,255),
                "dst_host_same_srv_rate": round(random.uniform(0.0,0.3),2),
                "dst_host_diff_srv_rate": round(random.uniform(0.5,1.0),2),
            }
        else:
            features = {
                "duration":               round(random.uniform(0.5,10.0),3),
                "protocol_type":          proto_enc,
                "service":                svc_enc,
                "flag":                   flg_enc,
                "src_bytes":              random.randint(100,1000),
                "dst_bytes":              random.randint(200,2000),
                "land":                   0,
                "wrong_fragment":         0,
                "urgent":                 0,
                "hot":                    random.randint(0,3),
                "num_failed_logins":      0,
                "logged_in":              1,
                "num_compromised":        0,
                "root_shell":             0,
                "num_root":               0,
                "num_file_creations":     0,
                "num_shells":             0,
                "num_access_files":       0,
                "is_guest_login":         0,
                "count":                  random.randint(1,50),
                "srv_count":              random.randint(1,50),
                "serror_rate":            round(random.uniform(0.0,0.1),2),
                "rerror_rate":            round(random.uniform(0.0,0.1),2),
                "same_srv_rate":          round(random.uniform(0.7,1.0),2),
                "diff_srv_rate":          round(random.uniform(0.0,0.1),2),
                "srv_diff_host_rate":     round(random.uniform(0.0,0.1),2),
                "dst_host_count":         random.randint(1,50),
                "dst_host_srv_count":     random.randint(1,50),
                "dst_host_same_srv_rate": round(random.uniform(0.7,1.0),2),
                "dst_host_diff_srv_rate": round(random.uniform(0.0,0.1),2),
            }

        values = np.array([[features[f] for f in FEATURES]])
        scaled = scaler.transform(values)
        pred   = model.predict(scaled)[0]
        conf   = model.predict_proba(scaled)[0][pred] * 100

        self.stats["total"] += 1

        if pred == 1:
            self.stats["attack"] += 1
            self.blocked.add(ip)
            attack_type = random.choice(ATTACK_TYPES)
            tag  = "attack"
            icon = f"🚨 ATTACK [{attack_type}]"
        else:
            self.stats["normal"] += 1
            tag  = "normal"
            icon = "✅ NORMAL "

        self.root.after(0, self._update_ui, ts, ip, icon, conf, tag)

    def _update_ui(self, ts, ip, icon, conf, tag):
        self.total_var.set(str(self.stats["total"]))
        self.normal_var.set(str(self.stats["normal"]))
        self.attack_var.set(str(self.stats["attack"]))

        ratio = self.stats["attack"] / max(self.stats["total"], 1)
        pct   = ratio * 100
        self.threat_canvas.update_idletasks()
        w      = self.threat_canvas.winfo_width()
        fill_w = int(w * ratio)

        if pct < 20:
            color = SAFE;   label = "LOW"
        elif pct < 50:
            color = WARN;   label = "MEDIUM"
        else:
            color = DANGER; label = "HIGH"

        self.threat_canvas.coords(
            self.threat_fill, 0, 0, fill_w, 8)
        self.threat_canvas.itemconfig(
            self.threat_fill, fill=color)
        self.threat_lbl.config(text=label, fg=color)

        self.log_box.configure(state="normal")
        line = f"[{ts}]  {icon:<30}  {ip:<18}  {conf:.1f}%\n"
        self.log_box.insert("1.0", line, tag)
        self.log_box.configure(state="disabled")

        if self.blocked:
            self.blocked_var.set(
                "  |  ".join(sorted(self.blocked)))
        else:
            self.blocked_var.set("None blocked yet")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")
        self.stats   = {"total": 0, "normal": 0, "attack": 0}
        self.blocked = set()
        self.total_var.set("0")
        self.normal_var.set("0")
        self.attack_var.set("0")
        self.blocked_var.set("None blocked yet")

# =============================================================================
# RUN APP
# =============================================================================

if __name__ == "__main__":
    root = tk.Tk()
    app  = IPSApp(root)
    root.mainloop()