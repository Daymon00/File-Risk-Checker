import os
import hashlib
from datetime import datetime
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import requests

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    BaseTk = TkinterDnD.Tk
    DND_AVAILABLE = True
except Exception:
    BaseTk = tk.Tk
    DND_FILES = None
    DND_AVAILABLE = False


VT_API_KEY = ""  # <------- add your VirusTotal API key here from virustotal.com/gui/my-apikey

RISKY_EXTS = {
    ".exe", ".bat", ".cmd", ".js", ".vbs",
    ".scr", ".ps1", ".docm", ".xlsm"
}


def sha256_file(path: str) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def basic_risk_check(path: str) -> dict:
    ext = os.path.splitext(path)[1].lower()
    size = os.path.getsize(path)
    hash_hex = sha256_file(path)

    reasons = []

    if ext in RISKY_EXTS:
        reasons.append(f"Extension {ext} is commonly associated with executable or script files.")

    if size == 0:
        reasons.append("File is empty (0 bytes).")

    base_name = os.path.basename(path)
    parts = base_name.split(".")
    if len(parts) >= 3:
        last_ext = "." + parts[-1].lower()
        if last_ext in RISKY_EXTS:
            reasons.append(
                f"File name has multiple extensions ({'.'.join(parts[1:])}), "
                "which can be used to hide the true file type."
            )

    if not reasons:
        verdict = "No obvious red flags, but this does not guarantee the file is safe."
        level = "LOW"
    else:
        verdict = "Potentially risky based on filename/extension. Review carefully before opening."
        level = "MEDIUM"

    return {
        "path": path,
        "name": base_name,
        "hash": hash_hex,
        "size": size,
        "ext": ext or "(none)",
        "verdict": verdict,
        "level": level,
        "reasons": reasons,
    }


def vt_lookup_hash(sha256_hash: str) -> dict:
    if not VT_API_KEY:
        return {"found": False, "error": "No VirusTotal API key configured."}

    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=15,
        )
    except Exception as e:
        return {"found": False, "error": f"Request error: {e}"}

    if response.status_code == 200:
        stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "found": True,
            "malicious":  stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless":   stats.get("harmless", 0),
            "link": f"https://www.virustotal.com/gui/file/{sha256_hash}",
        }
    elif response.status_code == 404:
        return {"found": False}
    else:
        return {"found": False, "error": f"Unexpected status {response.status_code}"}


class FileRiskApp(BaseTk):
    def __init__(self):
        super().__init__()
        self.title("File Risk Checker")
        self.geometry("800x600")
        self.minsize(750, 500)
        self.configure(bg="#1e1e1e")
        self.option_add("*HighlightThickness", 0)
        self.option_add("*HighlightBackground", "#1e1e1e")
        self.setup_styles()
        self.create_widgets()

    def setup_styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#1e1e1e")
        style.configure("TLabelframe", background="#1e1e1e", foreground="#ffffff")
        style.configure("TLabelframe.Label", background="#1e1e1e", foreground="#ffffff")
        style.configure("TLabel", background="#1e1e1e", foreground="#ffffff")
        style.configure("Header.TLabel", font=("Segoe UI", 16, "bold"))
        style.configure("ResultLabel.TLabel", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=5)
        style.map("TLabel",
            background=[("selected", "#1e1e1e"), ("active", "#1e1e1e")],
            foreground=[("selected", "#ffffff"), ("active", "#ffffff")],
        )
        style.map("TLabelframe.Label",
            background=[("selected", "#1e1e1e"), ("active", "#1e1e1e")],
            foreground=[("selected", "#ffffff"), ("active", "#ffffff")],
        )

    def create_widgets(self):
        top_frame = ttk.Frame(self)
        top_frame.pack(fill="x", padx=12, pady=(12, 6))

        ttk.Label(top_frame, text="File Risk Checker", style="Header.TLabel").pack(side="left")

        ttk.Button(top_frame, text="Browse…", command=self.browse_file).pack(side="right", padx=5)

        dnd_status = ttk.Label(
            top_frame,
            text="Drag & drop enabled." if DND_AVAILABLE else "Install 'tkinterdnd2' for drag & drop.",
            style="ResultLabel.TLabel",
        )
        dnd_status.pack(side="right", padx=10)

        drop_frame = ttk.Frame(self)
        drop_frame.pack(fill="x", padx=12, pady=(0, 10))

        self.drop_label = tk.Label(
            drop_frame,
            text="Drag & drop a file here\nor click \"Browse…\"",
            bg="#252526", fg="#d4d4d4",
            relief="ridge", borderwidth=2, height=5,
            font=("Segoe UI", 11), anchor="center",
            highlightthickness=0,
        )
        self.drop_label.pack(fill="x")

        if DND_AVAILABLE:
            self.drop_label.drop_target_register(DND_FILES)
            self.drop_label.dnd_bind("<<Drop>>", self.on_file_drop)

        result_frame = ttk.LabelFrame(self, text="Current File Analysis")
        result_frame.pack(fill="x", padx=12, pady=(0, 10))

        self.result_name    = ttk.Label(result_frame, text="File: -",       style="ResultLabel.TLabel")
        self.result_size    = ttk.Label(result_frame, text="Size: -",       style="ResultLabel.TLabel")
        self.result_ext     = ttk.Label(result_frame, text="Extension: -",  style="ResultLabel.TLabel")
        self.result_hash    = ttk.Label(result_frame, text="SHA-256: -",    style="ResultLabel.TLabel", wraplength=760, justify="left")
        self.result_verdict = ttk.Label(result_frame, text="Verdict: -",    style="ResultLabel.TLabel", wraplength=760, justify="left")
        self.result_reasons = ttk.Label(result_frame, text="Reasons:\n-",   style="ResultLabel.TLabel", wraplength=760, justify="left")
        self.result_vt      = ttk.Label(result_frame, text="VirusTotal: -", style="ResultLabel.TLabel", wraplength=760, justify="left")

        for lbl in (self.result_name, self.result_size, self.result_ext, self.result_hash,
                    self.result_verdict, self.result_reasons, self.result_vt):
            lbl.pack(anchor="w", padx=8, pady=(4, 0))
        self.result_vt.pack(pady=(0, 6))

        log_frame = ttk.LabelFrame(self, text="Scan Log")
        log_frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        self.log_text = tk.Text(
            log_frame,
            height=10, bg="#252526", fg="#d4d4d4",
            insertbackground="#ffffff", wrap="word",
            font=("Consolas", 9), borderwidth=0,
            highlightthickness=0,
            selectbackground="#3a3a3a", selectforeground="#ffffff",
        )
        self.log_text.pack(side="left", fill="both", expand=True)

        log_scroll = ttk.Scrollbar(log_frame, command=self.log_text.yview)
        log_scroll.pack(side="right", fill="y")
        self.log_text.configure(yscrollcommand=log_scroll.set)

        self.write_log("Ready.\n")

    def browse_file(self):
        path = filedialog.askopenfilename(title="Select a file to analyze")
        if path:
            self.analyze_path(path)

    def on_file_drop(self, event):
        data = event.data
        if data.startswith("{") and data.endswith("}"):
            data = data[1:-1]
        first_path = data.split()[0].strip()
        if first_path and os.path.isfile(first_path):
            self.analyze_path(first_path)
        else:
            messagebox.showerror("Error", "Dropped item is not a valid file.")

    def analyze_path(self, path: str):
        self.write_log(f"Analyzing: {path}\n")

        try:
            info = basic_risk_check(path)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to analyze file:\n{e}")
            self.write_log(f"ERROR: {e}\n\n")
            return

        vt_result = vt_lookup_hash(info["hash"])
        overall_level = info["level"]
        vt_msg_lines = []

        if vt_result.get("found"):
            malicious  = vt_result.get("malicious", 0)
            suspicious = vt_result.get("suspicious", 0)
            harmless   = vt_result.get("harmless", 0)
            undetected = vt_result.get("undetected", 0)
            link       = vt_result.get("link", "")

            vt_msg_lines.append(
                f"Malicious={malicious}, Suspicious={suspicious}, "
                f"Harmless={harmless}, Undetected={undetected}"
            )
            if link:
                vt_msg_lines.append(f"Report: {link}")
            if malicious > 0 or suspicious > 0:
                overall_level = "HIGH"
        else:
            if "error" in vt_result:
                vt_msg_lines.append(f"Lookup error: {vt_result['error']}")
            else:
                vt_msg_lines.append("No record found for this hash.")

        self.result_name.config(text=f"File: {info['name']}")
        self.result_size.config(text=f"Size: {info['size']} bytes")
        self.result_ext.config(text=f"Extension: {info['ext']}")
        self.result_hash.config(text=f"SHA-256: {info['hash']}")
        self.result_verdict.config(
            text=f"Verdict ({overall_level}): {info['verdict']}",
            foreground={"LOW": "#00ff00", "MEDIUM": "#ffcc00", "HIGH": "#ff5555"}[overall_level],
        )
        self.result_reasons.config(
            text="Reasons:\n" + ("\n".join(f"- {r}" for r in info["reasons"]) or "- None")
        )
        self.result_vt.config(text="VirusTotal: " + "\n".join(vt_msg_lines))

        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.write_log(f"[{ts}] {overall_level} — {info['name']} ({info['size']} bytes)\n")
        for r in info["reasons"]:
            self.write_log(f"  ! {r}\n")
        for line in vt_msg_lines:
            self.write_log(f"  VT: {line}\n")
        self.write_log("\n")

    def write_log(self, text: str):
        self.log_text.insert("end", text)
        self.log_text.see("end")


if __name__ == "__main__":
    app = FileRiskApp()
    app.mainloop()
