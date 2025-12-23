"""
gui_app.py - Feature-rich polished Tkinter GUI for Hybrid File Encryptor v2
SECURITY FIXED: Uses AES-GCM only, removed CBC references.
"""

from __future__ import annotations
import json
import os
import sys
import threading
import time
import traceback
from dataclasses import dataclass, asdict
from typing import Optional
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText

# Import package modules
try:
    from . import key_mgmt, stream_encrypt, packer
except Exception:
    pkg_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if pkg_root not in sys.path:
        sys.path.insert(0, pkg_root)
    import key_mgmt  # type: ignore
    import stream_encrypt  # type: ignore
    import packer  # type: ignore

DEFAULT_CHUNK = stream_encrypt.DEFAULT_CHUNK_SIZE

# Config location
CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".hybrid_encrypt_config.json")
MAX_LOG_LINES = 500

@dataclass
class UIConfig:
    last_dir: str = "."
    last_key_dir: str = "keys"
    last_chunk: int = DEFAULT_CHUNK

    @classmethod
    def load(cls):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            return cls(**data)
        except Exception:
            return cls()

    def save(self):
        try:
            os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(asdict(self), f, indent=2)
        except Exception:
            pass

# ---------------------------
# Worker thread helper
# ---------------------------
class WorkerThread(threading.Thread):
    def __init__(self, target, args=(), kwargs=None, on_done=None, on_error=None):
        super().__init__(daemon=True)
        self._target = target
        self._args = args
        self._kwargs = kwargs or {}
        self._on_done = on_done
        self._on_error = on_error

    def run(self):
        try:
            result = self._target(*self._args, **self._kwargs)
            if self._on_done:
                try:
                    self._on_done(result)
                except Exception:
                    pass
        except Exception as exc:
            if self._on_error:
                try:
                    self._on_error(exc)
                except Exception:
                    pass

# ---------------------------
# Minimal tooltip helper
# ---------------------------
class Tooltip:
    def __init__(self, widget, text: str):
        self.widget = widget
        self.text = text
        self.tw = None
        widget.bind("<Enter>", self._enter)
        widget.bind("<Leave>", self._leave)

    def _enter(self, _e=None):
        if self.tw:
            return
        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 5
        self.tw = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(tw, text=self.text, justify="left", 
                      background="#ffffe0", relief="solid", 
                      borderwidth=1, padx=6, pady=3)
        lbl.pack()

    def _leave(self, _e=None):
        if self.tw:
            try:
                self.tw.destroy()
            except Exception:
                pass
            self.tw = None

# ---------------------------
# Main GUI
# ---------------------------
class HybridEncryptGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Hybrid File Encryptor v2 — Secure AES-GCM")
        self.geometry("980x580")
        self.minsize(820, 480)

        # state
        self._running = False
        self._progress_total = 0
        self._progress_current = 0
        self._start_time = None
        self.config_data = UIConfig.load()

        # build
        self._create_styles()
        self._create_menu()
        self._create_toolbar()
        self._create_main_panes()
        self._create_statusbar()
        self._bind_shortcuts()

        # start
        self._log("Ready - Hybrid File Encryptor v2 (AES-GCM only)")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------------------------
    # UI helpers
    # ---------------------------
    def _create_styles(self):
        style = ttk.Style(self)
        style.configure("Header.TLabel", font=("TkDefaultFont", 11, "bold"))
        style.configure("Small.TEntry", padding=4)
        style.configure("Tool.TButton", padding=6)

    def _create_menu(self):
        menubar = tk.Menu(self)
        
        filem = tk.Menu(menubar, tearoff=False)
        filem.add_command(label="Generate Keys\tCtrl+G", 
                         command=self.on_generate_keys, 
                         accelerator="Ctrl+G")
        filem.add_separator()
        filem.add_command(label="Quit\tCtrl+Q", 
                         command=self._on_close, 
                         accelerator="Ctrl+Q")
        menubar.add_cascade(label="File", menu=filem)

        helpm = tk.Menu(menubar, tearoff=False)
        helpm.add_command(label="Help / Usage", command=self._show_help)
        helpm.add_command(label="About", command=self._show_about)
        menubar.add_cascade(label="Help", menu=helpm)

        self.config(menu=menubar)

    def _create_toolbar(self):
        toolbar = ttk.Frame(self)
        toolbar.pack(side="top", fill="x", padx=6, pady=4)
        
        b1 = ttk.Button(toolbar, text="Generate Keys", 
                       style="Tool.TButton", 
                       command=self.on_generate_keys)
        b1.pack(side="left", padx=4)
        Tooltip(b1, "Generate RSA key pair (private key optionally password protected)")

        b2 = ttk.Button(toolbar, text="Encrypt (Ctrl+E)", 
                       style="Tool.TButton", 
                       command=self.on_encrypt)
        b2.pack(side="left", padx=4)
        Tooltip(b2, "Encrypt input file for recipient public key (AES-GCM)")

        b3 = ttk.Button(toolbar, text="Decrypt (Ctrl+D)", 
                       style="Tool.TButton", 
                       command=self.on_decrypt)
        b3.pack(side="left", padx=4)
        Tooltip(b3, "Decrypt encrypted file with your private key")

    def _create_main_panes(self):
        main = ttk.Frame(self)
        main.pack(fill="both", expand=True, padx=8, pady=6)

        nb = ttk.Notebook(main)
        nb.pack(side="left", fill="both", expand=True)

        # Keys tab
        keys_frame = ttk.Frame(nb)
        nb.add(keys_frame, text="Keys")
        self._build_keys_tab(keys_frame)

        # Encrypt tab
        enc_frame = ttk.Frame(nb)
        nb.add(enc_frame, text="Encrypt")
        self._build_encrypt_tab(enc_frame)

        # Decrypt tab
        dec_frame = ttk.Frame(nb)
        nb.add(dec_frame, text="Decrypt")
        self._build_decrypt_tab(dec_frame)

        # Right side: operation log
        right = ttk.Frame(main, width=320)
        right.pack(side="right", fill="y", padx=(8, 0))
        ttk.Label(right, text="Operation Log", 
                 style="Header.TLabel").pack(anchor="w", pady=(4, 2))
        
        self.log_box = ScrolledText(right, wrap="none", height=18)
        self.log_box.pack(fill="both", expand=True)
        self.log_box.configure(state="disabled", font=("Courier", 10))
        
        log_ctl = ttk.Frame(right)
        log_ctl.pack(fill="x", pady=6)
        ttk.Button(log_ctl, text="Clear Log", 
                  command=self._clear_log).pack(side="left")
        ttk.Button(log_ctl, text="Save Log...", 
                  command=self._save_log).pack(side="left", padx=6)

    def _build_keys_tab(self, parent):
        pad = {"padx": 10, "pady": 8}
        ttk.Label(parent, text="Generate RSA Key Pair", 
                 style="Header.TLabel").grid(row=0, column=0, sticky="w", **pad)
        
        ttk.Label(parent, text="Output directory:").grid(row=1, column=0, sticky="w", **pad)
        self.keys_out_var = tk.StringVar(value=self.config_data.last_key_dir or "keys")
        ttk.Entry(parent, textvariable=self.keys_out_var, width=48).grid(row=1, column=1, sticky="w", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_keys_out).grid(row=1, column=2, **pad)

        ttk.Label(parent, text="Base name:").grid(row=2, column=0, sticky="w", **pad)
        self.keys_name_var = tk.StringVar(value="alice")
        ttk.Entry(parent, textvariable=self.keys_name_var, width=28).grid(row=2, column=1, sticky="w", **pad)

        self.protect_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(parent, text="Protect private key with password (recommended)", 
                       variable=self.protect_var).grid(row=3, column=0, columnspan=2, sticky="w", **pad)
        
        self.gen_keys_btn = ttk.Button(parent, text="Generate Keys", 
                                      command=self.on_generate_keys)
        self.gen_keys_btn.grid(row=4, column=0, sticky="w", **pad)

        parent.columnconfigure(1, weight=1)

    def _build_encrypt_tab(self, parent):
        pad = {"padx": 10, "pady": 6}
        ttk.Label(parent, text="Recipient Public Key").grid(row=0, column=0, sticky="w", **pad)
        self.enc_pub_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.enc_pub_var, width=64).grid(row=0, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_enc_pub).grid(row=0, column=2, **pad)

        ttk.Label(parent, text="Input File").grid(row=1, column=0, sticky="w", **pad)
        self.enc_in_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.enc_in_var, width=64).grid(row=1, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_enc_in).grid(row=1, column=2, **pad)

        ttk.Label(parent, text="Output Encrypted File").grid(row=2, column=0, sticky="w", **pad)
        self.enc_out_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.enc_out_var, width=64).grid(row=2, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_enc_out).grid(row=2, column=2, **pad)

        ttk.Label(parent, text="Chunk size (bytes, 0=single-shot)").grid(row=3, column=0, sticky="w", **pad)
        self.chunk_var = tk.StringVar(value=str(self.config_data.last_chunk or DEFAULT_CHUNK))
        ttk.Entry(parent, textvariable=self.chunk_var, width=22).grid(row=3, column=1, sticky="w", **pad)

        self.encrypt_btn = ttk.Button(parent, text="Encrypt (Ctrl+E)", 
                                     command=self.on_encrypt)
        self.encrypt_btn.grid(row=4, column=0, sticky="w", **pad)

        parent.columnconfigure(1, weight=1)

    def _build_decrypt_tab(self, parent):
        pad = {"padx": 10, "pady": 6}
        ttk.Label(parent, text="Private Key (PEM or protected blob)").grid(row=0, column=0, sticky="w", **pad)
        self.dec_priv_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.dec_priv_var, width=64).grid(row=0, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_dec_priv).grid(row=0, column=2, **pad)

        ttk.Label(parent, text="Encrypted Input File").grid(row=1, column=0, sticky="w", **pad)
        self.dec_in_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.dec_in_var, width=64).grid(row=1, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_dec_in).grid(row=1, column=2, **pad)

        ttk.Label(parent, text="Output Decrypted File").grid(row=2, column=0, sticky="w", **pad)
        self.dec_out_var = tk.StringVar()
        ttk.Entry(parent, textvariable=self.dec_out_var, width=64).grid(row=2, column=1, sticky="we", **pad)
        ttk.Button(parent, text="Browse...", 
                  command=self.browse_dec_out).grid(row=2, column=2, **pad)

        self.decrypt_btn = ttk.Button(parent, text="Decrypt (Ctrl+D)", 
                                     command=self.on_decrypt)
        self.decrypt_btn.grid(row=3, column=0, sticky="w", **pad)

        parent.columnconfigure(1, weight=1)

    def _create_statusbar(self):
        bar = ttk.Frame(self)
        bar.pack(side="bottom", fill="x")
        self.status_var = tk.StringVar(value="Ready")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left", padx=6)
        self.progress = ttk.Progressbar(bar, mode="determinate", length=300)
        self.progress.pack(side="right", padx=8, pady=6)
        self.progress_text_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.progress_text_var).pack(side="right", padx=8)

    def _bind_shortcuts(self):
        self.bind_all("<Control-e>", lambda _e: self.on_encrypt())
        self.bind_all("<Control-E>", lambda _e: self.on_encrypt())
        self.bind_all("<Control-d>", lambda _e: self.on_decrypt())
        self.bind_all("<Control-D>", lambda _e: self.on_decrypt())
        self.bind_all("<Control-g>", lambda _e: self.on_generate_keys())
        self.bind_all("<Control-G>", lambda _e: self.on_generate_keys())
        self.bind_all("<Control-q>", lambda _e: self._on_close())
        self.bind_all("<Control-Q>", lambda _e: self._on_close())

    # ---------------------------
    # Logging utilities
    # ---------------------------
    def _log(self, *parts):
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] " + " ".join(str(p) for p in parts)
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line + "\n")
        # keep size bounded
        lines = self.log_box.get("1.0", "end-1c").splitlines()
        if len(lines) > MAX_LOG_LINES:
            keep = "\n".join(lines[-MAX_LOG_LINES:])
            self.log_box.delete("1.0", "end")
            self.log_box.insert("1.0", keep + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _save_log(self):
        p = filedialog.asksaveasfilename(title="Save log as", 
                                        defaultextension=".log")
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.log_box.get("1.0", "end"))
            messagebox.showinfo("Saved", f"Log saved to:\n{p}")

    # ---------------------------
    # Browse helpers
    # ---------------------------
    def browse_keys_out(self):
        d = filedialog.askdirectory(
            title="Select output directory for keys", 
            initialdir=self.config_data.last_key_dir or "."
        )
        if d:
            self.keys_out_var.set(d)
            self.config_data.last_key_dir = d
            self.config_data.save()

    def browse_enc_pub(self):
        p = filedialog.askopenfilename(
            title="Select recipient public key", 
            initialdir=self.config_data.last_key_dir or ".",
            filetypes=[("Key files", "*.pem *.pub *.blob"), ("All files", "*.*")]
        )
        if p:
            self.enc_pub_var.set(p)
            self.config_data.last_key_dir = os.path.dirname(p)
            self.config_data.save()

    def browse_enc_in(self):
        p = filedialog.askopenfilename(
            title="Select input file to encrypt", 
            initialdir=self.config_data.last_dir or "."
        )
        if p:
            self.enc_in_var.set(p)
            self.config_data.last_dir = os.path.dirname(p)
            if not self.enc_out_var.get().strip():
                base = os.path.basename(p) + ".enc"
                self.enc_out_var.set(os.path.join(os.path.dirname(p), base))
            self.config_data.save()

    def browse_enc_out(self):
        p = filedialog.asksaveasfilename(
            title="Select output encrypted file", 
            defaultextension=".enc", 
            initialdir=self.config_data.last_dir or "."
        )
        if p:
            self.enc_out_var.set(p)
            self.config_data.last_dir = os.path.dirname(p)
            self.config_data.save()

    def browse_dec_priv(self):
        p = filedialog.askopenfilename(
            title="Select private key (PEM or blob)", 
            initialdir=self.config_data.last_key_dir or ".",
            filetypes=[("Key files", "*.pem *.blob"), ("All files", "*.*")]
        )
        if p:
            self.dec_priv_var.set(p)
            self.config_data.last_key_dir = os.path.dirname(p)
            self.config_data.save()

    def browse_dec_in(self):
        p = filedialog.askopenfilename(
            title="Select encrypted input file", 
            initialdir=self.config_data.last_dir or ".",
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")]
        )
        if p:
            self.dec_in_var.set(p)
            self.config_data.last_dir = os.path.dirname(p)
            if not self.dec_out_var.get().strip():
                base = os.path.basename(p)
                if base.endswith(".enc"):
                    base = base[: -len(".enc")]
                self.dec_out_var.set(os.path.join(os.path.dirname(p), base + ".dec"))
            self.config_data.save()

    def browse_dec_out(self):
        p = filedialog.asksaveasfilename(
            title="Select output decrypted file", 
            initialdir=self.config_data.last_dir or "."
        )
        if p:
            self.dec_out_var.set(p)
            self.config_data.last_dir = os.path.dirname(p)
            self.config_data.save()

    # ---------------------------
    # Actions: generate / encrypt / decrypt
    # ---------------------------
    def on_generate_keys(self):
        if self._running:
            return
        outdir = self.keys_out_var.get().strip() or "keys"
        name = self.keys_name_var.get().strip() or "alice"
        protect = bool(self.protect_var.get())
        passwd = None
        
        if protect:
            passwd = simpledialog.askstring("Password", 
                                          "Enter password to protect private key:", 
                                          show="*")
            if passwd is None:
                return
            confirm = simpledialog.askstring("Password", 
                                           "Confirm password:", 
                                           show="*")
            if confirm is None or confirm != passwd:
                messagebox.showerror("Mismatch", "Passwords do not match.")
                return

        os.makedirs(outdir, exist_ok=True)
        self._log("Generating keys:", os.path.join(outdir, name))
        self._run_in_thread(self._gen_keys_worker, 
                           args=(outdir, name, passwd), 
                           on_done=self._on_done, 
                           on_error=self._on_error)

    def _gen_keys_worker(self, outdir, name, passwd):
        return key_mgmt.gen_keys(outdir, name, password=passwd)

    def on_encrypt(self):
        if self._running:
            return
        pub = self.enc_pub_var.get().strip()
        infile = self.enc_in_var.get().strip()
        outfile = self.enc_out_var.get().strip()
        
        try:
            chunk = int(self.chunk_var.get())
            if chunk < 0:
                raise ValueError()
        except Exception:
            messagebox.showerror("Invalid", "Chunk size must be a non-negative integer.")
            return

        if not pub or not os.path.isfile(pub):
            messagebox.showerror("Missing public key", 
                               "Please select a valid recipient public key file.")
            return
        if not infile or not os.path.isfile(infile):
            messagebox.showerror("Missing input", 
                               "Please select a valid input file to encrypt.")
            return
        if not outfile:
            messagebox.showerror("Missing output", 
                               "Please select an output file path for the encrypted file.")
            return
        if os.path.exists(outfile):
            if not messagebox.askyesno("Overwrite?", f"{outfile} exists. Overwrite?"):
                return

        self._log("Encrypting", os.path.basename(infile), "->", os.path.basename(outfile))
        self.config_data.last_chunk = chunk
        self.config_data.save()
        self._reset_progress_ui()
        
        self._run_in_thread(
            self._encrypt_worker, 
            args=(pub, infile, outfile, chunk), 
            kwargs={"progress_callback": self._thread_progress_cb}, 
            on_done=self._on_done, 
            on_error=self._on_error
        )

    def _encrypt_worker(self, pub, infile, outfile, chunk_size, progress_callback=None):
        stream_encrypt.encrypt_file_streaming(
            pub, infile, outfile, 
            chunk_size=chunk_size, 
            use_tqdm=False, 
            progress_callback=progress_callback
        )
        return {"action": "encrypt", "outfile": outfile}

    def on_decrypt(self):
        if self._running:
            return
        priv = self.dec_priv_var.get().strip()
        infile = self.dec_in_var.get().strip()
        outfile = self.dec_out_var.get().strip()
        
        if not priv or not os.path.isfile(priv):
            messagebox.showerror("Missing private key", 
                               "Please select a valid private key file.")
            return
        if not infile or not os.path.isfile(infile):
            messagebox.showerror("Missing input", 
                               "Please select a valid encrypted file.")
            return
        if not outfile:
            messagebox.showerror("Missing output", 
                               "Please select an output path for the decrypted file.")
            return
        if os.path.exists(outfile):
            if not messagebox.askyesno("Overwrite?", f"{outfile} exists. Overwrite?"):
                return

        # Check if blob requires password
        with open(priv, "rb") as f:
            raw = f.read()
        passwd = None
        if key_mgmt._looks_like_blob(raw):
            passwd = simpledialog.askstring("Password", 
                                          "Enter password to unlock private key:", 
                                          show="*")
            if passwd is None:
                return

        self._log("Decrypting", os.path.basename(infile), "->", os.path.basename(outfile))
        self._reset_progress_ui()
        
        self._run_in_thread(
            self._decrypt_worker, 
            args=(priv, passwd, infile, outfile), 
            kwargs={"progress_callback": self._thread_progress_cb}, 
            on_done=self._on_done, 
            on_error=self._on_error
        )

    def _decrypt_worker(self, priv, passwd, infile, outfile, progress_callback=None):
        stream_encrypt.decrypt_file_streaming(
            priv, passwd, infile, outfile, 
            use_tqdm=False, 
            progress_callback=progress_callback
        )
        return {"action": "decrypt", "outfile": outfile}

    # ---------------------------
    # Thread-safe progress callback
    # ---------------------------
    def _thread_progress_cb(self, processed_chunks: int, total_chunks: int):
        try:
            self.after(0, self._update_progress_ui, processed_chunks, total_chunks)
        except Exception:
            pass

    def _reset_progress_ui(self):
        self._progress_total = 0
        self._progress_current = 0
        self._start_time = time.time()
        self.progress.configure(mode="determinate", maximum=1, value=0)
        self.progress_text_var.set("Starting...")
        self._set_running(True)

    def _update_progress_ui(self, processed_chunks: int, total_chunks: int):
        if total_chunks and self._progress_total != total_chunks:
            self._progress_total = total_chunks
            try:
                self.progress.configure(maximum=total_chunks)
            except Exception:
                pass

        self._progress_current = processed_chunks
        try:
            self.progress["value"] = self._progress_current
        except Exception:
            pass

        if total_chunks:
            pct = int((self._progress_current / total_chunks) * 100) if total_chunks else 0
            elapsed = time.time() - (self._start_time or time.time())
            self.progress_text_var.set(f"{self._progress_current}/{total_chunks} chunks ({pct}%)  •  {int(elapsed)}s elapsed")
        else:
            self.progress_text_var.set(f"{self._progress_current} chunks")

    # ---------------------------
    # Thread runner and completion handlers
    # ---------------------------
    def _run_in_thread(self, target, args=(), kwargs=None, on_done=None, on_error=None):
        self.status_var.set("Working...")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)

        def done_cb(res):
            self.after(0, self._task_done, res, on_done)

        def err_cb(exc):
            self.after(0, self._task_error, exc, on_error)

        worker = WorkerThread(target=target, args=args, kwargs=kwargs, 
                             on_done=done_cb, on_error=err_cb)
        worker.start()

    def _task_done(self, result, user_done_cb):
        try:
            self.progress.stop()
        except Exception:
            pass
        
        if self._progress_total and self._progress_current >= self._progress_total:
            try:
                self.progress["value"] = self._progress_total
            except Exception:
                pass
        
        self.status_var.set("Done")
        self.progress_text_var.set("Completed")
        self._set_running(False)
        
        if user_done_cb:
            try:
                user_done_cb(result)
            except Exception:
                pass
        
        if isinstance(result, dict) and "outfile" in result:
            self._log("Completed:", result.get("action"), 
                     os.path.basename(result.get("outfile")))
        else:
            self._log("Completed:", result)
        
        messagebox.showinfo("Success", "Operation completed successfully.")
        self.status_var.set("Ready")

    def _task_error(self, exc, user_error_cb):
        try:
            self.progress.stop()
        except Exception:
            pass
        
        self._set_running(False)
        self.status_var.set("Error")
        
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self._log("Error:", str(exc))
        
        if messagebox.askyesno("Error", f"Operation failed: {exc}\n\nShow full traceback?"):
            dlg = tk.Toplevel(self)
            dlg.title("Traceback")
            st = ScrolledText(dlg, width=100, height=30)
            st.pack(fill="both", expand=True)
            st.insert("1.0", tb)
            st.configure(state="disabled")
        
        if user_error_cb:
            try:
                user_error_cb(exc)
            except Exception:
                pass
        
        self.status_var.set("Ready")
        self.progress_text_var.set("")

    def _on_done(self, _):
        pass

    def _on_error(self, _):
        pass

    def _set_running(self, running: bool):
        self._running = running
        state = "disabled" if running else "normal"
        try:
            self.gen_keys_btn.configure(state=state)
            self.encrypt_btn.configure(state=state)
            self.decrypt_btn.configure(state=state)
        except Exception:
            pass

    # ---------------------------
    # Help / About
    # ---------------------------
    def _show_help(self):
        txt = (
            "Hybrid File Encryptor v2 - Help\n\n"
            "Security: Uses RSA-OAEP + AES-GCM only (authenticated encryption)\n\n"
            "Encrypt:\n"
            "- Recipient Public Key: public key of recipient (PEM or blob)\n"
            "- Input File: file to encrypt\n"
            "- Output Encrypted File: destination .enc file\n"
            "- Chunk size: 0 for single-shot, >0 for streaming\n\n"
            "Decrypt:\n"
            "- Private Key: your private key file (PEM or protected blob)\n"
            "- Encrypted Input File: the .enc file to decrypt\n"
            "- Output Decrypted File: destination for the decrypted output\n\n"
            "Shortcuts:\n"
            "- Ctrl+E: Encrypt\n"
            "- Ctrl+D: Decrypt\n"
            "- Ctrl+G: Generate Keys\n"
            "- Ctrl+Q: Quit"
        )
        messagebox.showinfo("Help", txt)

    def _show_about(self):
        messagebox.showinfo("About", 
                          "Hybrid File Encryptor v2\n"
                          "Secure AES-GCM Implementation\n\n"
                          "Author: (Your Project)\n"
                          "Security: RSA-OAEP + AES-GCM")

    # ---------------------------
    # Closing
    # ---------------------------
    def _on_close(self):
        if self._running:
            if not messagebox.askyesno("Exit", "An operation is running. Exit anyway?"):
                return
        try:
            self.config_data.save()
        except Exception:
            pass
        self.destroy()


def main(argv: Optional[list[str]] = None) -> None:
    app = HybridEncryptGUI()
    app.mainloop()


if __name__ == "__main__":
    main()