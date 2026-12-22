import csv
import logging
import os
import re
import threading
import zipfile
from datetime import datetime
from urllib.parse import unquote_plus
import tkinter as tk
from tkinter import messagebox, ttk

import requests
from flask import Flask, Response, abort, request
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.serving import make_server

# --- Configurazione percorsi ---
LOG_DIR = "Controllo Log"
DB_FILE = "db.txt"
BLOCKED_PATTERNS_FILE = "BLOCKED_PATTERNS.txt"
BLOCKED_LOG_FILE = "blocked_requests.csv"
MAX_USERS = 3

DEFAULT_PATTERNS = [
    r"<script.*?>",
    r"javascript:",
    r"(\bunion\b.*\bselect\b)",
    r"('|\"|\b)\s*or\s+1\s*=\s*1",
    r"\.\./",
    r"sqlmap",
]

# Header hop-by-hop da non inoltrare nel reverse proxy
HOP_BY_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "content-encoding",
}


# ==========================================
# GESTIONE FILE E AUTENTICAZIONE
# ==========================================
def init_storage():
    os.makedirs(LOG_DIR, exist_ok=True)

    if not os.path.exists(DB_FILE):
        open(DB_FILE, "w", encoding="utf-8").close()

    if not os.path.exists(BLOCKED_PATTERNS_FILE):
        with open(BLOCKED_PATTERNS_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(DEFAULT_PATTERNS) + "\n")

    if not os.path.exists(BLOCKED_LOG_FILE):
        with open(BLOCKED_LOG_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "IP", "Method", "URL", "Params", "Blocked Pattern"])


def is_valid_username(username: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9]{5,16}", username))


def is_valid_password(password: str) -> bool:
    return bool(re.fullmatch(r"(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{10,20}", password))


def load_users() -> dict:
    users = {}
    if not os.path.exists(DB_FILE):
        return users
    with open(DB_FILE, "r", encoding="utf-8") as db:
        for line in db:
            line = line.strip()
            if ":" in line:
                username, pwd_hash = line.split(":", 1)
                users[username] = pwd_hash
    return users


def save_user(username: str, password: str):
    pwd_hash = generate_password_hash(password)
    with open(DB_FILE, "a", encoding="utf-8") as db:
        db.write(f"{username}:{pwd_hash}\n")


def authenticate_user(username: str, password: str) -> bool:
    users = load_users()
    stored_hash = users.get(username)
    return bool(stored_hash and check_password_hash(stored_hash, password))


# ==========================================
# MOTORE WAF (REVERSE PROXY + FILTRO)
# ==========================================
class WAFEngine:
    def __init__(self, on_block_callback=None):
        self.on_block_callback = on_block_callback
        self.lock = threading.Lock()
        self.patterns = self.load_patterns()
        self.blocked_requests = self.load_blocked_history()

        self.target_url = "http://127.0.0.1:8080"
        self.listen_host = "127.0.0.1"
        self.listen_port = 5000

        self.server = None
        self.server_thread = None
        self.running = False
        self.log_file = None
        self.logger = logging.getLogger("WAFLogger")
        self.logger.setLevel(logging.INFO)

        self.app = Flask(__name__)
        self._register_routes()

    def _setup_logger(self):
        self._close_logger()
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        self.log_file = os.path.join(LOG_DIR, f"waf_log_{ts}.txt")

        formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

        file_handler = logging.FileHandler(self.log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)

    def _close_logger(self):
        for handler in self.logger.handlers[:]:
            handler.close()
            self.logger.removeHandler(handler)

    def _zip_and_remove_log(self):
        self._close_logger()
        if self.log_file and os.path.exists(self.log_file):
            zip_path = f"{self.log_file}.zip"
            try:
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zipf:
                    zipf.write(self.log_file, os.path.basename(self.log_file))
                os.remove(self.log_file)
            except OSError as e:
                print(f"Errore compressione log: {e}")

    def load_patterns(self) -> list:
        if not os.path.exists(BLOCKED_PATTERNS_FILE):
            return []
        with open(BLOCKED_PATTERNS_FILE, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]

    def save_patterns(self):
        with self.lock:
            with open(BLOCKED_PATTERNS_FILE, "w", encoding="utf-8") as f:
                f.write("\n".join(self.patterns) + ("\n" if self.patterns else ""))

    def load_blocked_history(self) -> list:
        history = []
        if not os.path.exists(BLOCKED_LOG_FILE):
            return history
        with open(BLOCKED_LOG_FILE, "r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                history.append({
                    "Timestamp": row.get("Timestamp", ""),
                    "IP": row.get("IP", ""),
                    "Method": row.get("Method", ""),
                    "URL": row.get("URL", ""),
                    "Params": row.get("Params", ""),
                    "Pattern": row.get("Blocked Pattern", ""),
                })
        # Più recenti in cima
        history.reverse()
        return history

    def _match_pattern(self, text: str, patterns: list):
        if not text:
            return None
        # Decodifica fino a 2 volte per intercettare double URL-encoding
        decoded = unquote_plus(unquote_plus(text))
        for pattern in patterns:
            try:
                if re.search(pattern, decoded, re.IGNORECASE):
                    return pattern
            except re.error:
                # Fallback a ricerca letterale se il pattern non è una regex valida
                if pattern.lower() in decoded.lower():
                    return pattern
        return None

    def _record_block(self, ip, method, url, detail, pattern):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        entry = {
            "Timestamp": ts,
            "IP": ip,
            "Method": method,
            "URL": url,
            "Params": detail,
            "Pattern": pattern,
        }
        with self.lock:
            self.blocked_requests.insert(0, entry)
            with open(BLOCKED_LOG_FILE, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow([ts, ip, method, url, detail, pattern])

        self.logger.warning(
            f"BLOCCATA | IP={ip} | {method} {url} | Dettaglio={detail} | Pattern={pattern}"
        )
        if self.on_block_callback:
            self.on_block_callback()

    def _register_routes(self):
        @self.app.before_request
        def inspect_request():
            ip = request.remote_addr
            method = request.method
            url = request.url

            with self.lock:
                active_patterns = list(self.patterns)

            # 1. Ispezione URL path e query string grezza
            raw_target = f"{request.path}?{request.query_string.decode('utf-8', errors='ignore')}"
            matched = self._match_pattern(raw_target, active_patterns)
            if matched:
                self._record_block(ip, method, url, f"URL={raw_target}", matched)
                abort(403, description="Richiesta bloccata dal WAF.")

            # 2. Ispezione parametri GET / Form
            params = dict(request.args) if method == "GET" else dict(request.form)
            for key, value in params.items():
                matched = self._match_pattern(f"{key}={value}", active_patterns)
                if matched:
                    self._record_block(ip, method, url, f"{key}={value}", matched)
                    abort(403, description="Richiesta bloccata dal WAF.")

            # 3. Ispezione Body (JSON / testo grezzo)
            body_text = request.get_data(as_text=True)
            if body_text:
                matched = self._match_pattern(body_text, active_patterns)
                if matched:
                    snippet = body_text[:120]
                    self._record_block(ip, method, url, f"Body={snippet}", matched)
                    abort(403, description="Richiesta bloccata dal WAF.")

            # 4. Ispezione Header sensibili
            for header_name in ("User-Agent", "Referer", "Cookie"):
                header_val = request.headers.get(header_name, "")
                matched = self._match_pattern(header_val, active_patterns)
                if matched:
                    self._record_block(ip, method, url, f"{header_name}={header_val}", matched)
                    abort(403, description="Richiesta bloccata dal WAF.")

            self.logger.info(f"CONSENTITA | IP={ip} | {method} {url}")

        @self.app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
        @self.app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
        def reverse_proxy(path):
            dest_url = f"{self.target_url.rstrip('/')}/{path}"
            forward_headers = {
                k: v for k, v in request.headers.items()
                if k.lower() not in HOP_BY_HOP_HEADERS
            }
            try:
                resp = requests.request(
                    method=request.method,
                    url=dest_url,
                    params=request.args,
                    headers=forward_headers,
                    data=request.get_data(),
                    cookies=request.cookies,
                    allow_redirects=False,
                    timeout=10,
                )
                excluded = HOP_BY_HOP_HEADERS
                response_headers = [
                    (k, v) for k, v in resp.raw.headers.items()
                    if k.lower() not in excluded
                ] if resp.raw and resp.raw.headers else []

                return Response(resp.content, resp.status_code, response_headers)
            except requests.RequestException as e:
                self.logger.error(f"Errore inoltro verso backend ({dest_url}): {e}")
                return Response(
                    f"WAF: Richiesta consentita, ma il backend ({self.target_url}) non è raggiungibile.",
                    status=502,
                )

    def start(self, target_url: str, port: int):
        if self.running:
            return
        self.target_url = target_url.strip()
        self.listen_port = port
        self._setup_logger()

        self.server = make_server(self.listen_host, self.listen_port, self.app, threaded=True)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.running = True
        self.logger.info(
            f"WAF avviato su http://{self.listen_host}:{self.listen_port} -> Backend: {self.target_url}"
        )

    def stop(self):
        if not self.running:
            return
        self.logger.info("Arresto WAF in corso...")
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.server_thread:
            self.server_thread.join(timeout=3)
            self.server_thread = None
        self.running = False
        self._zip_and_remove_log()


# ==========================================
# INTERFACCIA LOGIN / REGISTRAZIONE
# ==========================================
class LoginRegisterWindow:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("WAF - Login e Registrazione")
        self.root.geometry("320x360")
        self.root.resizable(False, False)

        frame = tk.Frame(self.root, padx=20, pady=20)
        frame.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(frame, text="Username").pack(pady=(0, 4))
        self.username_entry = tk.Entry(frame, width=26)
        self.username_entry.pack(pady=(0, 10))
        self.username_entry.focus()

        tk.Label(frame, text="Password").pack(pady=(0, 4))
        self.password_entry = tk.Entry(frame, show="*", width=26)
        self.password_entry.pack(pady=(0, 16))
        self.password_entry.bind("<Return>", lambda _: self.login())

        tk.Button(frame, text="Login", command=self.login, width=20, height=2).pack(pady=6)
        tk.Button(frame, text="Registrati", command=self.register, width=20, height=2).pack(pady=6)

    def login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        if authenticate_user(username, password):
            self.root.destroy()
            waf_root = tk.Tk()
            WAFController(waf_root)
            waf_root.mainloop()
        else:
            messagebox.showerror("Errore", "Username o password errati!")

    def register(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get()
        users = load_users()

        if len(users) >= MAX_USERS:
            messagebox.showerror("Errore", f"Limite massimo di {MAX_USERS} utenti raggiunto.")
            return
        if not is_valid_username(username):
            messagebox.showerror("Errore", "Username non valido: 5-16 caratteri alfanumerici.")
            return
        if not is_valid_password(password):
            messagebox.showerror(
                "Errore",
                "Password non valida: 10-20 caratteri, almeno 1 maiuscola, 1 numero e 1 simbolo (!@#$%^&*).",
            )
            return
        if username in users:
            messagebox.showerror("Errore", "Utente già esistente!")
            return

        save_user(username, password)
        messagebox.showinfo("Successo", f"Utente '{username}' registrato correttamente.")


# ==========================================
# DASHBOARD PRINCIPALE WAF
# ==========================================
class WAFController:
    PAGE_SIZE = 20

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Controllo WAF - Reverse Proxy Dashboard")
        self.root.geometry("1100x560")
        self.root.minsize(900, 480)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        self.current_page = 0
        self.filter_window = None
        self.engine = WAFEngine(on_block_callback=self.schedule_table_update)

        self._build_ui()
        self.update_table()

    def _build_ui(self):
        self.root.grid_rowconfigure(0, weight=1)
        self.root.grid_columnconfigure(1, weight=1)

        # Pannello sinistro (controlli)
        left_frame = tk.Frame(self.root, padx=12, pady=12, bd=1, relief="groove")
        left_frame.grid(row=0, column=0, rowspan=2, sticky="ns")

        self.status_label = tk.Label(left_frame, text="Stato: SPENTO", fg="red", font=("Segoe UI", 10, "bold"))
        self.status_label.pack(pady=(0, 12))

        tk.Label(left_frame, text="Porta WAF:").pack(anchor="w")
        self.port_entry = tk.Entry(left_frame, width=22)
        self.port_entry.insert(0, "5000")
        self.port_entry.pack(pady=(0, 8))

        tk.Label(left_frame, text="Target Backend URL:").pack(anchor="w")
        self.target_entry = tk.Entry(left_frame, width=22)
        self.target_entry.insert(0, "http://127.0.0.1:8080")
        self.target_entry.pack(pady=(0, 14))

        self.toggle_button = tk.Button(left_frame, text="Avvia WAF", command=self.toggle_waf, width=18, height=2)
        self.toggle_button.pack(pady=6)

        tk.Button(left_frame, text="Gestisci Filtri", command=self.open_filter_window, width=18, height=2).pack(pady=6)

        # Tabella destra
        table_frame = tk.Frame(self.root, padx=8, pady=8)
        table_frame.grid(row=0, column=1, sticky="nsew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        cols = ("Timestamp", "IP", "Method", "URL", "Params", "Pattern")
        self.tree = ttk.Treeview(table_frame, columns=cols, show="headings")

        widths = {"Timestamp": 145, "IP": 95, "Method": 60, "URL": 240, "Params": 220, "Pattern": 140}
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=widths[col], anchor="w")

        y_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")

        # Barra paginazione
        nav_frame = tk.Frame(self.root, padx=8, pady=6)
        nav_frame.grid(row=1, column=1, sticky="ew")

        tk.Button(nav_frame, text="<<< Precedente", command=self.previous_page, width=14).pack(side="left", padx=4)
        tk.Button(nav_frame, text="Successiva >>>", command=self.next_page, width=14).pack(side="left", padx=4)
        self.page_label = tk.Label(nav_frame, text="Pagina 1 / 1 (0 bloccate)")
        self.page_label.pack(side="right", padx=8)

    def toggle_waf(self):
        if self.engine.running:
            self.stop_waf()
        else:
            self.start_waf()

    def start_waf(self):
        target_url = self.target_entry.get().strip()
        if not target_url.startswith(("http://", "https://")):
            messagebox.showerror("Errore", "Il Target URL deve iniziare con http:// o https://")
            return
        try:
            port = int(self.port_entry.get().strip())
            if not (1 <= port <= 65535):
                raise ValueError
        except ValueError:
            messagebox.showerror("Errore", "Inserisci una porta valida (1-65535).")
            return

        try:
            self.engine.start(target_url, port)
            self.toggle_button.config(text="Ferma WAF")
            self.status_label.config(text=f"Stato: ATTIVO (:{port})", fg="green")
            self.port_entry.config(state="disabled")
            self.target_entry.config(state="disabled")
        except OSError as e:
            messagebox.showerror("Errore avvio", f"Impossibile avviare sulla porta {port}: {e}")

    def stop_waf(self, silent=False):
        self.engine.stop()
        self.toggle_button.config(text="Avvia WAF")
        self.status_label.config(text="Stato: SPENTO", fg="red")
        self.port_entry.config(state="normal")
        self.target_entry.config(state="normal")
        if not silent:
            messagebox.showinfo("WAF", "WAF fermato e log compresso.")

    def schedule_table_update(self):
        # Thread-safe: esegue l'aggiornamento nel main thread di Tkinter
        self.root.after(0, self.update_table)

    def update_table(self):
        with self.engine.lock:
            total = len(self.engine.blocked_requests)
            total_pages = max(1, (total + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
            self.current_page = min(self.current_page, total_pages - 1)
            start = self.current_page * self.PAGE_SIZE
            rows = self.engine.blocked_requests[start:start + self.PAGE_SIZE]

        self.tree.delete(*self.tree.get_children())
        for req in rows:
            self.tree.insert("", "end", values=(
                req["Timestamp"], req["IP"], req["Method"],
                req["URL"], req["Params"], req["Pattern"],
            ))

        self.page_label.config(
            text=f"Pagina {self.current_page + 1} / {total_pages} ({total} bloccate)"
        )

    def next_page(self):
        with self.engine.lock:
            total_pages = max(1, (len(self.engine.blocked_requests) + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        if self.current_page + 1 < total_pages:
            self.current_page += 1
            self.update_table()

    def previous_page(self):
        if self.current_page > 0:
            self.current_page -= 1
            self.update_table()

    def open_filter_window(self):
        if self.filter_window and self.filter_window.winfo_exists():
            self.filter_window.lift()
            return

        win = tk.Toplevel(self.root)
        self.filter_window = win
        win.title("Gestione Pattern (Regex / Testo)")
        win.geometry("400x430")
        win.resizable(False, False)

        list_frame = tk.Frame(win, padx=10, pady=10)
        list_frame.pack(fill="both", expand=True)

        self.pattern_listbox = tk.Listbox(list_frame, height=14)
        self.pattern_listbox.pack(side="left", fill="both", expand=True)

        scrollbar = tk.Scrollbar(list_frame, command=self.pattern_listbox.yview)
        scrollbar.pack(side="right", fill="y")
        self.pattern_listbox.config(yscrollcommand=scrollbar.set)

        with self.engine.lock:
            for p in self.engine.patterns:
                self.pattern_listbox.insert(tk.END, p)

        entry_frame = tk.Frame(win, padx=10)
        entry_frame.pack(fill="x")
        tk.Label(entry_frame, text="Nuovo pattern (regex o testo):").pack(anchor="w")
        self.new_pattern_entry = tk.Entry(entry_frame)
        self.new_pattern_entry.pack(fill="x", pady=4)
        self.new_pattern_entry.bind("<Return>", lambda _: self.add_pattern())

        btn_frame = tk.Frame(win, padx=10, pady=10)
        btn_frame.pack(fill="x")
        tk.Button(btn_frame, text="Aggiungi", command=self.add_pattern, width=12).pack(side="left", padx=4)
        tk.Button(btn_frame, text="Rimuovi", command=self.remove_selected_pattern, width=12).pack(side="left", padx=4)
        tk.Button(btn_frame, text="Salva su file", command=self.save_patterns, width=14).pack(side="right", padx=4)

    def add_pattern(self):
        pattern = self.new_pattern_entry.get().strip()
        if not pattern:
            return
        with self.engine.lock:
            if pattern in self.engine.patterns:
                messagebox.showerror("Errore", "Pattern già esistente.", parent=self.filter_window)
                return
            self.engine.patterns.append(pattern)

        self.pattern_listbox.insert(tk.END, pattern)
        self.new_pattern_entry.delete(0, tk.END)

    def remove_selected_pattern(self):
        selection = self.pattern_listbox.curselection()
        if not selection:
            messagebox.showerror("Errore", "Seleziona un pattern da rimuovere.", parent=self.filter_window)
            return
        pattern = self.pattern_listbox.get(selection[0])
        with self.engine.lock:
            if pattern in self.engine.patterns:
                self.engine.patterns.remove(pattern)
        self.pattern_listbox.delete(selection[0])

    def save_patterns(self):
        try:
            self.engine.save_patterns()
            messagebox.showinfo("Successo", "Pattern salvati correttamente.", parent=self.filter_window)
        except OSError as e:
            messagebox.showerror("Errore", f"Impossibile salvare: {e}", parent=self.filter_window)

    def on_close(self):
        if self.engine.running:
            self.stop_waf(silent=True)
        self.root.destroy()


if __name__ == "__main__":
    init_storage()
    root = tk.Tk()
    LoginRegisterWindow(root)
    root.mainloop()