"""The desktop app: pick an AI app, connect it, and see a green lamp while it is really connected."""

from __future__ import annotations

import asyncio
import contextlib
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, font, messagebox

from . import __version__, clients
from .cases import discover
from .clients import AIClient
from .config import Config, UserError, load_settings, save_settings
from .presence import Session, live_sessions

GREEN, AMBER, GREY, RED = "#22C55E", "#F59E0B", "#9CA3AF", "#EF4444"
NAVY, PAPER, CARD, INK, MUTED, LINE = "#10283A", "#F3F5F7", "#FFFFFF", "#17212B", "#5B6773", "#DDE3E8"
ASSETS = Path(__file__).parent / "assets"

PRIVACY = (
    "What the AI reads from a case is sent to the company behind it, unless you use a local model.\n\n"
    "Only continue if you are allowed to share this evidence."
)


def lamp_state(added: bool, sessions: list[Session]) -> tuple[str, str]:
    """Colour and text for one AI app. Green needs a live session that has really exchanged messages."""
    live = [s for s in sessions if s.connected]
    if live:
        latest = max(live, key=lambda s: s.last_tool_time)
        if latest.last_tool:
            seconds = max(0, int(time.time() - latest.last_tool_time))
            ago = f"{seconds} s" if seconds < 120 else f"{seconds // 60} min"
            return GREEN, f"Connected. Last request: {latest.last_tool}, {ago} ago"
        return GREEN, "Connected, no request yet"
    if sessions:
        return AMBER, "Connecting..."
    if added:
        return AMBER, "Ready. Waiting for this app to start."
    return GREY, "Not connected"


def open_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        os.startfile(path)
    else:
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])


class Lamp(tk.Canvas):
    def __init__(self, parent: tk.Misc, size: int, background: str) -> None:
        super().__init__(parent, width=size, height=size, bg=background, highlightthickness=0)
        self._halo = self.create_oval(1, 1, size - 1, size - 1, width=0, fill=background)
        inset = size // 5
        self._bulb = self.create_oval(inset, inset, size - inset, size - inset, width=0, fill=GREY)
        self._background = background
        self.colour = GREY

    def show(self, colour: str) -> None:
        self.colour = colour
        self.itemconfigure(self._bulb, fill=colour)
        dark = self._background == NAVY
        halo = ("#1E5A45" if dark else "#D1FAE0") if colour == GREEN else self._background
        self.itemconfigure(self._halo, fill=halo)


class Row:
    """One AI app: lamp, name, state and a button."""

    def __init__(self, app: App, client: AIClient) -> None:
        self.app, self.client = app, client
        self.added, self.problem, self.busy = False, "", False
        frame = tk.Frame(app.list_frame, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        frame.pack(fill="x", pady=(0, 6))
        self.lamp = Lamp(frame, 30, CARD)
        self.lamp.pack(side="left", padx=(12, 10), pady=9)
        self.button = tk.Button(frame, width=11, relief="flat", cursor="hand2", command=self.clicked)
        self.button.pack(side="right", padx=12)
        texts = tk.Frame(frame, bg=CARD)
        texts.pack(side="left", fill="x", expand=True)
        tk.Label(texts, text=client.name, bg=CARD, fg=INK, font=app.bold, anchor="w").pack(fill="x")
        self.state = tk.Label(texts, bg=CARD, fg=MUTED, font=app.small, anchor="w", justify="left", wraplength=430)
        self.state.pack(fill="x")

    def refresh(self, sessions: list[Session]) -> str:
        colour, text = lamp_state(self.added, sessions)
        if self.busy:
            colour, text = AMBER, "Testing the connection..."
        elif self.problem and colour != GREEN:
            colour, text = RED, self.problem
        elif self.added and colour == AMBER and not sessions:
            text = f"Ready. {self.client.start_hint}"
        self.lamp.show(colour)
        self.state.configure(text=text)
        if self.added:
            self.button.configure(text="Disconnect", bg="#E8ECEF", fg=INK, activebackground=LINE)
        else:
            self.button.configure(text="Connect", bg="#0F766E", fg="white", activebackground="#115E59")
        self.button.configure(state="disabled" if self.busy else "normal")
        return colour

    def check_settings(self) -> None:
        try:
            self.added, self.problem = clients.is_added(self.client), ""
        except UserError as exc:
            self.added, self.problem = False, str(exc)

    def clicked(self) -> None:
        if self.added:
            question = f"Remove the Autopsy connection from {self.client.name}?"
            if messagebox.askokcancel("Disconnect", question, parent=self.app.root):
                self._run(lambda: clients.remove(self.client))
        elif messagebox.askokcancel(f"Connect {self.client.name}", PRIVACY, icon="warning", parent=self.app.root):
            self._run(self._connect)

    def _connect(self) -> None:
        clients.connect(self.client)

    def _run(self, work: Callable[[], None]) -> None:
        """Do slow work outside the window's thread; the result comes back through the queue."""
        self.busy, self.problem = True, ""

        def job() -> None:
            problem = ""
            try:
                work()
            except UserError as exc:
                problem = str(exc)
            except TimeoutError:
                problem = "The server did not answer in time. An antivirus may be checking it: try again."
            except Exception as exc:
                problem = f"It did not work: {type(exc).__name__}: {str(exc)[:200]}"
            self.app.results.put((self, problem))

        threading.Thread(target=job, daemon=True).start()


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.results: queue.Queue[tuple[Row, str]] = queue.Queue()
        self.rows: list[Row] = []
        self.green: set[str] = set()
        self.ticks = 0
        root.title("Autopsy Open MCP")
        root.configure(bg=PAPER)
        root.minsize(640, 520)
        family = font.nametofont("TkDefaultFont").actual("family")
        self.small, self.bold = (family, 9), (family, 11, "bold")
        self.images = {name: tk.PhotoImage(file=ASSETS / name) for name in ("logo.png", "logo-72.png")}
        root.iconphoto(True, self.images["logo.png"])

        head = tk.Frame(root, bg=NAVY)
        head.pack(fill="x")
        tk.Label(head, image=self.images["logo-72.png"], bg=NAVY).pack(side="left", padx=16, pady=12)
        self.main_lamp = Lamp(head, 52, NAVY)
        self.main_lamp.pack(side="right", padx=20)
        titles = tk.Frame(head, bg=NAVY)
        titles.pack(side="left", fill="x", expand=True)
        tk.Label(titles, text="Autopsy Open MCP", bg=NAVY, fg="white", font=(family, 16, "bold"), anchor="w").pack(
            fill="x"
        )
        self.headline = tk.Label(titles, bg=NAVY, fg="#C9D6DF", font=(family, 10), anchor="w", justify="left")
        self.headline.pack(fill="x")

        foot = tk.Frame(root, bg=PAPER)
        foot.pack(side="bottom", fill="x", padx=16, pady=(4, 10))
        note = f"Version {__version__}. Read-only. Community project, not made by the Autopsy team."
        tk.Label(foot, text=note, bg=PAPER, fg=MUTED, font=self.small).pack(side="left")
        self._link(foot, "Audit logs", self.open_audit).pack(side="right")

        self._cases_section()
        self._title("1.  Choose your AI").pack(side="top", fill="x", padx=16, pady=(12, 4))
        self.list_frame = self._scroll_area()
        for client in clients.installed():
            self.rows.append(Row(self, client))
        if not self.rows:
            text = (
                "No supported AI app was found. Install one, for example Claude, VS Code or LM Studio, and reopen this."
            )
            tk.Label(self.list_frame, text=text, bg=PAPER, fg=INK, wraplength=520, justify="left").pack(anchor="w")
        self.show_cases()
        self.tick()

    # --- layout helpers ---

    def _title(self, text: str) -> tk.Label:
        return tk.Label(self.root, text=text, bg=PAPER, fg=INK, font=self.bold, anchor="w")

    def _link(self, parent: tk.Misc, text: str, command: Callable[[], None]) -> tk.Button:
        return tk.Button(
            parent, text=text, command=command, relief="flat", bd=0, bg=PAPER, activebackground=PAPER, fg="#0F766E",
            cursor="hand2", font=self.small,
        )  # fmt: skip

    def _scroll_area(self) -> tk.Frame:
        outer = tk.Frame(self.root, bg=PAPER)
        outer.pack(side="top", fill="both", expand=True, padx=16)
        canvas = tk.Canvas(outer, bg=PAPER, highlightthickness=0, height=250)
        bar = tk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=PAPER)
        window = canvas.create_window(0, 0, window=inner, anchor="nw")
        canvas.configure(yscrollcommand=bar.set)

        def fit(_: object = None) -> None:
            canvas.itemconfigure(window, width=canvas.winfo_width())
            canvas.configure(scrollregion=canvas.bbox("all"))
            if inner.winfo_reqheight() > canvas.winfo_height():
                bar.pack(side="right", fill="y")
            else:
                bar.pack_forget()

        inner.bind("<Configure>", fit)
        canvas.bind("<Configure>", fit)
        canvas.pack(side="left", fill="both", expand=True)

        def wheel(event: tk.Event) -> None:
            if inner.winfo_reqheight() > canvas.winfo_height():
                step = event.delta if sys.platform == "darwin" else event.delta // 120
                canvas.yview_scroll(-step, "units")

        canvas.bind_all("<MouseWheel>", wheel)
        return inner

    def _cases_section(self) -> None:
        box = tk.Frame(self.root, bg=PAPER)
        box.pack(side="bottom", fill="x", padx=16)
        tk.Label(box, text="2.  Cases the AI can open", bg=PAPER, fg=INK, font=self.bold, anchor="w").pack(fill="x")
        card = tk.Frame(box, bg=CARD, highlightbackground=LINE, highlightthickness=1)
        card.pack(fill="x", pady=(4, 0))
        self.cases_label = tk.Label(card, bg=CARD, fg=INK, font=self.small, anchor="w", justify="left", wraplength=560)
        self.cases_label.pack(fill="x", padx=12, pady=(8, 2))
        self.cases_label.bind("<Configure>", lambda event: event.widget.configure(wraplength=event.width - 8))
        line = tk.Frame(card, bg=CARD)
        line.pack(fill="x", padx=8, pady=(0, 6))
        self.recent = tk.BooleanVar(value=load_settings()["use_recent"])
        tk.Checkbutton(
            line, text="Include Autopsy's recent cases", variable=self.recent, command=self.change_recent, bg=CARD,
            activebackground=CARD, font=self.small,
        ).pack(side="left")  # fmt: skip
        for text, command in (("Remove folders", self.clear_folders), ("Add a cases folder", self.add_folder)):
            link = self._link(line, text, command)
            link.configure(bg=CARD, activebackground=CARD)
            link.pack(side="right", padx=4)

    # --- cases ---

    def show_cases(self, changed: bool = False) -> None:
        names = [c.name for c in discover(Config.from_env())]
        text = ", ".join(names[:12]) + (f" and {len(names) - 12} more" if len(names) > 12 else "")
        text = text or "None. Add the folder that contains your Autopsy cases."
        if folders := load_settings()["cases_dirs"]:
            text += "\nFolders: " + "; ".join(folders)
        if changed:
            text += "\nRestart your AI app to apply this change."
        self.cases_label.configure(text=text)

    def _save(self, folders: list[str]) -> None:
        try:
            save_settings(folders, self.recent.get())
        except OSError as exc:
            messagebox.showerror("Settings", f"Could not save the settings: {exc}", parent=self.root)
        self.show_cases(changed=True)

    def change_recent(self) -> None:
        self._save(load_settings()["cases_dirs"])

    def add_folder(self) -> None:
        chosen = filedialog.askdirectory(parent=self.root, title="Folder that contains your Autopsy cases")
        if chosen:
            folder = str(Path(chosen))
            self._save([*(f for f in load_settings()["cases_dirs"] if f != folder), folder])

    def clear_folders(self) -> None:
        self._save([])

    def open_audit(self) -> None:
        open_folder(Config.from_env().audit_dir or Path.home() / ".autopsy-open-mcp")

    # --- live status ---

    def tick(self) -> None:
        with contextlib.suppress(queue.Empty):
            while True:
                row, problem = self.results.get_nowait()
                row.busy = False
                row.check_settings()
                row.problem = problem or row.problem
        if self.ticks % 5 == 0:
            for row in self.rows:
                if not row.busy and not row.problem:
                    row.check_settings()
        self.ticks += 1
        self.refresh(live_sessions())
        self.root.after(1000, self.tick)

    def refresh(self, sessions: list[Session]) -> None:
        colours = {}
        for row in self.rows:
            colours[row.client.id] = row.refresh([s for s in sessions if s.client == row.client.id])
        names = [r.client.name for r in self.rows if colours[r.client.id] == GREEN]
        others = [s for s in sessions if s.connected and s.client not in colours and s.client != "self-test"]
        names += sorted({s.reported_name or "Another AI app" for s in others})
        if names:
            colour, text = GREEN, "Connected: " + ", ".join(names)
        elif AMBER in colours.values():
            colour, text = AMBER, "Almost there: start or restart your AI app"
        else:
            colour, text = GREY, "Choose your AI below and press Connect"
        self.main_lamp.show(colour)
        self.headline.configure(text=text)
        self.root.title(f"Autopsy Open MCP - {text}" if names else "Autopsy Open MCP")
        if set(names) - self.green:
            self.root.bell()
        self.green = set(names)


def check_window(root: tk.Tk, app: App) -> Callable[[], int]:
    """Use the open window for a few seconds: show a long error, then test a connection. Changes no settings."""
    if not app.rows:
        app.rows.append(Row(app, clients.CLIENTS[0]))
    row, started, outcome = app.rows[0], time.monotonic(), []

    def test_connection() -> None:
        row.problem = ""
        command = clients.server_command(row.client.id, install=False)
        row._run(lambda: outcome.append(asyncio.run(asyncio.wait_for(clients.self_test(command), 60))))
        root.after(500, wait)

    def wait() -> None:
        if row.busy and time.monotonic() - started < 80:
            root.after(200, wait)
        else:
            root.after(1500, root.destroy)

    row.problem = "It did not work: " + "a long explanation " * 15
    root.after(2500, test_connection)
    return lambda: 0 if outcome else 1


def run(check: bool = False) -> int:
    if sys.platform == "win32":
        import ctypes

        with contextlib.suppress(AttributeError, OSError):
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        with contextlib.suppress(AttributeError, OSError):  # own icon in the taskbar
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("autopsy-open-mcp")
    root = tk.Tk()
    scale = root.winfo_fpixels("1i") / 96
    root.geometry(f"{int(700 * scale)}x{int(660 * scale)}")
    app = App(root)
    result = check_window(root, app) if check else lambda: 0
    root.mainloop()
    return result()
