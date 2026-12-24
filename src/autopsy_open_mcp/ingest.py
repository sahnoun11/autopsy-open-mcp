"""Driving Autopsy's own command line to create cases and run ingest (off by default)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .config import Config, UserError, autopsy_user_dir

NAME_PATTERN = re.compile(r"[\w][\w .-]{0,119}")
TIMESTAMP = r"_\d{4}(?:_\d{2}){5}"  # Autopsy adds this to the folder of cases made from the command line


@dataclass
class Job:
    id: int
    process: subprocess.Popen
    log: Path
    case_name: str
    started: float


_jobs: dict[int, Job] = {}
_start_lock = threading.Lock()


def find_autopsy(config: Config) -> Path:
    if config.autopsy_bin:
        if config.autopsy_bin.is_file():
            return config.autopsy_bin
        raise UserError(f"AUTOPSY_MCP_AUTOPSY_BIN does not exist: {config.autopsy_bin}")
    if sys.platform == "win32":
        root = Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"))

        def version(path: Path) -> list[int]:
            return [int(n) for n in re.findall(r"\d+", path.parent.parent.name)]

        found = sorted(root.glob("Autopsy-*/bin/autopsy64.exe"), key=version)
        if found:
            return found[-1]
    elif on_path := shutil.which("autopsy"):
        return Path(on_path)
    raise UserError("Autopsy was not found. Set AUTOPSY_MCP_AUTOPSY_BIN to its executable.")


def autopsy_running() -> bool:
    """A second launch would be handed to the open window instead of running on its own."""
    if sys.platform == "win32":
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq autopsy64.exe", "/NH"], capture_output=True, text=True, timeout=20
        ).stdout
        return "autopsy64.exe" in out.lower()
    return subprocess.run(["pgrep", "-f", "org.sleuthkit.autopsy|autopsy/bin"], capture_output=True).returncode == 0


def command_line_name(base_dir: Path, folder: str) -> str:
    """The name Autopsy's command line needs to open an existing case: its folder name without the timestamp."""
    if not (base_dir / folder / "autopsy.db").is_file():
        raise UserError(f"There is no case folder '{folder}' in {base_dir}. Use the exact name from list_cases.")
    match = re.fullmatch(rf"(.+?){TIMESTAMP}", folder)
    if match is None:
        raise UserError("Autopsy's command line can only add data to cases that were created with it, not to this one.")
    name = match[1]
    same = [p.name for p in base_dir.iterdir() if re.fullmatch(re.escape(name) + TIMESTAMP, p.name)]
    if len(same) > 1:
        raise UserError(f"Autopsy cannot tell these cases apart, because they share a name: {', '.join(sorted(same))}")
    return name


def _autopsy_errors(since: float) -> list[str]:
    """Autopsy reports the reason of a failure only in its own log."""
    log = autopsy_user_dir() / "var" / "log" / "autopsy.log.0"
    try:
        if log.stat().st_mtime < since:
            return []
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return [line[:300] for line in lines if line.startswith("SEVERE")][-5:]


def start(
    config: Config,
    *,
    case_name: str,
    base_dir: Path,
    data_source: Path,
    create: bool,
    profile: str | None,
    report: bool,
) -> Job:
    if not NAME_PATTERN.fullmatch(case_name):
        raise UserError("Case names may only use letters, digits, spaces, dots, dashes and underscores.")
    if profile and not NAME_PATTERN.fullmatch(profile):
        raise UserError("Invalid ingest profile name.")
    source = data_source.expanduser().resolve()
    if not any(source.is_relative_to(d) for d in config.evidence_dirs):
        raise UserError("The data source must be inside a folder listed in AUTOPSY_MCP_EVIDENCE_DIRS.")
    if not source.exists():
        raise UserError(f"Data source not found: {source}")

    if not create:
        case_name = command_line_name(base_dir, case_name)

    command = [str(find_autopsy(config)), "--nosplash"]
    if create:
        command.append("--createCase")
    command += [f"--caseName={case_name}", f"--caseBaseDir={base_dir}"]
    command += ["--addDataSource", f"--dataSourcePath={source}"]
    command.append(f"--runIngest={profile}" if profile else "--runIngest")
    if report:
        command.append("--generateReports")

    with _start_lock:
        if any(j.process.poll() is None for j in _jobs.values()):
            raise UserError("Another ingest job is still running.")
        if autopsy_running():
            raise UserError("Autopsy is open. Ask the user to close it first, then try again.")
        log_dir = Path.home() / ".autopsy-open-mcp" / "jobs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log = log_dir / f"ingest-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}-{len(_jobs) + 1}.log"
        with log.open("wb") as out:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        job = Job(len(_jobs) + 1, process, log, case_name, time.time())
        _jobs[job.id] = job
    return job


def status(job_id: int) -> dict:
    job = _jobs.get(job_id)
    if job is None:
        raise UserError(f"No ingest job {job_id} in this session.")
    code = job.process.poll()
    with job.log.open("rb") as fh:
        fh.seek(max(0, job.log.stat().st_size - 3000))
        tail = fh.read().decode("utf-8", "replace")
    errors = {"autopsy_errors": _autopsy_errors(job.started)} if code else {}
    return {
        "job_id": job.id,
        "state": "running" if code is None else "finished" if code == 0 else "failed",
        "exit_code": code,
        "case_name": job.case_name,
        "seconds_since_start": round(time.time() - job.started),
        "log_file": str(job.log),
        "log_tail": tail,
        **errors,
    }
