"""Broad behavior candidates: ATT&CK mappings here are hypotheses, not verdicts."""

from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from .events import Event


@dataclass(frozen=True)
class Signal:
    rule: str
    description: str
    technique: str | None = None
    tactic: str | None = None


def signals(event: Event) -> list[Signal]:
    found: list[Signal] = []
    command = (event.ident("command") or "").casefold()
    image = (event.ident("image") or "").casefold()
    path = (event.ident("path") or "").replace("\\", "/").casefold()
    if event.kind == "process":
        executable = PurePosixPath(image.replace("\\", "/")).name
        if executable in {"powershell.exe", "powershell", "pwsh", "pwsh.exe"} and re.search(
            r"(?:^|\s)-(?:enc|encodedcommand)(?:\s|$)", command
        ):
            found.append(Signal("encoded_powershell", "Encoded PowerShell execution needs review",
                                "T1059.001", "execution"))
        if "lsass" in command and executable in {"procdump.exe", "procdump", "rundll32.exe"}:
            found.append(Signal("credential_access_command", "Command targets LSASS memory",
                                "T1003.001", "credential-access"))
        if executable in {"schtasks.exe", "schtasks"} and "/create" in command:
            found.append(Signal("scheduled_task_command", "Scheduled task creation needs review",
                                "T1053.005", "persistence"))
    if event.kind == "file_write" and PurePosixPath(path).suffix in {".ps1", ".exe", ".dll", ".sh"}:
        found.append(Signal("executable_or_script_write", "Executable or script file was written"))
    if event.kind == "task_create":
        found.append(Signal("task_created", "Task creation needs authorization context",
                            "T1053.005", "persistence"))
    return found


def discover(events: list[Event]) -> list[dict]:
    """Group signals by a scoped process instance, never just by timestamp."""
    groups: dict[tuple, dict] = {}
    for event in events:
        matches = signals(event)
        if not matches:
            continue
        key = (event.host, event.ident("boot_id"), event.ident("process_key"))
        if not key[1] or not key[2]:
            key = (event.host, None, event.record_id)
        group = groups.setdefault(key, {"anchor": event, "records": [], "signals": []})
        group["records"].append(event)
        group["signals"].extend((event, signal) for signal in matches)
    return list(groups.values())
