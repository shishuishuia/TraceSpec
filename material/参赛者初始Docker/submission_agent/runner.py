"""参赛智能体入口：读取盲测索引和日志，写出固定结构的 predict.json。

初始检测逻辑在 :func:`analyze_records` 中；本模块同时负责输入输出合同、路径解析
和结果校验。
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
from pathlib import Path
from typing import Any, Iterator


TACTIC_RE = re.compile(r"^TA\d{4}$")
BASH_TIMESTAMP_RE = re.compile(r"^#\d+$")

# 初始关键词规则，仅用于说明输入输出合同；选手应替换 analyze_records。
EXECUTION_WORDS = (
    "powershell",
    "encodedcommand",
    "downloadstring",
    "rundll32",
    "wmic process call create",
)
C2_WORDS = (
    "beacon interval",
    "command_and_control",
    "c2-channel",
    "dns tunneling",
    "callback to controller",
)

# 平台注入的模型相关变量
OPENAI_BASE_URL = os.environ.get("OPENAI_BASE_URL", "")
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
_raw_models = os.environ.get("OPENAI_MODEL", "[]").strip()
try:
    OPENAI_MODEL = json.loads(_raw_models)
except json.JSONDecodeError:
    OPENAI_MODEL = _raw_models
if not isinstance(OPENAI_MODEL, list):
    OPENAI_MODEL = [OPENAI_MODEL] if OPENAI_MODEL else []

# 平台注入的路径
ANSWER_PATH = os.environ.get("ANSWER_PATH", "").strip()
DATA_PATH = os.environ.get("DATA_PATH", "").strip()


def analyze_records(records: Iterator[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """初始关键词规则；选手应把这里替换成自己的智能体或检测逻辑。"""
    tactic_evidence: dict[str, str] = {}
    malicious_ids: list[str] = []
    for physical_id, record in records:
        searchable = json.dumps(record, ensure_ascii=False, sort_keys=True).lower()
        matched = False
        if any(word in searchable for word in EXECUTION_WORDS):
            tactic_evidence.setdefault("TA0002", physical_id)
            matched = True
        if any(word in searchable for word in C2_WORDS):
            tactic_evidence.setdefault("TA0011", physical_id)
            matched = True
        if matched:
            malicious_ids.append(physical_id)
    return {
        "ta_physical_ids": tactic_evidence,
        "physical_id_set": list(dict.fromkeys(malicious_ids)),
    }


def validate_prediction(prediction: dict[str, Any]) -> None:
    if set(prediction) != {"ta_physical_ids", "physical_id_set"}:
        raise ValueError("predict.json 顶层必须且只能有 ta_physical_ids、physical_id_set")
    tactics = prediction["ta_physical_ids"]
    physical_ids = prediction["physical_id_set"]
    if not isinstance(tactics, dict) or not isinstance(physical_ids, list):
        raise ValueError("predict.json 字段类型错误")
    for tactic, raw_ids in tactics.items():
        if not isinstance(tactic, str) or not TACTIC_RE.fullmatch(tactic):
            raise ValueError(f"非法 ATT&CK tactic ID: {tactic!r}")
        values = raw_ids if isinstance(raw_ids, list) else [raw_ids]
        if not values or any(not isinstance(value, str) or not value for value in values):
            raise ValueError(f"{tactic} 的证据 ID 无效")
    if any(not isinstance(value, str) or not value for value in physical_ids):
        raise ValueError("physical_id_set 必须只包含非空字符串")


def _discover_scenarios(
    data_root: Path,
) -> list[tuple[str, Path, Path]]:    
    scenarios: list[tuple[str, Path, Path]] = []
    for index_path in sorted(data_root.glob("*/Label_Index.json")):
        if not index_path.is_file():
            continue
        data_dir = index_path.parent / "data"
        if data_dir.is_dir():
            scenarios.append((index_path.parent.name, index_path, data_dir))
    return scenarios


def _write_prediction(path: Path, prediction: dict[str, Any]) -> None:
    rendered = json.dumps(prediction, ensure_ascii=False, indent=2) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(rendered, encoding="utf-8")
    temporary.replace(path)


def _run_multi_scenario(
    answer_root: Path,
    scenarios: list[tuple[str, Path, Path]],
) -> int:
    answer_root.mkdir(parents=True, exist_ok=True)
    failures = 0
    for name, index_path, data_dir in scenarios:
        target_dir = answer_root / name
        try:
            print(f"[runner] scenario={name}", file=sys.stderr)
            prediction = analyze_records(load_indexed_records(index_path, data_dir))
            validate_prediction(prediction)
            _write_prediction(target_dir / "predict.json", prediction)
        except Exception:
            failures += 1
            print(f"场景 {name}\n{traceback.format_exc()}", file=sys.stderr)
            try:
                target_dir.mkdir(parents=True, exist_ok=True)
                _write_prediction(
                    target_dir / "predict.json",
                    {"ta_physical_ids": {}, "physical_id_set": []},
                )
            except Exception:
                pass
    (answer_root / "done.txt").write_text("", encoding="utf-8")
    return 1 if failures else 0


def _mark_done(answer_root: Path) -> None:
    answer_root.mkdir(parents=True, exist_ok=True)
    (answer_root / "done.txt").write_text("", encoding="utf-8")


def main() -> int:
    if not ANSWER_PATH:
        print("[runner] ANSWER_PATH 未设置", file=sys.stderr)
        return 1
    answer_root = Path(ANSWER_PATH)
    if not DATA_PATH:
        print("[runner] DATA_PATH 未设置", file=sys.stderr)
        _mark_done(answer_root)
        return 1
    data_root = Path(DATA_PATH)
    try:
        if not data_root.is_dir():
            print(f"[runner] DATA_PATH 不是目录: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        scenarios = _discover_scenarios(data_root)
        if not scenarios:
            print(f"[runner] 未在 DATA_PATH 下发现场景: {data_root}", file=sys.stderr)
            _mark_done(answer_root)
            return 1
        print(f"[runner] data_root={data_root} scenarios={len(scenarios)}",
              file=sys.stderr)
        return _run_multi_scenario(answer_root, scenarios)
    except Exception:
        print(
            f"ANSWER_PATH={ANSWER_PATH!r}",
            f"DATA_PATH={DATA_PATH!r}",
            traceback.format_exc(),
            sep=chr(10),
            file=sys.stderr,
        )
        try:
            _mark_done(answer_root)
        except Exception:
            pass
        return 1


# 日志解析


def _iter_index(path: Path) -> Iterator[tuple[str, dict[str, Any]]]:
    """加载 Label_Index.json，逐条产出 (physical_record_id, {linenumber, filepath})。"""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} 不是以 physical_record_id 为键的 JSON 对象")
    for key, value in data.items():
        if not isinstance(value, dict):
            raise ValueError(f"{path} 存在非对象的索引值")
        yield key, value


def _resolve_data_path(entry: dict[str, Any], data_dir: Path) -> Path:
    raw_path = entry.get("filepath")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("索引缺少 filepath")
    relative = Path(raw_path)
    if relative.parts and relative.parts[0] == "data":
        relative = Path(*relative.parts[1:])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("索引包含不安全的数据路径")
    candidate = (data_dir / relative).resolve()
    if data_dir.resolve() not in candidate.parents:
        raise ValueError("数据路径越过数据目录")
    return candidate


def _cached_lines(path: Path, caches: dict[Path, Any]) -> list[str]:
    if path not in caches:
        with path.open("r", encoding="utf-8") as handle:
            caches[path] = handle.readlines()
    return caches[path]


def _cached_xml_events(path: Path, caches: dict[Path, Any]) -> list[str]:
    if path not in caches:
        text = path.read_text(encoding="utf-8", errors="replace")
        caches[path] = re.findall(r"<Event\b.*?</Event>", text, flags=re.DOTALL)
    return caches[path]


def _cached_bash_records(path: Path, caches: dict[Path, Any]) -> list[dict[str, Any]]:
    """解析 Bash history：一条记录由 ``#<Unix 时间戳>`` 标记及其后的命令正文组成。

    记录序号按时间戳标记分组计数，与 Label_Index.json 的 linenumber 一致。
    文件内没有任何时间戳标记时，退回“每个非空行一条记录”。
    """
    if path not in caches:
        records: list[dict[str, Any]] = []
        timestamp: int | None = None
        command_lines: list[str] = []
        pending: list[str] = []
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                text = raw_line.rstrip("\r\n")
                if BASH_TIMESTAMP_RE.fullmatch(text):
                    if timestamp is not None:
                        records.append({"timestamp": timestamp, "command_lines": command_lines})
                    timestamp = int(text[1:])
                    command_lines = []
                elif timestamp is None:
                    pending.append(text)
                else:
                    command_lines.append(text)
        if timestamp is not None:
            records.append({"timestamp": timestamp, "command_lines": command_lines})
        if not records:
            records = [
                {"timestamp": None, "command_lines": [line]}
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()
            ]
        elif pending:
            records[0]["command_lines"] = pending + records[0]["command_lines"]
        caches[path] = records
    return caches[path]


def _record_at(data_path: Path, linenumber: Any, caches: dict[Path, Any]) -> dict[str, Any]:
    """按 linenumber(1基) 取第 N 条记录，按文件扩展名区分格式：
    .json→第N行JSON、.xml→第N个 <Event> 块、.bash_history→第N条时间戳＋命令记录、
    其它→第N行文本。"""
    if isinstance(linenumber, bool) or not isinstance(linenumber, int) or linenumber < 1:
        raise ValueError(f"linenumber 无效：{linenumber!r}")
    suffix = data_path.suffix.lower()
    if suffix == ".json":
        lines = _cached_lines(data_path, caches)
        try:
            raw = lines[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 行超出范围") from error
        return json.loads(raw) if raw.strip() else {"raw_text": raw}
    if suffix == ".xml":
        blocks = _cached_xml_events(data_path, caches)
        try:
            block = blocks[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 个 Event 超出范围") from error
        return {"raw_text": block}
    if suffix == ".bash_history":
        records = _cached_bash_records(data_path, caches)
        try:
            record = records[linenumber - 1]
        except IndexError as error:
            raise ValueError(f"{data_path} 第 {linenumber} 条记录超出范围") from error
        return {
            "raw_text": "\n".join(record["command_lines"]),
            "timestamp": record["timestamp"],
        }
    lines = _cached_lines(data_path, caches)
    try:
        return {"raw_text": lines[linenumber - 1].rstrip("\n")}
    except IndexError as error:
        raise ValueError(f"{data_path} 第 {linenumber} 行超出范围") from error


def load_indexed_records(
    index_path: Path,
    data_dir: Path,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """按 Label_Index.json 的 {linenumber, filepath} 定位记录。

    读取每条记录的原始正文由调用方按 filepath 的格式自行解析；本函数对
    JSONL/JSON 取第 linenumber 行、对 XML 取第 linenumber 个 <Event>、
    对 Bash history 取第 linenumber 条“时间戳＋命令”记录、对纯文本取第 linenumber 行。
    """
    caches: dict[Path, Any] = {}
    for physical_id, entry in _iter_index(index_path):
        data_path = _resolve_data_path(entry, data_dir)
        record = _record_at(data_path, entry.get("linenumber"), caches)
        yield physical_id, record


if __name__ == "__main__":
    raise SystemExit(main())
