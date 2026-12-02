"""Regression checks for the published DataCon input and output contract."""

from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracespec.contest import predict, run_contest
from tracespec.contest.records import normalize_record


PROCESS_ROW = {
    "object": "PROCESS", "action": "CREATE", "hostname": "test-host", "timestamp_ms": 1000,
    "properties": {"image_path": "/usr/bin/bash", "parent_image_path": "/usr/sbin/nginx",
                   "command_line": "/usr/bin/bash -c :"},
}


class ContestTests(unittest.TestCase):
    def test_runs_all_scenarios_without_reading_training_labels(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            data_dir = root / "input"
            answer_dir = root / "output"
            for scene in ("case-one", "case-two"):
                path = data_dir / scene
                (path / "data").mkdir(parents=True)
                (path / "Label_Index.json").write_text(
                    json.dumps({f"opaque-{scene}": {"filepath": "data/syslog.log", "linenumber": 1}}),
                    encoding="utf-8",
                )
                (path / "Label.json").write_text("invalid training labels", encoding="utf-8")
                (path / "data/syslog.log").write_text("Unrelated routine system message\n", encoding="utf-8")
            self.assertEqual(run_contest(data_dir, answer_dir), 0)
            self.assertEqual((answer_dir / "done.txt").read_bytes(), b"")
            actual = {p.relative_to(answer_dir).as_posix() for p in answer_dir.rglob("*") if p.is_file()}
            self.assertEqual(actual, {"done.txt", "case-one/predict.json", "case-two/predict.json"})
            for scene in ("case-one", "case-two"):
                result = json.loads((answer_dir / scene / "predict.json").read_text(encoding="utf-8"))
                self.assertEqual(result, {"ta_physical_ids": {}, "physical_id_set": []})

    def test_contest_normalizes_only_detector_selected_records_for_tactic_hints(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scene = root / "input" / "case"
            data_dir = scene / "data"
            data_dir.mkdir(parents=True)
            filepath = "data/ecar.json"
            (scene / "Label_Index.json").write_text(json.dumps({
                "unrelated": {"filepath": filepath, "linenumber": 1},
                "selected": {"filepath": filepath, "linenumber": 2},
            }), encoding="utf-8")
            row = {"object": "PROCESS", "action": "CREATE", "hostname": "test-host", "timestamp_ms": 1,
                   "properties": {"image_path": "powershell.exe", "command_line": "powershell.exe -enc QQ=="}}
            (data_dir / "ecar.json").write_text((json.dumps(row) + "\n") * 2, encoding="utf-8")

            def detect(records):
                self.assertEqual({record[0] for record in records}, {"unrelated", "selected"})
                return {"": [(0.8, "selected")]}

            answer = root / "output"
            with (
                patch("tracespec.contest.runner.detect_records", side_effect=detect),
                patch("tracespec.contest.runner.normalize_record", wraps=normalize_record) as normalize,
            ):
                self.assertEqual(run_contest(scene.parent, answer), 0)
            normalize.assert_called_once_with("selected", filepath, 2, row)
            result = json.loads((answer / "case" / "predict.json").read_text(encoding="utf-8"))
            self.assertEqual(result, {"ta_physical_ids": {"TA0002": ["selected"]},
                                      "physical_id_set": ["selected"]})

    def test_bad_json_line_preserves_surrounding_evidence_and_record_ordinals(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scene = root / "input" / "partial"
            source = scene / "data" / "ecar.json"
            source.parent.mkdir(parents=True)
            source.write_text(f'{json.dumps(PROCESS_ROW)}\n{{"omit-this-from-diagnostics":\n'
                              f'{json.dumps(PROCESS_ROW)}\n', encoding="utf-8")
            index = {rid: {"filepath": "data/ecar.json", "linenumber": ordinal}
                     for ordinal, rid in enumerate(("first", "bad", "last"), 1)}
            (scene / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")
            answer = root / "output"
            stderr = StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(run_contest(scene.parent, answer), 0)
            result = json.loads((answer / "partial" / "predict.json").read_bytes())
            self.assertEqual(result, {"ta_physical_ids": {"TA0002": ["first", "last"]},
                                      "physical_id_set": ["first", "last"]})
            self.assertEqual((answer / "done.txt").read_bytes(), b"")
            logs = stderr.getvalue()
            self.assertIn("indexed=3 parsed=2 selected=2 skipped=1 elapsed_s=", logs)
            self.assertIn("run_end planned=1 completed=1 failed=0 answers_written=1", logs)
            self.assertNotIn("omit-this-from-diagnostics", logs)

    def test_unreadable_sources_and_invalid_indices_are_explicit_scene_failures(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "input"
            fixtures = {
                "case-1-bad-index": (True, json.dumps(PROCESS_ROW)),
                "case-2-missing-source": (1, None),
                "case-3-malformed-source": (1, '{"invalid":'),
                "case-4-good": (1, json.dumps(PROCESS_ROW)),
            }
            for name, (ordinal, body) in fixtures.items():
                scene = inputs / name
                source = scene / "data" / "ecar.json"
                source.parent.mkdir(parents=True)
                if body is not None:
                    source.write_text(body + "\n", encoding="utf-8")
                index = {"opaque": {"filepath": "data/ecar.json", "linenumber": ordinal}}
                (scene / "Label_Index.json").write_text(json.dumps(index), encoding="utf-8")

            answer = root / "output"
            stderr = StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(run_contest(inputs, answer), 1)
            for name in fixtures:
                result = json.loads((answer / name / "predict.json").read_bytes())
                self.assertEqual(result["physical_id_set"], ["opaque"] if name == "case-4-good" else [])
            self.assertEqual((answer / "done.txt").read_bytes(), b"")
            logs = stderr.getvalue()
            self.assertIn("name='case-1-bad-index' status=failed stage=index error=invalid_ordinal", logs)
            self.assertIn("name='case-2-missing-source' status=failed stage=source_read error=FileNotFoundError", logs)
            self.assertIn("name='case-3-malformed-source' status=failed stage=source_read error=no_decodable_indexed_rows", logs)
            self.assertIn("run_end planned=4 completed=1 failed=3 answers_written=4", logs)

    def test_deduplicates_tactic_evidence_before_selecting_top_three(self):
        ids = {"one", "two", "three", "four"}
        detected = {"TA0002": [(2.0, "one"), (1.0, "one"), (0.8, "two"), (0.4, "three"), (0.2, "four")]}
        with patch("tracespec.contest.runner.detect_records", return_value=detected):
            result = predict([], ids)
        self.assertEqual(result["ta_physical_ids"], {"TA0002": ["one", "two", "three"]})
        self.assertEqual(set(result["physical_id_set"]), ids)
        with patch("tracespec.contest.runner.detect_records", return_value={"TA0002": [(1.0, "missing")]}):
            with self.assertRaisesRegex(ValueError, "outside the scenario index"):
                predict([], ids)
