import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

from rfc_scopes import ORIGINAL_RFCS, check_registration, load_scopes
from check_rfc_coverage import PREFIX, RFCS, check


def complete_report():
    return {
        "annotations": [
            {"source": "requirements.toml", "line": i + 1,
             "target_path": f"{PREFIX}{rfc}", "type": "SPEC"}
            for i, rfc in enumerate(RFCS)
        ],
        "specifications": {
            f"{PREFIX}{rfc}": {
                "requirements": [i],
                "sections": [{"lines": [[[[i], 0, "Required behavior."]]]}],
            }
            for i, rfc in enumerate(RFCS)
        },
        "refs": [{"spec": True, "citation": True, "test": True},
                 {"spec": True, "citation": True},
                 {"spec": True, "exception": True}],
    }


class CoverageGate(unittest.TestCase):
    def test_config_extracts_all_requested_rfcs_and_all_extension_sections(self):
        config = tomllib.loads((Path(__file__).parent / "duvet.toml").read_text())
        self.assertTrue(set(ORIGINAL_RFCS) <= set(RFCS))
        self.assertEqual(set(check_registration()), set(RFCS))
        self.assertEqual({s["source"] for s in config["specification"]},
                         {f"{PREFIX}{rfc}" for rfc in RFCS})
        patterns = {r["pattern"] for r in config["requirement"]}
        for rfc, scope in load_scopes().items():
            if scope["extraction"] == "manual":
                self.assertFalse(any(f"rfc{rfc}/" in pattern for pattern in patterns))
                continue
            sections = "section-3*" if scope["extraction"] == "section-3" else "*"
            self.assertIn(f"workbench/duvet/requirements/**/rfc{rfc}/{sections}.toml", patterns)
        # TFO uses manual extraction for a full operative ledger, including
        # algorithmic prose and appendix API clauses without BCP14 keywords.
        self.assertFalse(any("rfc7413/" in pattern for pattern in patterns))
        scope = load_scopes()[7413]
        self.assertEqual(scope["scope_kind"], "full-operative")
        self.assertEqual(scope["inventory"], "duvet/rfc7413-inventory.json")
        inventory = tomllib.loads((Path(__file__).parent / "rfc7413-additions.toml").read_text())
        self.assertTrue(inventory["spec"])
        self.assertTrue(all(s["target"].startswith((f"{PREFIX}7413#section-",
                                                   f"{PREFIX}7413#appendix-"))
                            for s in inventory["spec"]))
        self.assertIn("duvet/rfc*-additions.toml", patterns)
        self.assertIn("duvet/rfc*-todos.toml", patterns)

    def test_new_rfc_supplements_include_operative_algorithm_spans(self):
        # Keyword extraction truncates equations and misses operative prose.
        required = {
            9406: ("windowEnd", "rttSampleCount = 0", "lastRoundMinRTT = infinity",
                   "cwnd = cwnd + min(N, L * SMSS)", "CSS_GROWTH_DIVISOR",
                   "cssBaselineMinRtt = infinity", "that partial round counts",
                   "ssthresh = cwnd", "MIN_RTT_THRESH = 4 msec",
                   "L = infinity if paced, L = 8 if non-paced"),
            9438: ("unit of all times is seconds", "_segments_acked_",
                   "W     (t) = C * (t - K)", "1.5 * cwnd", "segments_acked",
                   "target - cwnd", "ssthresh =  flight_size", "1 + β",
                   "_K_ is set to 0", "_cwnd_prior = cwnd_", "undo_cwnd",
                   "application limited", "exponentially increases"),
        }
        for rfc, fragments in required.items():
            data = tomllib.loads((Path(__file__).parent /
                                  f"rfc{rfc}-additions.toml").read_text())
            quotes = [" ".join(s["quote"].split()) for s in data["spec"]]
            for spec in data["spec"]:
                self.assertTrue(spec["target"].startswith(f"{PREFIX}{rfc}#section-"))
                self.assertNotIn("level", spec)  # Do not invent BCP14 levels.
            for fragment in fragments:
                with self.subTest(rfc=rfc, fragment=fragment):
                    self.assertTrue(any(" ".join(fragment.split()) in q for q in quotes))

    def test_new_rfc_quotes_match_full_official_text_when_available(self):
        root = Path(__file__).resolve().parent.parent
        for rfc in (9406, 9438):
            text = root / f"workbench/hystart-rfcs/rfc{rfc}.txt"
            if not text.exists():
                self.skipTest("Local official RFC texts are not shipped with the repository")
            # Rejoin hyphenated words split across lines, such as RFC 9438's long-distance.
            official = " ".join(text.read_text(encoding="utf-8-sig").split()).replace("- ", "-")
            for suffix in ("additions", "todos"):
                data = tomllib.loads((root / f"duvet/rfc{rfc}-{suffix}.toml").read_text())
                for kind in ("spec", "TODO", "exception"):
                    for entry in data.get(kind, []):
                        with self.subTest(rfc=rfc, suffix=suffix, quote=entry["quote"][:80]):
                            self.assertIn(" ".join(entry["quote"].split()).replace("- ", "-"), official)

    def test_all_requested_rfcs_require_complete_spans_and_inventory(self):
        report = complete_report()
        summaries, errors = check(report)
        self.assertEqual(errors, [])
        self.assertEqual(set(summaries), {str(rfc) for rfc in RFCS})
        for key in report["specifications"]:
            for change in ("missing", "empty", "unmapped", "partial"):
                broken = copy.deepcopy(report)
                spec = broken["specifications"][key]
                if change == "missing":
                    del broken["specifications"][key]
                elif change == "empty":
                    spec["requirements"] = []
                elif change == "unmapped":
                    spec["sections"] = []
                else:
                    # Same line has both tested and untested quote fragments.
                    index = spec["requirements"][0]
                    spec["sections"][0]["lines"][0].append([[index], 1, "Missing assertion."])
                with self.subTest(rfc=key, change=change):
                    self.assertTrue(check(broken)[1])

    def test_wrapper_selects_ci_explicitly_and_preserves_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tools = root / "duvet"
            tools.mkdir()
            for name in ("rfc-report.sh", "duvet.toml", "check_rfc_coverage.py",
                         "rfc_scopes.py", "rfc-scopes.toml"):
                shutil.copyfile(Path(__file__).parent / name, tools / name)
            binaries = root / "store/0000-duvet-0.4.3/bin"
            binaries.mkdir(parents=True)
            texts = root / "store/rfc-texts"
            texts.mkdir()
            for n in (9293, 793):
                (texts / f"rfc{n}.txt").write_text(f"official {n}\n")
                (texts / f"rfc{n}.txt").chmod(0o444)
            specifications = root / "workbench/duvet/specifications/www.rfc-editor.org/rfc"
            specifications.mkdir(parents=True)
            (specifications / "rfc793.txt").write_text("prepared 793\n")
            duvet = binaries / "duvet"
            duvet.write_text(f"#!{sys.executable}\nimport json, pathlib, sys\n"
                             "pathlib.Path('argv.json').write_text(json.dumps(sys.argv[1:]))\n")
            duvet.chmod(0o755)
            report = root / "workbench/duvet/report.json"
            report.write_text(json.dumps(complete_report()))
            env = dict(os.environ, PATH=f"{binaries}:{os.environ['PATH']}", CI="0",
                       NTCP_RFC_TEXTS=str(texts))
            for override in ([], ["--ci", "false"], ["--ci=false"]):
                with self.subTest(override=override):
                    result = subprocess.run(["sh", str(tools / "rfc-report.sh"), *override],
                                            env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    arguments = json.loads((root / "argv.json").read_text())
                    expected = override or ["--ci", "true"]
                    self.assertEqual(arguments[-len(expected):], expected)
                    self.assertEqual(sum(a == "--ci" or a.startswith("--ci=")
                                         for a in arguments), 1)
                    # A missing specification gets the pinned download; a present one stays.
                    self.assertEqual((specifications / "rfc9293.txt").read_text(), "official 9293\n")
                    self.assertEqual((specifications / "rfc793.txt").read_text(), "prepared 793\n")
            # Only the dev shell's Duvet 0.4.3 runs.
            other = root / "other/bin"
            other.mkdir(parents=True)
            shutil.copy(duvet, other / "duvet")
            for broken in (dict(env, PATH=f"{other}:{os.environ['PATH']}"),
                           {k: v for k, v in env.items() if k != "NTCP_RFC_TEXTS"}):
                result = subprocess.run(["sh", str(tools / "rfc-report.sh")], env=broken,
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)

    def test_explicit_exception_and_unresolved_todo(self):
        report = complete_report()
        spec = report["specifications"][f"{PREFIX}9293"]
        spec["sections"][0]["lines"][0][0][1] = 2
        self.assertEqual(check(report)[1], [])
        self.assertEqual(check(report)[0]["9293"]["excepted"], 1)
        # A TODO remains a failure even if another annotation covers its text.
        report["annotations"].append({
            "source": "todos.toml", "line": 1,
            "target_path": f"{PREFIX}9293", "type": "TODO",
            "comment": "Needs validated adapter feedback before closure.",
        })
        summaries, errors = check(report)
        self.assertEqual(summaries["9293"]["todos"], 1)
        self.assertTrue(any("Needs validated adapter feedback before closure." in e
                            for e in errors))
        report["refs"].append({"spec": True, "citation": True, "test": True, "todo": True})
        spec["sections"][0]["lines"][0] = [[[0, len(RFCS)], 3, "Required behavior."]]
        summaries, errors = check(report)
        self.assertEqual(summaries["9293"]["uncovered"], 1)
        self.assertEqual(summaries["9293"]["untracked"], 0)
        self.assertEqual(summaries["9293"]["excepted"], 0)
        self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
