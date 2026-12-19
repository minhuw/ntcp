import copy
from collections import Counter, defaultdict
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

import check_annotation_inventory as audit
from historical_rfc import identity, prepare
from rfc_scopes import ORIGINAL_RFCS, PREFIX, ROOT, check_registration
from test_annotation_inventory import report_fixture, report_scopes


# Exact selected clauses are a review contract: synchronously narrowing a ledger,
# additions and source/test quotes cannot silently shrink the audited capability.
CONTRACT = {
    791: (23, 23, 0, "6cfb387fcecfc1b72f2f69343c5b6951b5d263d708162e2b5c66ab8f394f6265",
          "9809be48ffd9b1e7754ad54d2b4e59e21524ffa49ce7587998520551eec1ae51"),
    # Section 3.2.2's error restrictions, 3.2.2.1's unreachable codes,
    # 3.2.2.5's Parameter Problem origination/delivery and 3.2.2.6's Echo server.
    1122: (25, 24, 0, "9f526e6bebc868324fedb90aebbcf6e5b15c53fd373ca5d5ce1c2cdcd264e04f",
           "3030e84999b2601977503f372442df943a8e5c8f01ef19bae41f0222d097ea20"),
    6864: (7, 7, 0, "e00ff443857166e5b26deecfdc77a0a1c5ff17fc87a6a8c50b020ce7f4d516d9",
           "8749683e4e2f48d40169f0548bf25dac9186503ba9818e3e2513cdf752649524"),
}


# Closed together with the checked registration plan and the characterized UTC
# provider; their reasons must not keep the earlier caller-responsibility gaps.
T15_CLOSURES = ("791-record-capacity", "791-timestamp-capacity", "1122-timestamp-value")

# The capacity closures need assertions on encoded option bytes (4-octet
# address slots, the full pointer, zero or address/zero initialization, the
# fixed size) through the origin encoder production uses: the core encoder
# test and the example's real origin path. Planner results are not that
# evidence, so their test copies are exactly these tests, each exercising
# that encoder, rather than a count any planner-only test could satisfy.
ENCODED_AREA_TESTS = {
    ("crates/stacks/ntcp/src/ipv4_options.rs", "plan_initializes_fixed_size_area_before_origin_recording",
     ".encode_with("),
    ("crates/stacks/ntcp/examples/tun_echo.rs", "planned_origin_frames_carry_fixed_initialized_option_areas",
     "transmit_frames("),
}


def ledger(n):
    return json.loads((ROOT / f"duvet/rfc{n}-inventory.json").read_text())


class Ipv4Inventory(unittest.TestCase):
    def test_registration_scoped_status_and_exact_clause_contract(self):
        scopes = check_registration()
        self.assertTrue(set(ORIGINAL_RFCS) | {6191, 791, 1122, 6864, 3542, 8200, 826, 6056} <= set(scopes))
        for n, (total, covered, todos, text_hash, clauses_hash) in CONTRACT.items():
            with self.subTest(rfc=n):
                document, scope = ledger(n), scopes[n]
                self.assertEqual(scope["scope_kind"], "scoped-operative")
                self.assertEqual(scope["extraction"], "manual")
                self.assertEqual(scope["inventory"], f"duvet/rfc{n}-inventory.json")
                self.assertEqual(scope["document_status"], "Standards Track" if n == 6864 else "Internet Standard")
                for field in ("scope", "scope_kind", "document_status"):
                    self.assertEqual(document[field], scope[field])
                self.assertTrue(scope["scope"].startswith("SCOPED:"))
                self.assertIn("No full-document or full IPv4 host conformance", scope["scope"])
                self.assertIn("fragmentation/reassembly", scope["scope"])
                self.assertEqual(document["text_sha256"], text_hash)
                rows = [r for r in document["paragraphs"] if r["status"] != "context"]
                self.assertEqual(len(rows), total)
                # The rest are exceptions: RFC 1122's reassembly timeout range.
                self.assertEqual(Counter(r["status"] for r in rows),
                                 Counter(covered=covered, TODO=todos, exception=total - covered - todos))
                keys = sorted((r["section"], audit.norm(r["quote"])) for r in rows)
                self.assertEqual(audit.digest(json.dumps(keys, separators=(",", ":")).encode()), clauses_hash)
                specs = audit.toml_entries(ROOT / f"duvet/rfc{n}-additions.toml")
                dispositions = audit.toml_entries(ROOT / f"duvet/rfc{n}-todos.toml")
                self.assertEqual(Counter(audit.clause_key(r) for r in rows),
                                 Counter(audit.clause_key(r) for kind, r in specs if kind == "SPEC"))
                self.assertEqual(Counter((r["status"].upper(), audit.clause_key(r), r["reason"])
                                         for r in rows if r["status"] in ("TODO", "exception")),
                                 Counter((kind, audit.clause_key(r), r["reason"]) for kind, r in dispositions))

    def test_evidence_attaches_full_clauses_to_real_source_and_assertions(self):
        for n in CONTRACT:
            for row in ledger(n)["paragraphs"]:
                if row["status"] == "covered":
                    self.assertEqual(len(row["evidence"]), 2, row["id"])
                for index, evidence in enumerate(row.get("evidence", [])):
                    path, anchor = evidence.split("::", 1)
                    matches = [a for a in audit.source_annotations((ROOT / path).read_text())
                               if audit.clause_key(a) == audit.clause_key(row) and anchor in a["attached"]]
                    self.assertTrue(matches, (row["id"], evidence))
                    self.assertTrue(any(a["kind"] == ("CITATION" if index == 0 else "TEST") for a in matches))
                    if row["status"] == "TODO":
                        self.assertTrue(any(a["reason"] == row["reason"] for a in matches))
                    if index == 1:
                        self.assertTrue(any("assert" in a["attached"] for a in matches))

    def test_reassembly_timeout_range_is_a_recorded_linux_compatible_exception(self):
        # Native Networks hold IPv4 fragments 30 seconds, Linux's ipfrag_time:
        # no evidence is claimed and no source or test annotation cites it.
        row = next(r for r in ledger(1122)["paragraphs"] if r["id"] == "1122-reassembly-timeout-range")
        self.assertEqual((row["section"], row["status"]), ("3.3.2", "exception"))
        self.assertIn("between 60 seconds and 120 seconds", row["quote"])
        self.assertNotIn("evidence", row)
        for fact in ("Linux-compatible", "30 seconds", "ipfrag_time", "never set from the remaining TTL",
                     "any nonzero value", "RFC 8200 section 4.5"):
            self.assertIn(fact, row["reason"])
        for path in (ROOT / "crates").rglob("*.rs"):
            for annotation in audit.source_annotations(path.read_text()):
                self.assertNotEqual(audit.clause_key(annotation), audit.clause_key(row), str(path))

    def test_atomic_id_amendment_and_selected_gaps_are_explicit(self):
        for n in (791, 1122):
            row = next(r for r in ledger(n)["paragraphs"] if r["id"] == f"{n}-id-amendment")
            self.assertEqual(row["status"], "context")
            self.assertIn("RFC6864", row["reason"])
            self.assertIn("atomic", row["reason"])
        rows = {r["id"]: r for r in ledger(6864)["paragraphs"]}
        self.assertEqual(rows["6864-atomic-definition"]["quote"],
                         "Atomic datagrams: (DF==1)&&(MF==0)&&(frag_offset==0)")
        self.assertEqual(rows["6864-nonatomic-boundary"]["status"], "covered")
        self.assertEqual(next(r for r in ledger(1122)["paragraphs"]
                              if r["id"] == "1122-ttl-receive")["status"], "covered")
        for id, status in (("1122-options-pass", "covered"), ("1122-timestamp-destination", "covered"),
                           ("1122-timestamp-value", "covered")):
            self.assertEqual(next(r for r in ledger(1122)["paragraphs"] if r["id"] == id)["status"], status)
        parent = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-total-context")
        child = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-total")
        self.assertEqual(child["parent"], parent["id"])
        self.assertIn(audit.norm(child["quote"]), audit.norm(parent["quote"]))
        self.assertIn("whether they arrive whole or in fragments", parent["quote"])
        timebase = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-timestamp-timebase")
        self.assertIn("high order bit", timebase["quote"])
        self.assertEqual(timebase["status"], "covered")
        value = next(r for r in ledger(1122)["paragraphs"] if r["id"] == "1122-timestamp-value")
        self.assertIn("15 updates/second", value["reason"])
        self.assertIn("accuracy within a few minutes", value["reason"])
        for fact in ("ntcp-clock", "16 s phase limit", "at most 64 ms", "high-bit-marked",
                     "bounded characterization", "originates no IPv4 options"):
            self.assertIn(fact, value["reason"])
        self.assertEqual(value["evidence"], [
            "crates/adapters/ntcp-clock/src/lib.rs::pub fn sample(",
            "crates/adapters/ntcp-clock/src/tests.rs::fn actual_cadence_characterization()"])
        pp_recv = next(r for r in ledger(1122)["paragraphs"] if r["id"] == "1122-parameter-problem-receive")
        self.assertEqual(pp_recv["evidence"], [
            "crates/stacks/ntcp-host/src/lib.rs::fn dispatch_icmp(",
            "crates/adapters/ntcp-socket/src/runtime_icmp_tests.rs::fn packet_icmp_error_codes_notify_without_soft_abort_and_isolate_connections()"])
        self.assertIn("EPROTO", pp_recv["reason"])
        # Native refuses outgoing IPv4 options, so it records but never originates.
        self.assertIn("native at receive, originating no IPv4 options", timebase["reason"])
        for id, initialized in (("791-record-capacity", "zero-initialized"),
                                ("791-timestamp-capacity", "zero or address/zero pairs")):
            row = next(r for r in ledger(791)["paragraphs"] if r["id"] == id)
            self.assertEqual(row["status"], "covered")
            for fact in ("expected", "40-octet", "typed error", initialized, "never resizes",
                         "fixed for the connection", "low-level caller contracts"):
                self.assertIn(fact, row["reason"])
            # Address width, full pointer, initialization and fixed size are
            # asserted on the encoded area, not inferred from planner success.
            self.assertEqual(row["evidence"], [
                "crates/stacks/ntcp/src/ipv4_options.rs::pub struct Ipv4RegistrationPlan {",
                "crates/stacks/ntcp/src/ipv4_options.rs::fn plan_initializes_fixed_size_area_before_origin_recording()"])
        for id in T15_CLOSURES:
            row = next(r for n in (791, 1122) for r in ledger(n)["paragraphs"] if r["id"] == id)
            for gap in ("T15", "TODO", "caller responsibility"):
                self.assertNotIn(gap, row["reason"])
        copied = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-option-copied")
        for fact in ("LSRR (131)", "SSRR (137)", "same-length", "differing recorded route entries"):
            self.assertIn(fact, copied["reason"])
        reassembly_key = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-reassembly-key")
        self.assertNotIn("arrival context", reassembly_key["reason"])
        self.assertIn("(source, destination, protocol, identification)", reassembly_key["reason"])
        self.assertIn("only IPv6 link-local", reassembly_key["reason"])
        dont_frag = next(r for r in ledger(791)["paragraphs"] if r["id"] == "791-dont-fragment")
        for fact in ("owner-disabled IPv4 route", "clears_dont_fragment", "DiscoveryDisabled", "lease_df_clear"):
            self.assertIn(fact, dont_frag["reason"])
        honor_df = rows["6864-honor-df"]
        for fact in ("IP_PMTUDISC_DONT", "Owner::df_cleared", "runtime_egress.rs",
                     "runtime_managed_io_tests.rs", "not directly exercised by that test"):
            self.assertIn(fact, honor_df["reason"])
        self.assertNotIn("keeping DF=1 on PLPMTUD probes and verified by", honor_df["reason"])
        egress_citations = [
            a for a in audit.source_annotations((ROOT / "crates/adapters/ntcp-socket/src/runtime_egress.rs").read_text())
            if audit.clause_key(a) == audit.clause_key(honor_df)
            and a["kind"] == "CITATION"
            and "pub(super) fn df_cleared(" in a["attached"]
        ]
        self.assertTrue(egress_citations, "6864-honor-df must cite Owner::df_cleared for IP_PMTUDISC_DONT")
        rfc1071_specs = [row for kind, row in audit.toml_entries(ROOT / "duvet/rfc1071-additions.toml") if kind == "SPEC"]
        grouping = next(r for r in rfc1071_specs if "even/odd assignment of bytes" in r["quote"])
        self.assertEqual(grouping["target"], f"{PREFIX}1071#section-2")

    def test_all_partial_ipv4_source_and_test_copies_keep_canonical_reasons(self):
        rows = [row for n in (791, 1122) for row in ledger(n)["paragraphs"]]
        partial = {audit.clause_key(row): row for row in rows if row["status"] == "TODO"}
        closed = {audit.clause_key(row): row["id"] for row in rows if row["id"] in T15_CLOSURES}
        self.assertEqual(set(closed.values()), set(T15_CLOSURES))
        seen, kinds, tests = Counter(), defaultdict(Counter), defaultdict(set)
        for path in (ROOT / "crates").rglob("*.rs"):
            for annotation in audit.source_annotations(path.read_text()):
                key = audit.clause_key(annotation)
                if key in partial:
                    self.assertEqual(annotation["reason"], partial[key]["reason"], str(path))
                    seen[key] += 1
                if key in closed:
                    # A closed obligation's copies carry no retained gap.
                    self.assertEqual(annotation["reason"], "", str(path))
                    kinds[closed[key]][annotation["kind"]] += 1
                    if annotation["kind"] == "TEST":
                        attached = annotation["attached"]
                        test = re.search(r"#\[test\]\s*fn (\w+)\(", attached)
                        self.assertTrue(test and "assert" in attached, (closed[key], str(path)))
                        tests[closed[key]].add((str(path.relative_to(ROOT)), test[1], attached))
        self.assertEqual(set(seen), set(partial))
        self.assertTrue(all(count >= 2 for count in seen.values()))
        # Every closed copy is complete: implementation and asserting tests.
        for id in T15_CLOSURES:
            self.assertGreaterEqual(kinds[id]["CITATION"], 1, id)
        for id in ("791-record-capacity", "791-timestamp-capacity"):
            found = {(path, name) for path, name, _ in tests[id]}
            self.assertEqual(found, {(path, name) for path, name, _ in ENCODED_AREA_TESTS}, id)
            for path, name, call in ENCODED_AREA_TESTS:
                attached = next(a for p, n, a in tests[id] if (p, n) == (path, name))
                self.assertIn(call, attached, (id, name))
        # The value rule: the core write contract, the provider crate's
        # recorded and actual facts, and embedding recording, each with at
        # least one asserting test of its own.
        origins = {
            "core": ("crates/stacks/ntcp/src/",),
            "clock": ("crates/adapters/ntcp-clock/",),
            "embedding": ("crates/stacks/ntcp/examples/", "crates/adapters/ntcp-socket/"),
        }
        for origin, prefixes in origins.items():
            self.assertTrue(any(path.startswith(prefixes) for path, _, _ in tests["1122-timestamp-value"]),
                            origin)


class HistoricalPublication(unittest.TestCase):
    def setUp(self):
        workbench = ROOT / "workbench"
        if not workbench.exists():
            workbench.mkdir()
            # Cleanups run last-registered first: this one after the temporary directory's.
            self.addCleanup(workbench.rmdir)
        temporary = tempfile.TemporaryDirectory(dir=ROOT / "workbench")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "duvet").mkdir()

    def book(self):
        return (b"RFC: 791\n\n              INTERNET PROTOCOL\n\n              September 1981\n"
                b"\f\nSeptember 1981\n              Internet Protocol\n\n"
                b"              1. INTRODUCTION\n\nBody must remain.\n\n     [Page i]  \n"
                b"\f\nSeptember 1981\n              Internet Protocol\nIntroduction\n\n"
                b"1.1. Motivation\n\nRequired behavior and its qualification.\n"
                b"\nInternet Protocol\nSeptember 1981\nIntroduction\n"
                b"Substantive body [Page iii]\n     [Page 1]  \n")

    def metadata(self):
        return {"doc_id": "RFC791", "source": "Legacy", "doi": "10.17487/RFC791",
                "title": "Internet Protocol", "pub_date": "September 1981",
                "pub_status": "INTERNET STANDARD", "status": "INTERNET STANDARD"}

    def test_legacy_identity_and_metadata_are_independently_bound(self):
        raw, metadata = self.book(), self.metadata()
        self.assertTrue(identity(raw, 791))
        self.assertFalse(identity(raw, 1122))
        self.assertEqual(audit.validate_legacy_metadata(791, raw, metadata), "Internet Standard")
        for key, value in (("doc_id", "RFC1122"), ("doi", "10.17487/RFC1122"),
                           ("source", "unknown"), ("title", "Different publication"),
                           ("pub_date", "October 1989"), ("pub_date", ""), ("pub_status", "EXPERIMENTAL"),
                           ("status", "EXPERIMENTAL")):
            changed = {**metadata, key: value}
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.validate_legacy_metadata(791, raw, changed)
        self.assertFalse(identity(raw + b"\nRFC1122             Other document\n", 791))
        self.assertFalse(identity(raw + b"\nRFC: 1122\n", 791))
        self.assertFalse(identity(b"RFC1122             Missing publication identity\n", 1122))
        with self.assertRaises(ValueError):
            audit.validate_legacy_metadata(791, raw.replace(b"RFC: 791", b"RFC: 1122"), metadata)
        # Legacy Informational publications (e.g. RFC 1071) carry UNKNOWN pub_status + INFORMATIONAL status.
        raw_info = b"Request for Comments: 1071\nSeptember 1988\n\nComputing the Internet Checksum\n"
        meta_info = {"doc_id": "RFC1071", "source": "Legacy", "doi": "10.17487/RFC1071",
                     "title": "Computing the Internet checksum", "pub_date": "September 1988",
                     "pub_status": "UNKNOWN", "status": "INFORMATIONAL"}
        self.assertEqual(audit.validate_legacy_metadata(1071, raw_info, meta_info), "Informational")
        # Early unnumbered underlined RFCs (e.g. RFC 768) identify via "RFC NNN  " and number headings idempotently.
        raw_768 = (b"RFC 768                                                        J. Postel\n"
                   b"                                                          28 August 1980\n\n"
                   b"Introduction\n------------\n\nUDP body.\n\nPostel [page 1]\n\f\n"
                   b"28 Aug 1980\nRFC 768  User Datagram Protocol\nFields\n\nFields\n------\n\nLength is 8.\n")
        self.assertTrue(identity(raw_768, 768))
        prep_768 = prepare(raw_768)
        self.assertEqual(prepare(prep_768), prep_768)
        secs_768 = audit.official_sections(raw_768)
        self.assertEqual({s for s in secs_768 if s.startswith("section-")}, {"section-1", "section-2"})
        self.assertIn("Length is 8.", secs_768["section-2"])

    def test_book_furniture_and_heading_whitespace_preserve_substantive_text(self):
        raw = self.book()
        prepared = prepare(raw).decode()
        self.assertIn("\n1. INTRODUCTION\n", prepared)
        self.assertNotIn("[Page i]", prepared)
        self.assertNotIn("[Page 1]", prepared)
        self.assertIn("Substantive body [Page iii]", prepared)
        # Identical words inside the body are substantive, not page furniture.
        self.assertIn("Internet Protocol\nSeptember 1981\nIntroduction", prepared)
        sections = audit.official_sections(raw)
        self.assertEqual(sections["section-1"], "Body must remain.")
        self.assertIn("Required behavior and its qualification.", sections["section-1.1"])
        # A title at a page edge without the publication header pair survives.
        no_header = raw + b"\f\nIntroduction\n\nThis is substantive.\n"
        self.assertIn("Introduction\n\nThis is substantive.", prepare(no_header).decode())
        self.assertEqual(prepare(prepare(raw)), prepare(raw))

    def test_indented_hierarchy_does_not_promote_references_or_toc(self):
        raw = (b"Request for Comments: 1122\nOctober 1989\n\n1. INTRODUCTION\n\n"
               b"\f\nRFC1122             INTRODUCTION       October 1989\n\n"
               b"   1.1  Architecture\n\n      1.1.1  Hosts\n\n"
               b"            See Section\n            3.3.4 below.\n\n"
               b"            IEEE\n            802.3 frames are substantive.\n\n"
               b"   2.1  Contents ............ 21\n\n"
               b"2. LINK LAYER\n\n   2.1  Introduction\n\nRequired clause.\n")
        sections = audit.official_sections(raw)
        self.assertEqual({s for s in sections if s.startswith("section-")},
                         {"section-1", "section-1.1", "section-1.1.1", "section-2", "section-2.1"})
        self.assertIn("3.3.4 below.", sections["section-1.1.1"])
        self.assertIn("802.3 frames are substantive.", sections["section-1.1.1"])
        self.assertNotIn("RFC1122", sections["section-1.1.1"])

    def test_indented_gap_heading_prepares_rfc1071_section_2_without_touching_appendix(self):
        raw = (b"Request for Comments: 1071\nSeptember 1988\n\n"
               b"Status of This Memo\n\n   Informational.\n\n"
               b"1.  Introduction\n\n   Outline text.\n\n"
               b"     2.  Calculating the Checksum\n\n"
               b"   (A)  Commutative and Associative\n\n"
               b"        As long as the even/odd assignment of bytes is respected.\n\n"
               b"3. Numerical Examples\n\n   Example text.\n\n"
               b"4.  Implementation Examples\n\n   Code text.\n\n"
               b"     2.      The Current TCP Checksum Function\n\n   IEN-45 text.\n")
        prepared = prepare(raw)
        self.assertEqual(prepare(prepared), prepared)
        self.assertIn(b"\n2.  Calculating the Checksum\n", prepared)
        self.assertIn(b"\n     2.      The Current TCP Checksum Function\n", prepared)
        sections = audit.official_sections(raw)
        self.assertIn("even/odd assignment of bytes", sections["section-2"])
        self.assertNotIn("even/odd assignment of bytes", sections["section-1"])
        self.assertIn("IEN-45 text.", sections["section-4"])

    def test_rfc_report_refreshes_stale_unprepared_rfc1071_cache(self):
        raw = (b"Request for Comments: 1071\nSeptember 1988\n\n"
               b"Status of This Memo\n\n   Informational.\n\n"
               b"1.  Introduction\n\n   Outline text.\n\n"
               b"     2.  Calculating the Checksum\n\n"
               b"   (A)  Commutative and Associative\n\n"
               b"        As long as the even/odd assignment of bytes is respected.\n\n"
               b"3. Numerical Examples\n\n   Example text.\n")
        self.assertNotEqual(prepare(raw), raw)
        for name in ("rfc-report.sh", "duvet.toml", "historical_rfc.py"):
            shutil.copyfile(ROOT / "duvet" / name, self.root / "duvet" / name)
        binaries = self.root / "store/0000-duvet-0.4.3/bin"
        binaries.mkdir(parents=True)
        duvet = binaries / "duvet"
        duvet.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
        duvet.chmod(0o755)
        texts = self.root / "store/rfc-texts"
        texts.mkdir(parents=True)
        (texts / "rfc1071.txt").write_bytes(raw)
        (texts / "rfc1071.txt").chmod(0o444)
        specs = self.root / "workbench/duvet/specifications/www.rfc-editor.org/rfc"
        specs.mkdir(parents=True)
        stale = specs / "rfc1071.txt"
        stale.write_bytes(raw)
        stale.chmod(0o444)
        env = dict(os.environ, PATH=f"{binaries}:{os.environ['PATH']}", NTCP_RFC_TEXTS=str(texts))
        result = subprocess.run(
            ["sh", str(self.root / "duvet/rfc-report.sh"), "--generate-only", "--ci", "false"],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(stale.read_bytes(), prepare(raw))
        self.assertIn(b"\n2.  Calculating the Checksum\n", stale.read_bytes())

    def test_generate_refreshes_readonly_stale_rfc1071_cache(self):
        raw = (b"Request for Comments: 1071\nSeptember 1988\n\n"
               b"Status of This Memo\n\n   Informational.\n\n"
               b"1.  Introduction\n\n   Outline text.\n\n"
               b"     2.  Calculating the Checksum\n\n"
               b"   (A)  Commutative and Associative\n\n"
               b"        As long as the even/odd assignment of bytes is respected.\n\n"
               b"3. Numerical Examples\n\n   Example text.\n")
        self.assertNotEqual(prepare(raw), raw)
        current_raw = self.book()
        specs = self.root / "workbench/duvet/specifications/www.rfc-editor.org/rfc"
        specs.mkdir(parents=True)
        stale = specs / "rfc1071.txt"
        stale.write_bytes(raw)
        stale.chmod(0o444)
        unchanged = specs / "rfc791.txt"
        unchanged.write_bytes(prepare(current_raw))
        unchanged.chmod(0o444)
        report_path = self.root / audit.REPORT

        def runner(args, **kwargs):
            self.assertEqual(stale.read_bytes(), prepare(raw))
            self.assertEqual(unchanged.read_bytes(), prepare(current_raw))
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text('{"refreshed": true}')
            return subprocess.CompletedProcess(args, 0, b"", b"")

        result = audit.generate(self.root, {1071: raw, 791: current_raw}, runner=runner)
        self.assertEqual(result, {"refreshed": True})
        self.assertEqual(stale.read_bytes(), prepare(raw))
        self.assertIn(b"\n2.  Calculating the Checksum\n", stale.read_bytes())
        self.assertEqual(unchanged.read_bytes(), prepare(current_raw))

    def test_historical_fetch_records_raw_text_and_metadata_provenance(self):
        raw, metadata = self.book(), self.metadata()
        calls = []
        def opener(request, timeout):
            calls.append((request.full_url, timeout))
            payload = json.dumps(metadata).encode() if request.full_url.endswith(".json") else raw
            response = io.BytesIO(payload)
            response.geturl = lambda: request.full_url
            response.headers = {}
            return response
        audit.fetch_official(791, self.root, opener)
        provenance = json.loads((self.root / "rfc791.provenance.json").read_text())
        self.assertEqual((self.root / "rfc791.txt").read_bytes(), raw)
        self.assertEqual(provenance["sha256"], audit.digest(raw))
        self.assertEqual(provenance["publication_metadata"]["sha256"], audit.digest(json.dumps(metadata).encode()))
        self.assertEqual(calls, [(PREFIX + "791.txt", 30), (PREFIX + "791.json", 30)])
        metadata["doc_id"] = "RFC1122"
        with self.assertRaisesRegex(ValueError, "3 bounded requests"):
            audit.fetch_official(791, self.root, opener)
        raw = raw.replace(b"RFC: 791", b"RFC: 1122")
        with self.assertRaisesRegex(ValueError, "requested official text"):
            audit.fetch_official(791, self.root, opener)

    def test_historical_report_retains_full_sections_and_rejects_erased_text(self):
        report, entries, texts = report_fixture(self.root)
        raw = self.book().replace(b"Required behavior and its qualification.", b"Required behavior.")
        texts[791] = raw
        spec = report["specifications"][PREFIX + "791"]
        required = spec["sections"][0]["lines"][0]
        # Existing synthetic evidence points at section 1; retain its full text
        # and add all the historical section's other substantive text.
        raw = raw.replace(b"Body must remain.", b"Required behavior. Body must remain.")
        texts[791] = raw
        sections = audit.official_sections(raw)
        spec["sections"] = [{"id": "section-1", "lines": [required, "Body must remain."]},
                            {"id": "section-1.1", "lines": [sections["section-1.1"]]}]
        audit.validate_report(report, report_scopes(), entries, texts, root=self.root)
        for mutate in (lambda s: s["sections"].pop(),
                       lambda s: s["sections"][0]["lines"].pop(),
                       lambda s: s["sections"][1].update(lines=["Required behavior."])):
            broken = copy.deepcopy(report)
            mutate(broken["specifications"][PREFIX + "791"])
            with self.assertRaises(ValueError):
                audit.validate_report(broken, report_scopes(), entries, texts, root=self.root)

    def test_missing_or_narrowed_selected_requirement_fails(self):
        report, entries, texts = report_fixture(self.root)
        scopes = report_scopes()
        for n in CONTRACT:
            index = next(i for i, (_, _, row) in enumerate(entries) if row["target"] == PREFIX + str(n) + "#section-1")
            for change in ("missing", "narrowed"):
                changed = copy.deepcopy(entries)
                if change == "missing":
                    changed.pop(index)
                else:
                    changed[index][2]["quote"] = "Required"
                with self.subTest(rfc=n, change=change), self.assertRaises(ValueError):
                    audit.validate_report(report, scopes, changed, texts, root=self.root)
            document = ledger(n)
            rows = document["paragraphs"]
            row = next(r for r in rows if r["status"] != "context")
            row["quote"] = row["quote"].rsplit(" ", 1)[0]
            keys = sorted((r["section"], audit.norm(r["quote"])) for r in rows if r["status"] != "context")
            self.assertNotEqual(audit.digest(json.dumps(keys, separators=(",", ":")).encode()), CONTRACT[n][4])

    def test_changed_ipv4_source_and_test_quotes_cannot_use_fuzzy_report_mapping(self):
        report, entries, texts = report_fixture(self.root)
        source = self.root / "source.rs"
        original = source.read_text()
        for kind in ("CITATION", "TEST"):
            annotation = next(a for a in report["annotations"]
                              if a["target_path"] == PREFIX + "791" and a["type"] == kind)
            for changed in ("Required behavioX.", "Required"):
                lines = original.splitlines()
                lines[annotation["line"] + 1] = "//# " + changed
                source.write_text("\n".join(lines) + "\n")
                with self.subTest(kind=kind, quote=changed), self.assertRaises(ValueError):
                    audit.validate_report(report, report_scopes(), entries, texts, root=self.root)
        source.write_text(original)


if __name__ == "__main__":
    unittest.main()
