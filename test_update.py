"""Network-free policy, input validation and publication checks."""

import io
import json
import os
import re
import tempfile
import unittest
from contextlib import chdir, redirect_stdout
from datetime import UTC, date, datetime
from pathlib import Path
from unittest.mock import patch

import update


SMALL = dict.fromkeys(update.MIN_LINES, 1)


def metadata(day="2020-01-01", **changes):
    doc = {"list_id": "A1234", "available": True, "failed": False,
           "download": "https://wrong.invalid/ignore-me",
           "configuration": {"isDailyList": True, "endDate": day}}
    return json.dumps(doc | changes).encode()


class InputTests(unittest.TestCase):
    def test_health_id_and_freshness(self):
        today = date(2020, 1, 4)
        self.assertEqual(update.tranco_info(metadata(), today), ("A1234", "2020-01-01"))
        for doc in (metadata("2019-12-31"), metadata("2020-01-05"), metadata("not-a-date"),
                    metadata(list_id="../evil"), metadata(list_id=12345), metadata(available=1),
                    metadata(failed=True), metadata(configuration={"isDailyList": False}), b"[]"):
            with self.subTest(doc=doc), self.assertRaises(ValueError):
                update.tranco_info(doc, today)

    def test_rank_order_duplicate_domain_validation_and_cutoff(self):
        first = b"1,ONE.test\r\n"
        for row in (b"", b"3,two.test\n", b"2,one.test\n", b"2,ok.test,extra\n",
                    b"2,-bad.test\n", b"2,a..test\n", b"2,127.0.0.1\n", b"2,bad.test",
                    b"2,\xff.test\n", b"2," + b"a" * 64 + b".test\n"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                update.ranking(io.BytesIO(first + row), 2)
        data = first + b"2,two.test\n"
        self.assertEqual(update.ranking(io.BytesIO(data), 1, snapshot=True), ["one.test"])
        with self.assertRaises(ValueError):
            update.ranking(io.BytesIO(data), 1)

    def test_http_errors_short_empty_or_oversized(self):
        for status, data, size in ((206, b"x", "1"), (200, b"xy", "3"),
                                   (200, b"", None), (200, b"abc", None)):
            response = io.BytesIO(data)
            response.status, response.headers = status, {"Content-Length": size}
            with self.subTest(data=data), patch("urllib.request.build_opener") as opener:
                opener.return_value.open.return_value = response
                with self.assertRaises(ValueError):
                    update.download("https://example.invalid/", 2)
                self.assertGreater(opener.return_value.open.call_args.kwargs["timeout"], 0)

    def test_short_source_and_local_policy(self):
        with self.assertRaises(ValueError):
            update.matches("gfw", b"tiny.test\n", [])
        for data in (b"", b"partial.test", b"UPPER.test\n", b"a.test\na.test\n", b"a.test,DIRECT\n"):
            with patch.object(update, "read_file", return_value=data), self.assertRaises(ValueError):
                update.local_list("legacy.txt", 1)


@patch.dict(update.MIN_LINES, SMALL)
class RuleTests(unittest.TestCase):
    def test_suffix_boundaries_exact_and_regex_scope(self):
        names = ["shop.test", "a.b.shop.test", "notshop.test", "a.only.test", "only.test",
                 "r1.test", "x.r1.test", "foo.other"]
        data = b"SHOP.test\nfull:only.test\nregexp:^r[0-9]\\.test$\nother\n"
        self.assertEqual(update.matches("direct-list", data, names), {
            "shop.test": "DOMAIN-SUFFIX", "a.b.shop.test": "DOMAIN-SUFFIX",
            "only.test": "DOMAIN", "r1.test": "DOMAIN", "foo.other": "DOMAIN-SUFFIX"})

    def test_exclusions_override_legacy_and_proxy_only_blocks_new_domains(self):
        names = ["new.test", "x.covered.test", "covered.test", "old.cn", "old.test",
                 "sub.old.test", "a.bad.test", "tracker.test", "proxy.test", "unknown.test"]
        legacy = {"old.test", "offlist.test", "a.bad.test", "tracker.test", "old.cn", "covered.test"}
        inputs = {"direct-list": b"full:new.test\nproxy.test\ncovered.test\n",
                  "gfw": b"bad.test\n", "reject-list": b"full:tracker.test\n",
                  "proxy-list": b"old.test\nproxy.test\n"}
        sources = {key: update.matches(key, data, names) for key, data in inputs.items()}
        self.assertEqual(update.select(names, legacy, {"covered.test"}, sources),
                         ["DOMAIN-SUFFIX,old.test", "DOMAIN,new.test"])

    def test_rule_validation_and_regex_deadline(self):
        for data in (b"a.test", b"a.test\nA.test\n", b"keyword:bad\n", b"full:\n", b"regexp:\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                update.matches("reject-list", data, [])
        with self.assertRaises(re.error):
            update.matches("gfw", b"regexp:[\n", ["ok.test"])
        with self.assertRaises(ValueError):
            update.matches("direct-list", b"regexp:.*\n", ["ok.test"])
        with patch.object(update, "REGEX_SECONDS", 0.2), self.assertRaises(update.mp.TimeoutError):
            update.matches("proxy-list", b"regexp:^(a+)+$\n", ["a" * 63 + ".test"])


@patch.dict(update.MIN_LINES, SMALL)
class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.root / "public/direct.list"
        self.rows = b"".join(f"{i},s{i}.test\n".encode() for i in range(1, 501))
        self.lists = {f"{key}.txt": b"never.test\n" for key in SMALL}
        self.lists["direct-list.txt"] = b"".join(f"s{i}.test\n".encode() for i in range(1, 7))
        self.enterContext(chdir(self.root))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_defaults_and_single_pinned_release(self):
        sha = "a" * 40
        raw = f"https://raw.githubusercontent.com/{update.REPO}/{sha}/"
        replies = {f"{update.TRANCO}/api/lists/date/latest": metadata(datetime.now(UTC).date().isoformat()),
                   f"{update.TRANCO}/download/A1234/500": self.rows,
                   f"https://api.github.com/repos/{update.REPO}/commits/release": json.dumps({"sha": sha}).encode()}
        replies.update({raw + key: value for key, value in self.lists.items()})
        with patch.object(update, "download", side_effect=lambda url, limit: replies.pop(url)):
            update.main([])
        self.assertFalse(replies)
        self.assertEqual(self.output.read_bytes(), b"".join(
            f"DOMAIN-SUFFIX,s{i}.test\n".encode() for i in range(1, 7)))
        if os.name == "posix":
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o644)

    def test_bad_release_or_blob_preserves_file(self):
        path = self.root / "direct.list"
        path.write_bytes(b"old")
        for commit in ({"sha": "../not-a-sha"}, {"sha": "a" * 40, "files": [
                {"filename": "direct-list.txt", "sha": "b" * 40}]}):
            replies = [metadata(datetime.now(UTC).date().isoformat()), self.rows,
                       json.dumps(commit).encode(), self.lists["direct-list.txt"]]
            with patch.object(update, "download", side_effect=replies), self.assertRaises(ValueError):
                update.main(["--output", str(path)])
            self.assertEqual(path.read_bytes(), b"old")

    def test_whole_line_truncation_of_known_snapshot_preserves_file(self):
        self.output.parent.mkdir()
        self.output.write_bytes(b"old")
        (self.root / "tranco-latest.json").write_bytes(metadata(list_id="5635N"))
        (self.root / "tranco-5635N.csv").write_bytes(self.rows)
        for name, data in self.lists.items():
            (self.root / name).write_bytes(data)
        counts = {key: self.lists[key + ".txt"].count(b"\n") for key in SMALL}
        counts["gfw"] += 1
        with patch.dict(update.AUDIT_ROWS, {"5635N": counts}), self.assertRaisesRegex(ValueError, "gfw"):
            update.main(["--snapshot", str(self.root)])
        self.assertEqual(self.output.read_bytes(), b"old")

    def test_replay_old_snapshot_abort_on_bad_input_empty_result_or_replace_failure(self):
        files = {"tranco-latest.json": metadata(), "tranco-A1234.csv": self.rows, **self.lists}
        for name, data in files.items():
            (self.root / name).write_bytes(data)
        self.enterContext(patch.object(update, "download", side_effect=AssertionError("offline")))
        args = ["--snapshot", str(self.root)]
        update.main(args)
        old = self.output.read_bytes()
        self.assertEqual(len(old.splitlines()), 6)
        for name, bad in (("tranco-A1234.csv", self.rows[:-1]), ("gfw.txt", b""),
                          ("reject-list.txt", b"bad.test"), ("direct-list.txt", b"offlist.test\n")):
            (self.root / name).write_bytes(bad)
            with self.subTest(name=name), self.assertRaises(ValueError):
                update.main(args)
            self.assertEqual(self.output.read_bytes(), old)
            (self.root / name).write_bytes(files[name])
        with patch.object(os, "replace", side_effect=PermissionError) as replace, self.assertRaises(OSError):
            update.write_rules(self.output, ["DOMAIN,other.test"])
        self.assertEqual(replace.call_args.args[0].resolve().parent, self.output.parent)
        self.assertEqual(self.output.read_bytes(), old)
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])


if __name__ == "__main__":
    unittest.main()
