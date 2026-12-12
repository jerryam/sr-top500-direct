"""Build the standalone Shadowrocket direct list (Python 3.12, stdlib only)."""

import argparse
import hashlib
import io
import json
import multiprocessing as mp
import os
import re
import tempfile
import urllib.request
from datetime import UTC, date, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
TRANCO = "https://tranco-list.eu"
REPO = "Loyalsoldier/v2ray-rules-dat"
MIN_LINES = {"direct-list": 100_000, "proxy-list": 25_000, "reject-list": 180_000, "gfw": 4_000}
# Only the supplied audit snapshot has known row counts. Live releases can change.
AUDIT_ROWS = {
    "5635N": {"direct-list": 108_689, "proxy-list": 27_456, "reject-list": 212_490, "gfw": 4_489}
}
REGEX_SECONDS = 5
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN = re.compile(rf"(?:{LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,58}}[a-z0-9])")
# Rule sources also contain single-label suffixes and private/non-public TLDs.
SOURCE_DOMAIN = re.compile(rf"(?:{LABEL}\.)*{LABEL}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected HTTP redirect")


def download(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": "sr-direct-list/1"})
    with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
        size = response.headers.get("Content-Length")
        data = response.read(limit + 1)
        if (response.status != 200 or not data or len(data) > limit
                or (size is not None and int(size) != len(data))):
            raise ValueError(f"invalid or incomplete response: {url}")
        return data


def read_file(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError(f"invalid file size: {path.name}")
    return data


def tranco_info(data, today):
    meta = json.loads(data)
    config = meta.get("configuration") if isinstance(meta, dict) else None
    list_id = meta.get("list_id") if isinstance(meta, dict) else None
    if (not isinstance(config, dict) or meta.get("available") is not True
            or meta.get("failed") is not False or config.get("isDailyList") is not True
            or not isinstance(list_id, str) or not re.fullmatch(r"[A-Z0-9]{4,8}", list_id)):
        raise ValueError("invalid or unavailable Tranco daily list")
    stamp = config.get("endDate")
    day = date.fromisoformat(str(stamp))
    if day.isoformat() != stamp or (today is not None and not 0 <= (today - day).days <= 3):
        raise ValueError("invalid, stale or future Tranco date")
    return list_id, stamp


def ranking(stream, top, snapshot=False):
    # Tranco plain CSV is strictly rank,domain. The snapshot may have a million rows.
    names = {}
    for rank in range(1, top + 1):
        row = stream.readline(270).decode("ascii")
        number, _, name = row.removesuffix("\n").removesuffix("\r").partition(",")
        name = name.lower()
        if (not row.endswith("\n") or number != str(rank) or len(name) > 253
                or not DOMAIN.fullmatch(name) or name in names):
            raise ValueError(f"invalid, duplicate or missing Tranco row {rank}")
        names[name] = None
    if not snapshot and stream.read(1):
        raise ValueError("unexpected extra Tranco rows")
    return list(names)


def local_list(filename, minimum):
    data = read_file(HERE / filename, 64_000)
    lines = data.decode("ascii").splitlines()
    names = set(lines)
    if (not data.endswith(b"\n") or len(names) < minimum or len(names) != len(lines)
            or any(len(d) > 253 or not DOMAIN.fullmatch(d) for d in names)):
        raise ValueError(f"incomplete, invalid or duplicate domains in {filename}")
    return names


def suffixes(domain):
    labels = domain.split(".")
    return (".".join(labels[i:]) for i in range(len(labels)))


def regex_hits(patterns, names):
    compiled = [re.compile(p, re.ASCII) for p in patterns]
    if any(p.search("") for p in compiled):
        raise ValueError("unsafe rule matching the empty string")
    return {d for d in names if any(p.search(d) for p in compiled)}


def matches(source, data, names, expected=None):
    rows = data.count(b"\n")
    if (not data.endswith(b"\n") or not MIN_LINES[source] <= rows <= 500_000
            or (expected is not None and rows != expected)):
        raise ValueError(f"incomplete or oversized {source}")
    plain, exact, patterns = set(), set(), set()
    for index, raw in enumerate(io.BytesIO(data), 1):
        line = raw.decode("ascii").removesuffix("\n").removesuffix("\r")
        if line.startswith("regexp:"):
            value, bucket = line[7:], patterns
            valid = 0 < len(value) <= 512 and value.isprintable() and len(patterns) < 512
        else:
            value = line.removeprefix("full:").lower()
            bucket = exact if line.startswith("full:") else plain
            valid = len(value) <= 253 and SOURCE_DOMAIN.fullmatch(value)
        if not valid or value in bucket:
            raise ValueError(f"invalid or duplicate {source} entry {index}")
        bucket.add(value)

    if patterns:
        # Python re has no deadline. Bound both compilation and search in a separate process.
        with mp.Pool(1) as worker:
            exact.update(worker.apply_async(regex_hits, (patterns, names)).get(REGEX_SECONDS))
    hits = {d: "DOMAIN" for d in names if d in exact}
    hits.update({d: "DOMAIN-SUFFIX" for d in names if not plain.isdisjoint(suffixes(d))})
    return hits


def select(names, legacy, covered, sources):
    keep, add = [], []
    for domain in names:
        if (domain.endswith(".cn") or not covered.isdisjoint(suffixes(domain))
                or domain in sources["gfw"] or domain in sources["reject-list"]):
            continue
        if domain in legacy:
            keep.append(f"DOMAIN-SUFFIX,{domain}")
        elif domain in sources["direct-list"] and domain not in sources["proxy-list"]:
            add.append(f"{sources['direct-list'][domain]},{domain}")
    return keep + add


def write_rules(output, rules):
    if not rules:
        raise ValueError("refusing to publish an empty list")
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=output.parent, delete=False)
    tmp = Path(stream.name)
    try:
        with stream:
            stream.write(("\n".join(rules) + "\n").encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        tmp.chmod(0o644)
        os.replace(tmp, output)
    finally:
        tmp.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top", type=int, choices=(500, 1000, 5000), default=500)
    parser.add_argument("--output", type=Path, default=Path("public/direct.list"))
    parser.add_argument("--snapshot", type=Path, help="replay a local snapshot without network access")
    args = parser.parse_args(argv)
    snapshot, top = args.snapshot, args.top
    legacy, covered = local_list("legacy.txt", 49), local_list("covered.txt", 65)
    if len(legacy) != 49:
        raise ValueError("expected exactly 49 legacy domains")

    blobs = {}
    if snapshot:
        meta = read_file(snapshot / "tranco-latest.json", 64_000)
        list_id, stamp = tranco_info(meta, None)
        with (snapshot / f"tranco-{list_id}.csv").open("rb") as stream:
            names = ranking(stream, top, snapshot=True)
        sha = "snapshot"
    else:
        meta = download(f"{TRANCO}/api/lists/date/latest", 64_000)
        list_id, stamp = tranco_info(meta, datetime.now(UTC).date())
        data = download(f"{TRANCO}/download/{list_id}/{top}", top * 270)
        names = ranking(io.BytesIO(data), top)
        commit = json.loads(download(f"https://api.github.com/repos/{REPO}/commits/release", 4_000_000))
        sha = commit.get("sha") if isinstance(commit, dict) else None
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("invalid release SHA")
        # The commit API lists changed files only. Verify their Git blob IDs when available.
        try:
            blobs = {file["filename"]: file["sha"] for file in commit.get("files", [])}
        except (KeyError, TypeError) as exc:
            raise ValueError("invalid release file metadata") from exc

    expected = AUDIT_ROWS.get(list_id, {}) if snapshot else {}
    sources = {}
    for source in MIN_LINES:
        filename = f"{source}.txt"
        data = (read_file(snapshot / filename, 12_000_000) if snapshot else
                download(f"https://raw.githubusercontent.com/{REPO}/{sha}/{filename}", 12_000_000))
        if filename in blobs:
            digest = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            if digest != blobs[filename]:
                raise ValueError(f"Git blob mismatch: {filename}")
        sources[source] = matches(source, data, names, expected.get(source))
    rules = select(names, legacy, covered, sources)
    if not top // 100 <= len(rules) <= top // 3:
        raise ValueError(f"suspicious output size: {len(rules)} for top {top}")
    write_rules(args.output, rules)
    print(f"Tranco {list_id} {stamp} top={top} release={sha} rules={len(rules)}")


if __name__ == "__main__":
    try:
        main()
    except mp.TimeoutError:
        raise SystemExit("rule regex timeout") from None
    except (ValueError, OSError, re.error) as exc:
        raise SystemExit(f"update failed: {exc}") from None
