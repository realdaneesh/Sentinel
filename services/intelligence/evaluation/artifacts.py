"""Strict JSON publication for local evaluation artifacts."""

from ntpath import isreserved
from pathlib import Path
import re

from ..dataset.artifacts import _expect_keys, read_json
from ..dataset.contract import digest, encode
from .protocol import PLAN_VERSION, REPORT_VERSION

ROOT = Path("ml-evaluations")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")
HASH = re.compile(r"[a-f0-9]{64}")


def _path(name, root):
    if type(name) is not str or not NAME.fullmatch(name) or isreserved(name):
        raise ValueError("Use one name under the evaluation root")
    path = root / name
    if any(candidate.is_symlink() or candidate.is_junction() for candidate in (path, root, *root.parents)):
        raise ValueError("Evaluation artifacts cannot cross redirects")
    return path


def verify_content(content, expected=None):
    if type(content) is not dict:
        raise ValueError("An evaluation artifact must be a JSON object")
    version = content.get("version")
    if version == PLAN_VERSION:
        _expect_keys(content, ("version", "input", "protocol", "thresholds", "selection",
                               "challenge_fingerprint", "fingerprint"))
    elif version == REPORT_VERSION:
        _expect_keys(content, ("version", "partition", "plan_fingerprint", "input", "result", "fingerprint"))
        if content["partition"] not in ("validation", "test", "challenge"):
            raise ValueError("Unexpected report population")
        if not HASH.fullmatch(content["plan_fingerprint"]):
            raise ValueError("Invalid linked plan fingerprint")
        if (content["partition"] != "challenge" and content["result"]["membership_fingerprint"]
                != content["input"]["membership_fingerprints"][content["partition"]]):
            raise ValueError("Report membership differs from the frozen partition")
    else:
        raise ValueError("Unsupported evaluation artifact version")
    fingerprint = content["fingerprint"]
    if (fingerprint != digest({key: val for key, val in content.items() if key != "fingerprint"})
            or (expected is not None and fingerprint != expected)):
        raise ValueError("Evaluation artifact fingerprint mismatch")
    return content


def publish(name: str, content: dict, *, root: Path = ROOT) -> None:
    verify_content(content)
    path = _path(name, root)
    root.mkdir(exist_ok=True)
    path.mkdir(exist_ok=False)
    for filename, payload in (("content.json", content),
                              ("manifest.json", {"version": content["version"], "fingerprint": content["fingerprint"]})):
        with (path / filename).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(encode(payload) + "\n")


def read(name: str, *, expected=None, root: Path = ROOT) -> dict:
    path = _path(name, root)
    if {file.name for file in path.iterdir()} != {"manifest.json", "content.json"}:
        raise ValueError("Incomplete or unexpected evaluation artifact files")
    files = [path / name for name in ("manifest.json", "content.json")]
    if any(file.is_symlink() or not file.is_file() for file in files):
        raise ValueError("Unexpected evaluation artifact file type")
    manifest, content = map(read_json, files)
    if manifest != {"version": content["version"], "fingerprint": content["fingerprint"]}:
        raise ValueError("Evaluation publication manifest mismatch")
    return verify_content(content, expected)
