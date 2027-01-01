"""Tests for checking Python packages."""

import asyncio
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import zipfile

from packaging.specifiers import SpecifierSet
from packaging.tags import Tag

sys.path.insert(
    0, str(Path(__file__).parents[1] / "custom_components" / "marketplace_insights")
)

import packages  # noqa: E402
import scanner  # noqa: E402


def wheel(name, version, code="", requires=()):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"{name}/__init__.py", code)
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}"]
        lines += [f"Requires-Dist: {item}" for item in requires]
        archive.writestr(f"{name}-{version}.dist-info/METADATA", "\n".join(lines) + "\n")
    return f"{name}-{version}-py3-none-any.whl", buffer.getvalue()


def sdist(name, version, files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path, text in files.items():
            info = tarfile.TarInfo(f"{name}-{version}/{path}")
            info.size = len(text)
            archive.addfile(info, io.BytesIO(text.encode()))
    return f"{name}-{version}.tar.gz", buffer.getvalue()


class PyPI:
    def __init__(self, *files, **extra):
        self.files, self.extra, self.fetched = dict(files), extra, []

    async def fetch(self, url, headers, limit):
        self.fetched.append(url)
        if url.startswith(packages.PYPI):
            name = url.removeprefix(packages.PYPI).strip("/")
            found = [
                {"filename": f, "url": f"https://f/{f}", "size": len(c),
                 "hashes": {"sha256": hashlib.sha256(c).hexdigest()}, **self.extra.get(f.split("-")[1], {})}
                for f, c in self.files.items() if f.split("-")[0] == name
            ]
            return json.dumps({"files": found}).encode() if found else None
        return self.files.get(url.removeprefix("https://f/"))


def check(pypi, *requirements, installed=None, built_in=(), constraints=None, compare=False):
    environment = packages.Environment(
        "3.14.2", [Tag("py3", "none", "any")], installed or {}, set(built_in), constraints or {}
    )
    checker = packages.PackageChecker(pypi.fetch, asyncio.to_thread)
    found = asyncio.run(checker.check(list(requirements), environment, compare=compare))
    return {item["name"]: item for item in found}


def test_newest_fitting_version_and_what_it_needs() -> None:
    pypi = PyPI(
        wheel("a", "1.0"), wheel("a", "2.0", "import os\nos.system('x')", ["b>=1", "c; extra == 'x'", "d; extra == 'y'"]),
        wheel("a", "3.0"), wheel("a", "2.5b1"), wheel("b", "1.0"), wheel("c", "1.0"),
    )
    found = check(pypi, "a[x]<3")
    assert {n: (i["version"], i["required_by"]) for n, i in found.items()} == {
        "a": ("2.0", None), "b": ("1.0", "a"), "c": ("1.0", "a"),
    }
    assert [f["id"] for f in found["a"]["findings"]] == ["run_commands"]


def test_constraints_yanked_python_and_installed() -> None:
    files = [wheel("a", v) for v in ("1.0", "2.0", "3.0")]
    assert check(PyPI(*files), "a", constraints={"a": SpecifierSet("<3")})["a"]["version"] == "2.0"
    assert check(PyPI(*files, **{"3.0": {"yanked": "bad"}}), "a")["a"]["version"] == "2.0"
    assert check(PyPI(*files, **{"3.0": {"requires-python": ">=4"}}), "a")["a"]["version"] == "2.0"
    assert check(PyPI(*files), "a>=1", installed={"a": "1.0"})["a"]["version"] == "1.0"


def test_not_checked() -> None:
    pypi = PyPI(wheel("a", "1.0"))
    found = check(pypi, "a>2", "gone", "x @ git+https://h/x", "core", "no:name", built_in=["core"])
    assert {n: i["status"] for n, i in found.items()} == {
        "a": "unchecked", "gone": "unchecked", "x": "unchecked", "core": "built_in", "no:name": "unchecked",
    }


def test_damaged_download() -> None:
    name, content = wheel("a", "1.0")
    pypi = PyPI((name, content))
    original = pypi.fetch

    async def fetch(url, headers, limit):
        found = await original(url, headers, limit)
        return found + b"x" if url.startswith("https://f/") else found

    pypi.fetch = fetch
    assert check(pypi, "a")["a"]["reason"] == "its download is damaged"


def test_source_archive_is_read_not_run() -> None:
    files = {"setup.py": "raise SystemExit", "a/x.py": "eval(x)", "tests/t.py": "import os\nos.system('x')", "PKG-INFO": "Name: a\nRequires-Dist: b\n"}
    found = check(PyPI(sdist("a", "1.0", files), wheel("b", "1.0")), "a")
    assert found["a"]["runs_on_install"] and "b" in found
    assert [f["id"] for f in found["a"]["findings"]] == ["dynamic_code"]


def test_compare_with_installed() -> None:
    pypi = PyPI(
        wheel("a", "1.0", "u = 'https://one.cloud.io'"),
        wheel("a", "2.0", "u = 'https://one.cloud.io'\nv = 'https://two.cloud.io'\neval(x)", ["b"]),
        wheel("b", "1.0"),
    )
    found = check(pypi, "a==2.0", installed={"a": "1.0"}, compare=True)
    assert found["a"]["previous"]["version"] == "1.0"
    assert found["a"]["previous"]["changes"]["hosts"] == ["two.cloud.io"]
    assert len(found["a"]["previous"]["changes"]["findings"]) == 1
    assert not found["a"]["is_new"] and found["b"]["is_new"]
    assert check(pypi, "a", installed={"a": "1.0"}, compare=True)["a"]["previous"] is None


def test_cycles_and_limit(monkeypatch) -> None:
    pypi = PyPI(wheel("a", "1.0", "", ["b"]), wheel("b", "1.0", "", ["a", "c"]), wheel("c", "1.0"))
    assert set(check(pypi, "a")) == {"a", "b", "c"}
    monkeypatch.setattr(packages, "MAX_PACKAGES", 2)
    assert check(pypi, "a")["c"]["status"] == "unchecked"


def test_parse_constraints() -> None:
    limits, pinned = packages.parse_constraints("# x\n\nA_b==1.0\nc!=2 # y\n")
    assert pinned == {"a-b"} and set(limits) == {"a-b", "c"}


def test_changes_of_url_requirements() -> None:
    def report(*items):
        return scanner.scan({"manifest.json": json.dumps({"requirements": items}).encode()}, "integration")

    new = report("a==2", "b @ git+https://h/b")
    assert packages.changes(report("a==1"), new)["url_requirements"] == ["b @ git+https://h/b"]
