"""Tests for the scanner and for finding the files to check."""

import asyncio
import io
import json
import threading
import time
from pathlib import Path
import sys
import zipfile

import pytest

sys.path.insert(
    0, str(Path(__file__).parents[1] / "custom_components" / "marketplace_insights")
)

import content  # noqa: E402
import scanner  # noqa: E402


def ids(source: str, name: str = "a.py") -> set[str]:
    return {f["id"] for f in scanner.scan({name: source.encode()}, "integration")["findings"]}


def hosts(source: str, name: str = "a.py") -> list[str]:
    return [h["host"] for h in scanner.scan({name: source.encode()}, "integration")["hosts"]]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import subprocess as s\ns.run(['ls'])", "run_commands"),
        ("from os import system\nsystem('ls')", "run_commands"),
        ("import subprocess\nsubprocess.run(['pip', 'install', 'x'])", "install_packages"),
        ("eval(x)", "dynamic_code"),
        ("import pickle\npickle.loads(x)", "unsafe_data"),
        ("open('x', 'w')", "write_files"),
        ("open('x', mode='ab')", "write_files"),
        ("path.open('w')", "write_files"),
        ("path.unlink(missing_ok=True)", "delete_files"),
        ("p = hass.config.path('secrets.yaml')", "private_files"),
        ("p = '.storage/core.config_entries'", "private_files"),
        ("p = hass.config.path('.storage', 'x')", "storage_folder"),
        ("self.hass.auth.async_create_access_token(t)", "auth"),
        ("class V:\n    requires_auth = False", "open_endpoint"),
        ("import homeassistant.util.dt as d\nd.now = f", "patches_core"),
        ("from homeassistant.util import dt\nsetattr(dt, 'now', f)", "patches_core"),
        ("hass.states.async_all()", "all_states"),
        ("u = f'http://{host}:80/x'", "runtime_address"),
        ("os.environ['SUPERVISOR_TOKEN']", "supervisor"),
    ],
)
def test_found(source: str, expected: str) -> None:
    assert ids(source) == {expected}


@pytest.mark.parametrize(
    "source",
    [
        "open('x')",
        "open('x', 'rb')",
        "model.eval()",
        "re.compile('x')",
        "import re\nre.compile('x')",
        "KEY = f'{DOMAIN}.storage'",
        "await hass.auth.async_get_user(x)",
        "self.write_bytes(x)",
        "device.profile.unlink(device)",
        "hass.states.async_all('light')",
        "requires_auth = True",
        "self.now = 1",
        "'''Run os.system and eval.'''",
        "u = f'http://127.0.0.1:{port}'",
    ],
)
def test_not_found(source: str) -> None:
    assert ids(source) == set()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("u = 'https://api.example-cloud.com/v1'", ["api.example-cloud.com"]),
        ("u = f'https://api.cloud.io/{x}'", ["api.cloud.io"]),
        ("u = f'https://{r}.cloud.io/x'", ["*.cloud.io"]),
        ("u = 'https://8.8.8.8/'", ["8.8.8.8"]),
        ("u = 'http://192.168.1.2/'", []),
        ("u = 'http://printer.local/'", []),
        ("u = 'https://example.com'", []),
        ("'''See https://docs.cloud.io'''", []),
        ("# https://docs.cloud.io", []),
        ("u = 'https://[bad'", []),
    ],
)
def test_hosts(source: str, expected: list[str]) -> None:
    assert hosts(source) == expected


def test_javascript() -> None:
    source = "// https://a.cloud.io\nfetch('https://b.cloud.io');new Function('x');localStorage.hassTokens"
    assert hosts(source, "a.js") == ["b.cloud.io"]
    assert ids(source, "a.js") == {"dynamic_code", "browser_token"}


def test_hostile_files_are_reported_not_raised() -> None:
    report = scanner.scan(
        {
            "syntax.py": b"def",
            "null.py": b"a\0b",
            "deep.py": b"(" * 100_000,
            "deep2.py": b"a" + b".b" * 100_000,
            "lib.txt": b"\x7fELF",
            "manifest.json": b"[" * 100_000,
        },
        "integration",
    )
    assert {"syntax.py", "null.py", "deep.py"} <= {u["file"] for u in report["unread"]}
    assert [f["id"] for f in report["findings"]] == ["binary_code"]


def test_long_chain_is_fast() -> None:
    """Python only parses this with a large stack, which depends on the system."""
    seconds: list[float] = []

    def scan() -> None:
        start = time.monotonic()
        scanner.scan({"a.py": b"a" + b".b" * 16_000}, "integration")
        seconds.append(time.monotonic() - start)

    size = threading.stack_size(512 * 1024 * 1024)
    try:
        thread = threading.Thread(target=scan)
        thread.start()
    finally:
        threading.stack_size(size)
    thread.join()
    assert seconds[0] < 3


def test_requirements() -> None:
    manifest = {"iot_class": "local_push", "requirements": ["a==1", "b>=2", "c @ git+https://x.io/c", 3]}
    report = scanner.scan({"manifest.json": json.dumps(manifest).encode()}, "integration")
    assert [(r["pinned"], r["from_url"]) for r in report["requirements"]] == [
        (True, False),
        (False, False),
        (False, True),
    ]


def make_zip(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return buffer.getvalue()


class Fake:
    def __init__(self, files, manifest=None, assets=()):
        self.files, self._manifest, self.assets = files, manifest or {}, assets

    async def download(self, path):
        return self.files.get(path)

    async def manifest(self, repository, version):
        return json.dumps(self._manifest).encode()

    async def release_assets(self, repository, version):
        return None if self.assets is None else list(self.assets)


def resolve(source, category="integration", version="v1"):
    return asyncio.run(
        content.resolve(
            source, asyncio.to_thread, repository="o/card", category=category, version=version, commit=False
        )
    )


TAG = "o/card/archive/refs/tags/v1.zip"


def test_resolve_integration() -> None:
    archive = make_zip({"r/custom_components/x/a.py": "1", "r/tests/b.py": "2"})
    files, location, _ = resolve(Fake({TAG: archive}))
    assert (set(files), location) == ({"a.py"}, "custom_components/x")


def test_resolve_zip_release_checks_the_release_not_the_repository() -> None:
    source = Fake(
        {TAG: make_zip({"r/custom_components/x/a.py": "1"}),
         "o/card/releases/download/v1/x.zip": make_zip({"b.py": "1"})},
        {"zip_release": True, "filename": "x.zip"},
    )
    files, location, _ = resolve(source)
    assert (set(files), location) == ({"b.py"}, None)


def test_resolve_plugin_release_then_dist() -> None:
    release = "o/card/releases/download/v1/"
    source = Fake({release + "card.js": b"1", release + "more.js": b"2"}, assets=["card.js", "more.js", "x.map"])
    assert set(resolve(source, "plugin")[0]) == {"card.js", "more.js"}
    source = Fake({release + "card.js": b"1"}, assets=None)
    files, _, notes = resolve(source, "plugin")
    assert set(files) == {"card.js"} and notes
    files, location, _ = resolve(Fake({TAG: make_zip({"r/dist/card.js": "1"})}), "plugin")
    assert (set(files), location) == ({"card.js"}, "dist")


def test_resolve_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(content.ContentError):
        resolve(Fake({}))
    with pytest.raises(content.ContentError):
        resolve(Fake({TAG: b"no zip"}))
    monkeypatch.setattr(content, "MAX_SIZE", 10)
    with pytest.raises(content.ContentError, match="too large"):
        resolve(Fake({TAG: make_zip({"r/custom_components/x/a.py": "1" * 20})}))
