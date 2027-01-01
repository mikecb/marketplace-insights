"""Check the Python packages a repository installs, and what those install.

Versions are picked from what PyPI publishes, close to how the installer of
Home Assistant does. The installer itself is not used: to find out what a
package needs, it can have to run the code of that package.
"""

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
import hashlib
import io
import json
import tarfile
from typing import Any
import zlib

from packaging.metadata import parse_email
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import Tag
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version

if __package__:
    from .content import MAX_MEMBERS, MAX_SIZE, ContentError, read_zip
    from .scanner import COMPILED_SUFFIXES, scan
else:
    from content import MAX_MEMBERS, MAX_SIZE, ContentError, read_zip
    from scanner import COMPILED_SUFFIXES, scan

PYPI = "https://pypi.org/simple"
MAX_PACKAGES = 40
MAX_DOWNLOAD = 30 * 1024 * 1024
MAX_CACHED = 200
# Not installed with the package, or not what it runs
SDIST_IGNORED = {"test", "tests", "doc", "docs", "example", "examples", "benchmarks"}

CHECKED = "checked"
BUILT_IN = "built_in"
UNCHECKED = "unchecked"

type Fetch = Callable[[str, dict[str, str], int], Awaitable[bytes | None]]
type Run = Callable[..., Awaitable[Any]]


@dataclass
class Environment:
    """What is on the system the packages would be installed on."""

    python: str
    # The best one first
    tags: list[Tag]
    installed: dict[str, str]
    # Packages Home Assistant itself uses, in the version it picked
    built_in: set[str]
    constraints: dict[str, SpecifierSet] = field(default_factory=dict)


def parse_constraints(text: str) -> tuple[dict[str, SpecifierSet], set[str]]:
    """Return the limits Home Assistant sets, and the packages it pins."""
    limits: dict[str, SpecifierSet] = {}
    pinned: set[str] = set()
    for line in text.splitlines():
        if not (line := line.split("#", 1)[0].strip()):
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            continue
        name = canonicalize_name(requirement.name)
        limits[name] = limits.get(name, SpecifierSet()) & requirement.specifier
        if any(item.operator == "==" for item in requirement.specifier):
            pinned.add(name)
    return limits, pinned


@dataclass
class _File:
    """A file PyPI has for a version."""

    version: Version
    url: str
    sha256: str
    size: int
    is_wheel: bool


@dataclass
class _Contents:
    """What was found in a file."""

    report: dict[str, Any]
    requires: list[str]


def _pick(
    index: dict[str, Any], specifier: SpecifierSet, environment: Environment
) -> _File | None:
    """Return the file of the newest version that fits."""
    ranks = {tag: rank for rank, tag in enumerate(environment.tags)}
    best: dict[Version, tuple[int, _File]] = {}
    exact = any(item.operator in ("==", "===") for item in specifier)
    for item in index.get("files", []):
        filename = item.get("filename", "")
        try:
            if item.get("yanked") and not exact:
                continue
            requires_python = item.get("requires-python")
            if requires_python and not SpecifierSet(requires_python).contains(
                environment.python, prereleases=True
            ):
                continue
            if filename.endswith(".whl"):
                _, version, _, tags = parse_wheel_filename(filename)
                fitting = [ranks[tag] for tag in tags if tag in ranks]
                if not fitting:
                    continue
                rank = min(fitting)
            elif filename.endswith((".tar.gz", ".zip")):
                _, version = parse_sdist_filename(filename)
                rank = len(ranks)
            else:
                continue
            file = _File(
                version,
                item["url"],
                item["hashes"]["sha256"],
                item.get("size") or 0,
                rank < len(ranks),
            )
        except (
            InvalidSdistFilename,
            InvalidWheelFilename,
            InvalidSpecifier,
            InvalidVersion,
            KeyError,
        ):
            continue
        if version not in best or rank < best[version][0]:
            best[version] = (rank, file)

    if not (fitting_versions := list(specifier.filter(best))):
        return None
    return best[max(fitting_versions)][1]


def _wanted(path: str) -> bool:
    """Return if a file can hold code, or tells what the package needs."""
    lowered = path.lower()
    return lowered.endswith((".py", *COMPILED_SUFFIXES)) or path.endswith(
        (".dist-info/METADATA", "PKG-INFO")
    )


def _read_tar(content: bytes) -> dict[str, bytes]:
    """Return the files that matter in a source archive, without extracting it."""
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            for count, member in enumerate(archive):
                # Also what is skipped is unpacked, so everything counts
                total += member.size
                if count > MAX_MEMBERS or total > MAX_SIZE:
                    raise ContentError("it is too large")
                path = member.name.partition("/")[2]
                if (
                    member.isfile()
                    and _wanted(path)
                    and not SDIST_IGNORED & set(path.split("/")[:-1])
                    and (file := archive.extractfile(member))
                ):
                    files[path] = file.read()
    except (tarfile.TarError, EOFError, OSError, zlib.error) as err:
        raise ContentError("its download is damaged") from err
    return files


def _read(file: _File, content: bytes) -> _Contents:
    """Read and check a downloaded file."""
    if hashlib.sha256(content).hexdigest() != file.sha256:
        raise ContentError("its download is damaged")
    if file.url.endswith(".tar.gz"):
        files = _read_tar(content)
    else:
        files = read_zip(content, strip_top=not file.is_wheel, wanted=_wanted)

    metadata = min(
        (path for path in files if path.endswith(("/METADATA", "PKG-INFO"))),
        key=len,
        default=None,
    )
    requires: list[str] = []
    if metadata is not None:
        requires = list(parse_email(files[metadata])[0].get("requires_dist", []))
    return _Contents(scan(files, "package"), requires)


def _needs(requirement: Requirement, requires: Iterable[str]) -> list[Requirement]:
    """Return what a package needs on this system, for the extras asked for."""
    needed: list[Requirement] = []
    for text in requires:
        try:
            item = Requirement(text)
        except InvalidRequirement:
            continue
        if item.marker is None or any(
            item.marker.evaluate({"extra": extra})
            for extra in ("", *requirement.extras)
        ):
            needed.append(item)
    return needed


class PackageChecker:
    """Check packages, and remember them: a version on PyPI never changes."""

    def __init__(self, fetch: Fetch, run: Run) -> None:
        """Initialize the checker."""
        self._fetch = fetch
        self._run = run
        self._cache: dict[str, _Contents] = {}
        self._downloads = asyncio.Semaphore(4)

    async def check(
        self, requirements: list[str], environment: Environment, *, compare: bool
    ) -> list[dict[str, Any]]:
        """Describe the packages, and with compare what an update of them adds."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        level: list[tuple[Requirement, str | None]] = []
        for text in requirements:
            try:
                requirement = Requirement(text)
            except InvalidRequirement:
                results.append(_unchecked(text, None, "its name can't be read"))
                continue
            if requirement.marker is None or requirement.marker.evaluate():
                level.append((requirement, None))

        while level:
            batch: dict[str, tuple[Requirement, str | None]] = {}
            for requirement, parent in level:
                name = canonicalize_name(requirement.name)
                if name in batch:
                    # Asked for twice, it has to fit both
                    batch[name][0].specifier &= requirement.specifier
                    batch[name][0].extras |= requirement.extras
                elif name not in seen:
                    batch[name] = (requirement, parent)
            seen |= batch.keys()

            level = []
            for (requirement, _), (result, needs) in zip(
                batch.values(),
                await asyncio.gather(
                    *(
                        self._check_one(
                            name,
                            requirement,
                            parent,
                            environment,
                            compare=compare,
                            allowed=len(results) + position < MAX_PACKAGES,
                        )
                        for position, (name, (requirement, parent)) in enumerate(
                            batch.items()
                        )
                    )
                ),
                strict=True,
            ):
                results.append(result)
                level.extend((need, requirement.name) for need in needs)
        return results

    async def _check_one(
        self,
        name: str,
        requirement: Requirement,
        parent: str | None,
        environment: Environment,
        *,
        compare: bool,
        allowed: bool,
    ) -> tuple[dict[str, Any], list[Requirement]]:
        """Check one package, return it with what it needs."""
        installed = environment.installed.get(name)
        if name in environment.built_in and not requirement.url:
            return {
                "name": requirement.name,
                "version": installed,
                "status": BUILT_IN,
                "required_by": parent,
            }, []

        def _not_checked(reason: str) -> tuple[dict[str, Any], list[Requirement]]:
            result = _unchecked(requirement.name, parent, reason)
            result["is_new"] = compare and installed is None
            return result, []

        if requirement.url:
            return _not_checked("it does not come from PyPI")
        if not allowed:
            return _not_checked("there are too many packages")

        try:
            specifier = requirement.specifier
            if installed and specifier.contains(installed, prereleases=True):
                # Already there, the installer leaves it alone
                specifier = SpecifierSet(f"=={installed}")
            else:
                specifier = specifier & environment.constraints.get(
                    name, SpecifierSet()
                )
            index = await self._index(name)
            if (file := _pick(index, specifier, environment)) is None:
                return _not_checked("PyPI has no version that fits")
            contents = await self._contents(file)
        except ContentError as err:
            return _not_checked(str(err))

        result = {
            **contents.report,
            "name": requirement.name,
            "version": str(file.version),
            "status": CHECKED,
            "required_by": parent,
            # Its own build script runs on the system that installs it
            "runs_on_install": not file.is_wheel,
            "is_new": compare and installed is None,
            "previous": None,
        }
        if compare and installed and Version(installed) != file.version:
            result["previous"] = await self._previous(
                index, installed, environment, contents.report
            )
        return result, _needs(requirement, contents.requires)

    async def _previous(
        self,
        index: dict[str, Any],
        installed: str,
        environment: Environment,
        report: dict[str, Any],
    ) -> dict[str, Any]:
        """Return what a version adds to the installed one."""
        previous: dict[str, Any] = {"version": installed, "changes": None}
        try:
            file = _pick(index, SpecifierSet(f"=={installed}"), environment)
            if file is not None:
                previous["changes"] = changes(
                    (await self._contents(file)).report, report
                )
        except ContentError:
            pass
        return previous

    async def _index(self, name: str) -> dict[str, Any]:
        """Return the files PyPI has for a package."""
        content = await self._fetch(
            f"{PYPI}/{name}/",
            {"Accept": "application/vnd.pypi.simple.v1+json"},
            MAX_DOWNLOAD,
        )
        if content is None:
            raise ContentError("it was not found on PyPI")
        try:
            index = json.loads(content)
        except ValueError as err:
            raise ContentError("PyPI gave an unexpected answer") from err
        if not isinstance(index, dict):
            raise ContentError("PyPI gave an unexpected answer")
        return index

    async def _contents(self, file: _File) -> _Contents:
        """Return what is in a file, downloaded once."""
        if cached := self._cache.get(file.sha256):
            return cached
        if file.size > MAX_DOWNLOAD:
            raise ContentError("it is too large")
        async with self._downloads:
            content = await self._fetch(file.url, {}, MAX_DOWNLOAD)
            if content is None:
                raise ContentError("it could not be downloaded")
            contents = await self._run(_read, file, content)
        if len(self._cache) >= MAX_CACHED:
            del self._cache[next(iter(self._cache))]
        self._cache[file.sha256] = contents
        return contents


def _unchecked(name: str, parent: str | None, reason: str) -> dict[str, Any]:
    """Describe a package that was not checked."""
    return {
        "name": name[:100],
        "version": None,
        "status": UNCHECKED,
        "required_by": parent,
        "reason": reason,
    }


def changes(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[str]]:
    """Return what a report has that an older one has not."""
    old_hosts = {item["host"] for item in old["hosts"]}
    old_findings = {item["id"] for item in old["findings"]}
    old_urls = {item["requirement"] for item in old["requirements"]}
    return {
        "hosts": [
            item["host"] for item in new["hosts"] if item["host"] not in old_hosts
        ],
        "findings": [
            item["title"] for item in new["findings"] if item["id"] not in old_findings
        ],
        # Packages from PyPI are compared by what is in them
        "url_requirements": [
            item["requirement"]
            for item in new["requirements"]
            if item["from_url"] and item["requirement"] not in old_urls
        ],
    }
