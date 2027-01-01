"""Find the files the Marketplace would install for a version of a repository.

This follows what homeassistant.components.marketplace does in 2027.1, without
changing anything the Marketplace stores and without writing to disk.
"""

from collections.abc import Awaitable, Callable
import io
import json
import re
from typing import Any, Protocol
import zipfile
import zlib

MAX_SIZE = 100 * 1024 * 1024
MAX_MEMBERS = 50_000
COMMIT = re.compile(r"^[0-9a-f]{7,40}$")


class ContentError(Exception):
    """The files of a version could not be found."""


class Source(Protocol):
    """Where the files come from."""

    async def download(self, path: str) -> bytes | None:
        """Download a path on github.com, None when it is not there."""

    async def manifest(self, repository: str, version: str) -> bytes | None:
        """Download hacs.json, None when the version has none."""

    async def release_assets(self, repository: str, version: str) -> list[str] | None:
        """Return the names of the assets of a release, None when unknown."""


def read_zip(
    content: bytes,
    *,
    strip_top: bool,
    wanted: Callable[[str], bool] = lambda path: True,
) -> dict[str, bytes]:
    """Return the wanted files in a ZIP, within the limits the Marketplace has."""
    files: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            members = {
                name: member
                for member in archive.infolist()
                if not member.is_dir()
                and (
                    name := member.filename.partition("/")[2]
                    if strip_top
                    else member.filename
                )
                and wanted(name)
            }
            if (
                len(members) > MAX_MEMBERS
                or sum(member.file_size for member in members.values()) > MAX_SIZE
            ):
                raise ContentError("This version is too large to check")
            for name, member in members.items():
                files[name] = archive.read(member)
    except (
        zipfile.BadZipFile,
        NotImplementedError,
        RuntimeError,
        EOFError,
        OSError,
        zlib.error,
    ) as err:
        raise ContentError("The download is not a usable ZIP file") from err
    return files


def below(files: dict[str, bytes], directory: str) -> dict[str, bytes]:
    """Return the files below a directory, by their path in it."""
    return {
        path.removeprefix(f"{directory}/"): content
        for path, content in files.items()
        if path.startswith(f"{directory}/")
    }


async def resolve(
    source: Source,
    run: Callable[..., Awaitable[Any]],
    *,
    repository: str,
    category: str,
    version: str,
    commit: bool,
) -> tuple[dict[str, bytes], str | None, list[str]]:
    """Return the files to install, where they are in the repository, and notes.

    The location is None when the files are not in the repository itself, like
    those of a release. `run` runs blocking work outside the event loop.
    """
    try:
        manifest = json.loads(await source.manifest(repository, version) or b"{}")
    except (ValueError, RecursionError):
        manifest = {}
    if not isinstance(manifest, dict):
        manifest = {}
    filename = manifest.get("filename")
    filename = filename if isinstance(filename, str) and filename else None
    in_root = str(manifest.get("content_in_root", False)).lower() == "true"
    releases = f"{repository}/releases/download/{version}"

    if str(manifest.get("zip_release", False)).lower() == "true" and filename:
        asset = None if commit else await source.download(f"{releases}/{filename}")
        if asset is None:
            raise ContentError("The release file could not be downloaded")
        return await run(lambda: read_zip(asset, strip_top=False)), None, []

    if category == "plugin" and not commit and not in_root:
        found = await _release_files(source, run, repository, version, filename)
        if found:
            return found[0], None, found[1]

    if commit or COMMIT.match(version):
        archive = await source.download(f"{repository}/archive/{version}.zip")
    else:
        archive = await source.download(
            f"{repository}/archive/refs/tags/{version}.zip"
        ) or await source.download(f"{repository}/archive/refs/heads/{version}.zip")
    if archive is None:
        raise ContentError("This version could not be downloaded")

    def _wanted(path: str) -> bool:
        """Leave out what is never installed, like the images of a README."""
        if category == "integration":
            return in_root or path.startswith("custom_components/")
        if category == "plugin":
            return "/" not in path or path.startswith("dist/")
        if category == "theme":
            return path.startswith("themes/")
        return path == filename

    tree = await run(lambda: read_zip(archive, strip_top=True, wanted=_wanted))

    if category == "integration":
        if in_root:
            return tree, "", []
        names = sorted(
            {
                path.split("/")[1]
                for path in tree
                if path.startswith("custom_components/") and path.count("/") > 1
            }
        )
        if not names:
            raise ContentError("No integration was found in this version")
        # The Marketplace installs the first one
        directory = f"custom_components/{names[0]}"
        return below(tree, directory), directory, []

    if category == "plugin":
        return _tree_resource(tree, _resource_names(repository, filename), in_root)

    if category == "theme":
        files = {
            path: content
            for path, content in tree.items()
            if path.startswith("themes/") and path.endswith(".yaml")
        }
    else:
        files = {filename: tree[filename]} if filename in tree else {}
    if not files:
        raise ContentError("Nothing to install was found in this version")
    return files, "", []


def _resource_names(repository: str, filename: str | None) -> list[str]:
    """Return the names the file of a dashboard resource can have."""
    if filename:
        return [filename]
    name = repository.rsplit("/", maxsplit=1)[-1]
    return list(
        dict.fromkeys(
            (
                f"{name.replace('lovelace-', '')}.js",
                f"{name}.js",
                f"{name}.umd.js",
                f"{name}-bundle.js",
            )
        )
    )


async def _release_files(
    source: Source,
    run: Callable[..., Awaitable[Any]],
    repository: str,
    version: str,
    filename: str | None,
) -> tuple[dict[str, bytes], list[str]] | None:
    """Return the files of a dashboard resource that is part of a release."""
    names = _resource_names(repository, filename)
    zips = [f"{name.removesuffix('.js')}.zip" for name in names]
    releases = f"{repository}/releases/download/{version}"
    notes: list[str] = []
    if (assets := await source.release_assets(repository, version)) is None:
        # Only the expected names can be tried
        notes.append("GitHub did not list the release files, so some may be missing")
        assets = [*names, *zips]
    if not set(assets) & {*names, *zips}:
        return None

    for archive_name in zips:
        if archive_name in assets and (
            archive := await source.download(f"{releases}/{archive_name}")
        ):
            return await run(lambda: read_zip(archive, strip_top=False)), notes  # noqa: B023

    files: dict[str, bytes] = {}
    for asset in assets:
        # Every asset is installed, only these can hold code
        if asset.endswith((".js", ".mjs", ".wasm")) and (
            content := await source.download(f"{releases}/{asset}")
        ):
            files[asset] = content
    return (files, notes) if files else None


def _tree_resource(
    tree: dict[str, bytes], names: list[str], in_root: bool
) -> tuple[dict[str, bytes], str, list[str]]:
    """Return the files of a dashboard resource that is in the repository."""
    for name in names:
        if name in tree:
            files = {
                path: content
                for path, content in tree.items()
                if "/" not in path and path.endswith(".js")
            }
            return files | {name: tree[name]}, "", []
        if not in_root and f"dist/{name}" in tree:
            return below(tree, "dist"), "dist", []
    raise ContentError("No dashboard resource was found in this version")
