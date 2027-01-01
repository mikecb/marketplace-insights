"""Show what the code of a Marketplace repository can do, before installing it."""

import asyncio
from functools import partial
from importlib import metadata
import os
from pathlib import Path
import platform
from typing import Any

from aiogithubapi import GitHubException
import aiohttp
from packaging.requirements import Requirement
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name
import probatio

import homeassistant
from homeassistant.components import frontend, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.components.marketplace.base import (
    MarketplaceManager,
    async_get_marketplace,
)
from homeassistant.components.marketplace.const import DOMAIN as MARKETPLACE_DOMAIN
from homeassistant.components.marketplace.exceptions import MarketplaceError
from homeassistant.components.marketplace.profiles import Endpoint
from homeassistant.components.marketplace.repositories.base import Repository
from homeassistant.components.marketplace.utils.url import RemoteFile
from homeassistant.components.marketplace.utils.validate import valid_ref
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv, entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType
from homeassistant.util.hass_dict import HassKey

from .const import DOMAIN, SCRIPT_URL
from .content import MAX_SIZE, ContentError, resolve
from .packages import Environment, PackageChecker, changes, parse_constraints
from .scanner import scan

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

# One check at a time, they hold a whole repository in memory
DATA_LOCK: HassKey[asyncio.Lock] = HassKey(DOMAIN)
DATA_PACKAGES: HassKey[PackageChecker] = HassKey(f"{DOMAIN}_packages")
DATA_PACKAGES_LOCK: HassKey[asyncio.Lock] = HassKey(f"{DOMAIN}_packages_lock")

PACKAGES_TIMEOUT = 180
DOWNLOAD_TIMEOUT = aiohttp.ClientTimeout(total=60)


class MarketplaceSource:
    """Download the way the Marketplace does, from the same hosts."""

    def __init__(self, marketplace: MarketplaceManager) -> None:
        """Initialize the source."""
        self._marketplace = marketplace

    async def download(self, path: str) -> bytes | None:
        """Download a path on github.com."""
        return await self._marketplace.async_download_file(
            RemoteFile(Endpoint.GITHUB, path), nolog=True, limit=MAX_SIZE
        )

    async def manifest(self, repository: str, version: str) -> bytes | None:
        """Download hacs.json."""
        return await self._marketplace.async_download_file(
            RemoteFile(Endpoint.RAW, f"{repository}/{version}/hacs.json"), nolog=True
        )

    async def release_assets(self, repository: str, version: str) -> list[str] | None:
        """Return the names of the assets of a release."""
        try:
            release = await self._marketplace.async_github_api_method(
                method=self._marketplace.githubapi.generic,
                endpoint=f"/repos/{repository}/releases/tags/{version}",
                raise_exception=False,
            )
        except MarketplaceError, GitHubException:
            return None
        if release is None or not isinstance(release.data, dict):
            return None
        return [
            asset["name"]
            for asset in release.data.get("assets", [])
            if isinstance(asset.get("name"), str)
        ]


def _read_installed(directory: str, shipped: set[str]) -> dict[str, bytes]:
    """Return the installed files of a repository."""
    files: dict[str, bytes] = {}
    total = 0
    for root, _, names in os.walk(directory):
        for name in names:
            path = Path(root, name)
            relative = path.relative_to(directory).as_posix()
            # Python makes these itself, unless the repository comes with them
            if "__pycache__" in relative and relative not in shipped:
                continue
            if path.is_symlink() or not path.is_file():
                continue
            total += path.stat().st_size
            if total > MAX_SIZE:
                raise ContentError("The installed version is too large to compare")
            files[relative] = path.read_bytes()
    return files


def _environment() -> Environment:
    """Return what packages are installed on."""
    constraints, built_in = parse_constraints(
        Path(homeassistant.__file__)
        .with_name("package_constraints.txt")
        .read_text(encoding="utf-8")
    )
    built_in |= {
        canonicalize_name(Requirement(item).name)
        for item in metadata.requires("homeassistant") or []
    }
    return Environment(
        python=platform.python_version(),
        tags=list(sys_tags()),
        installed={
            canonicalize_name(name): distribution.version
            for distribution in metadata.distributions()
            if (name := distribution.metadata["Name"])
        },
        built_in=built_in,
        constraints=constraints,
    )


async def _async_compare(
    hass: HomeAssistant,
    repository: Repository,
    version: str,
    files: dict[str, bytes],
    report: dict[str, Any],
) -> dict[str, Any] | None:
    """Return what a version adds to the installed one, None without one."""
    installed = repository.display_installed_version
    if (
        not repository.data.installed
        or installed == version
        # Themes and templates share a folder with those of others
        or repository.data.category not in ("integration", "plugin")
    ):
        return None

    def _compare() -> dict[str, list[str]] | None:
        try:
            old = _read_installed(repository.localpath, set(files))
        except ContentError, OSError:
            return None
        if not old:
            return None
        return changes(scan(old, str(repository.data.category)), report)

    found = await hass.async_add_executor_job(_compare)
    return {"version": installed, "changes": found}


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up what can only be registered once."""
    hass.data[DATA_LOCK] = asyncio.Lock()
    hass.data[DATA_PACKAGES_LOCK] = asyncio.Lock()
    session = async_get_clientsession(hass)

    async def _fetch(url: str, headers: dict[str, str], limit: int) -> bytes | None:
        """Download from PyPI."""
        try:
            async with session.get(
                url, headers=headers, timeout=DOWNLOAD_TIMEOUT
            ) as response:
                if response.status != 200:
                    return None
                content = bytearray()
                async for chunk in response.content.iter_chunked(64 * 1024):
                    content += chunk
                    if len(content) > limit:
                        return None
                return bytes(content)
        except aiohttp.ClientError, TimeoutError:
            return None

    hass.data[DATA_PACKAGES] = PackageChecker(_fetch, hass.async_add_executor_job)
    websocket_api.async_register_command(hass, websocket_analyze)
    websocket_api.async_register_command(hass, websocket_packages)
    await hass.http.async_register_static_paths(
        [
            StaticPathConfig(
                SCRIPT_URL,
                str(Path(__file__).parent / "frontend" / "marketplace-insights.js"),
                cache_headers=False,
            )
        ]
    )
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Add the findings to the install dialog."""
    frontend.add_extra_js_url(hass, SCRIPT_URL)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Leave the install dialog alone again, from the next page load."""
    frontend.remove_extra_js_url(hass, SCRIPT_URL)
    return True


@websocket_api.websocket_command(
    {
        probatio.Required("type"): f"{DOMAIN}/analyze",
        # The dialog of an update only knows its entity
        probatio.Exclusive("repository_id", "repository"): str,
        probatio.Exclusive("entity_id", "repository"): cv.entity_id,
        probatio.Required("version"): valid_ref,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_analyze(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Describe a version of a repository, nothing is installed or stored."""
    try:
        marketplace = async_get_marketplace(hass)
    except HomeAssistantError as err:
        connection.send_error(msg["id"], "not_loaded", str(err))
        return

    repository_id = msg.get("repository_id")
    if (entity_id := msg.get("entity_id")) and (
        entry := er.async_get(hass).async_get(entity_id)
    ):
        if entry.platform == MARKETPLACE_DOMAIN:
            repository_id = entry.unique_id
    repository = marketplace.repositories.get_by_id(repository_id)
    if repository is None:
        connection.send_error(msg["id"], "not_found", "Unknown repository")
        return

    data = repository.data
    category = str(data.category)
    version = msg["version"]
    try:
        async with hass.data[DATA_LOCK]:
            files, location, notes = await resolve(
                MarketplaceSource(marketplace),
                hass.async_add_executor_job,
                repository=data.full_name,
                category=category,
                version=version,
                # Without releases, the Marketplace installs a commit
                commit=data.last_version is None and version == data.last_commit,
            )
            report = await hass.async_add_executor_job(partial(scan, files, category))
            installed = await _async_compare(hass, repository, version, files, report)
    except ContentError as err:
        connection.send_error(msg["id"], "not_checked", str(err))
        return

    connection.send_result(
        msg["id"],
        {
            **report,
            "installed": installed,
            "notes": notes,
            "version": version,
            # Evidence links to the source, when it is in the repository itself
            "source_url": None
            if location is None
            else "/".join(
                part
                for part in (
                    f"https://github.com/{data.full_name}/blob/{version}",
                    location,
                )
                if part
            ),
        },
    )


@websocket_api.websocket_command(
    {
        probatio.Required("type"): f"{DOMAIN}/packages",
        probatio.Required("requirements"): [str],
        probatio.Optional("compare", default=False): bool,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def websocket_packages(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Describe Python packages, apart because it takes longer."""
    try:
        async with asyncio.timeout(PACKAGES_TIMEOUT), hass.data[DATA_PACKAGES_LOCK]:
            packages = await hass.data[DATA_PACKAGES].check(
                msg["requirements"],
                await hass.async_add_executor_job(_environment),
                compare=msg["compare"],
            )
    except TimeoutError:
        connection.send_error(msg["id"], "timeout", "Checking them took too long")
        return
    connection.send_result(msg["id"], packages)
