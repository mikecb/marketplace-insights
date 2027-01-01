#!/usr/bin/env python3
"""Check repositories from the command line, without Home Assistant.

    python tools/scan_repo.py integration owner/repo v1.2.3 [--json]

Without a version, the default branch is checked.
"""

import argparse
import asyncio
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

sys.path.insert(
    0, str(Path(__file__).parents[1] / "custom_components" / "marketplace_insights")
)

import content  # noqa: E402
import scanner  # noqa: E402


class GitHub:
    """Download from GitHub, without an account."""

    async def download(
        self, path: str, host: str = "https://github.com"
    ) -> bytes | None:
        """Download a path on github.com."""

        def _get() -> bytes | None:
            try:
                with urllib.request.urlopen(
                    f"{host}/{path}", timeout=30
                ) as response:
                    return response.read(content.MAX_SIZE)
            except urllib.error.HTTPError:
                return None

        return await asyncio.to_thread(_get)

    async def manifest(self, repository: str, version: str) -> bytes | None:
        """Download hacs.json."""
        return await self.download(
            f"{repository}/{version}/hacs.json", "https://raw.githubusercontent.com"
        )

    async def release_assets(self, repository: str, version: str) -> None:
        """Leave it unknown, anonymous use of the API runs out quickly."""
        return


async def check(category: str, repository: str, version: str) -> dict:
    """Check one repository."""
    files, _, notes = await content.resolve(
        GitHub(),
        asyncio.to_thread,
        repository=repository,
        category=category,
        version=version,
        commit=version == "HEAD",
    )
    return {**scanner.scan(files, category), "notes": notes}


def main() -> None:
    """Run the command."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "category", choices=["integration", "plugin", "theme", "template"]
    )
    parser.add_argument("repository")
    parser.add_argument("version", nargs="?", default="HEAD")
    parser.add_argument("--json", action="store_true")
    arguments = parser.parse_args()
    try:
        report = asyncio.run(
            check(arguments.category, arguments.repository, arguments.version)
        )
    except content.ContentError as err:
        sys.exit(str(err))

    if arguments.json:
        print(json.dumps(report, indent=2))
        return
    print("Internet hosts:", ", ".join(h["host"] for h in report["hosts"]) or "none")
    print(
        "Python packages (not checked):",
        ", ".join(r["requirement"] for r in report["requirements"]) or "none",
    )
    for finding in report["findings"]:
        print(f"{finding['title']} ({finding['count']})")
        for item in finding["evidence"]:
            print(f"    {item['file']}:{item['line']}  {item['snippet']}")
    for item in report["unread"]:
        print(f"Could not read {item['file']}: {item['reason']}")


if __name__ == "__main__":
    main()
