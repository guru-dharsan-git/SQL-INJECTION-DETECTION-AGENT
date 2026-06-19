from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPOSITORY = "swisskyrepo/PayloadsAllTheThings"
SOURCE_DIRECTORY = "SQL Injection/Intruder"
DEFAULT_COMMIT = "5443cbde384134094f25b1b440695757a2803d55"
DEFAULT_TARGET = (
    Path(__file__).resolve().parents[1] / "src" / "sqli_guard" / "data" / "intruder"
)


def _get_json(url: str) -> object:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "sqli-guard-payload-sync",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def _get_bytes(url: str) -> bytes:
    request = urllib.request.Request(
        url, headers={"User-Agent": "sqli-guard-payload-sync"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def sync(commit: str, target: Path) -> None:
    encoded_path = urllib.parse.quote(SOURCE_DIRECTORY, safe="/")
    listing_url = (
        f"https://api.github.com/repos/{REPOSITORY}/contents/"
        f"{encoded_path}?ref={urllib.parse.quote(commit)}"
    )
    listing = _get_json(listing_url)
    if not isinstance(listing, list):
        raise RuntimeError("GitHub returned an unexpected directory listing")

    resolved_target = target.resolve()
    if resolved_target.exists():
        shutil.rmtree(resolved_target)
    resolved_target.mkdir(parents=True)

    files: list[dict[str, object]] = []
    for entry in listing:
        if not isinstance(entry, dict) or entry.get("type") != "file":
            continue
        name = str(entry["name"])
        download_url = str(entry["download_url"])
        content = _get_bytes(download_url)
        (resolved_target / name).write_bytes(content)
        files.append(
            {
                "name": name,
                "bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
            }
        )

    license_url = (
        f"https://raw.githubusercontent.com/{REPOSITORY}/{commit}/LICENSE"
    )
    license_content = _get_bytes(license_url)
    (resolved_target / "THIRD_PARTY_LICENSE.txt").write_bytes(license_content)

    manifest = {
        "source": (
            f"https://github.com/{REPOSITORY}/tree/{commit}/"
            f"{urllib.parse.quote(SOURCE_DIRECTORY)}"
        ),
        "repository": f"https://github.com/{REPOSITORY}",
        "commit": commit,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "files": files,
    }
    (resolved_target / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"Synced {len(files)} payload files from {commit} to {resolved_target}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Vendor the PayloadsAllTheThings SQL Injection/Intruder corpus."
    )
    parser.add_argument("--commit", default=DEFAULT_COMMIT)
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    args = parser.parse_args()
    sync(args.commit, args.target)


if __name__ == "__main__":
    main()

