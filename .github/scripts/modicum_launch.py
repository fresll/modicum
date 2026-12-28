#!/usr/bin/env python3
"""Fail-closed, one-time MODICUM launch helper for GitHub-hosted Actions.

Preflight never publishes, pushes, or creates a deployable artifact. The only
public write is an approved exact index.html, at or after the launch time.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

REPOSITORY = "fresll/modicum"
BRANCH = "main"
CNAME = "modicum.mazunin.science"
SITE_URL = f"https://{CNAME}/"
API_URL = "https://api.github.com"
API_VERSION = "2022-11-28"
DRAFT_TAG = "modicum-launch-2027-01-01"
PREFLIGHT_ASSET = "preflight.txt"
PREFLIGHT_BYTES = b"MODICUM cloud launch preflight\n"
FINAL_ASSET = "MODICUM_FINAL.html"
APPROVAL_FILE = Path(".github/modicum-launch-approval.json")
PLACEHOLDER_BLOB = "7a13e4beb71a4fec486875689bf8d3864b03c208"
LAUNCH = dt.datetime(2026, 12, 31, 21, 0, tzinfo=dt.timezone.utc)
DEADLINE = dt.datetime(2027, 1, 1, 0, 0, tzinfo=dt.timezone.utc)
MAX_HTML_BYTES = 20 * 1024 * 1024
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")


class LaunchError(RuntimeError):
    """An expected refusal/failure; messages never include private content."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise LaunchError(message)


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def publish_window() -> None:
    require(LAUNCH <= utc_now() < DEADLINE, "Outside the authorized UTC launch window; nothing published.")


def sha256(contents: bytes) -> str:
    return hashlib.sha256(contents).hexdigest()


def blob_sha(contents: bytes) -> str:
    head = f"blob {len(contents)}\0".encode("ascii")
    return hashlib.sha1(head + contents, usedforsecurity=False).hexdigest()


def positive_int(value: Any) -> bool:
    return type(value) is int and value > 0


class SafeHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    """Only HTTPS redirects; never forward GitHub bearer auth to an asset host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        origin = urllib.parse.urlsplit(req.full_url)
        require(target.scheme == "https" and bool(target.hostname)
                and target.username is None and target.password is None,
                "Unsafe release-asset redirect refused.")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        # Request.add_unredirected_header keeps auth out of redirected copies.
        redirected.remove_header("Authorization")
        if (target.scheme, target.netloc.lower()) == (origin.scheme, origin.netloc.lower()):
            auth = req.get_header("Authorization")
            if auth:
                redirected.add_unredirected_header("Authorization", auth)
        return redirected


class GitHubAPI:
    """Small authenticated REST client; it never logs bodies or redirect URLs."""

    def __init__(self, token: str, opener: Any | None = None):
        require(bool(token), "GitHub Actions token unavailable.")
        self.token = token
        self.opener = opener or urllib.request.build_opener(SafeHTTPSRedirect())

    def get(self, path: str, accept: str, limit: int) -> bytes:
        require(path.startswith(f"/repos/{REPOSITORY}/"), "Unexpected REST endpoint.")
        for attempt in range(3):
            request = urllib.request.Request(API_URL + path, headers={
                "Accept": accept, "Accept-Encoding": "identity",
                "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "MODICUM-cloud-launch",
            })
            request.add_unredirected_header("Authorization", "Bearer " + self.token)
            try:
                with self.opener.open(request, timeout=30) as response:
                    body = response.read(limit + 1)
                    require(len(body) <= limit, "GitHub response exceeds the permitted size.")
                    return body
            except urllib.error.HTTPError as error:
                status = error.code
                error.close()
                if status not in {408, 429, 500, 502, 503, 504} or attempt == 2:
                    raise LaunchError(f"GitHub REST request failed (HTTP {status}).") from None
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == 2:
                    raise LaunchError("GitHub REST connection failed.") from None
            time.sleep(2 ** attempt)
        raise LaunchError("GitHub REST retries exhausted.")

    def get_json(self, path: str) -> Any:
        try:
            return json.loads(self.get(path, "application/vnd.github+json", 5 * 1024 * 1024))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise LaunchError("Invalid GitHub release metadata JSON.") from None

    def get_draft(self) -> dict:
        # Do not use the release-by-tag endpoint: draft listings require push access.
        matches = []
        for page in range(1, 101):
            releases = self.get_json(f"/repos/{REPOSITORY}/releases?per_page=100&page={page}")
            require(isinstance(releases, list) and all(isinstance(item, dict) for item in releases),
                    "Malformed GitHub release listing.")
            matches.extend(item for item in releases if item.get("tag_name") == DRAFT_TAG)
            if len(releases) < 100:
                break
        else:
            raise LaunchError("Release listing is too large to prove uniqueness.")
        require(len(matches) == 1, "Expected exactly one release with the launch tag.")
        draft = matches[0]
        require(draft.get("draft") is True and positive_int(draft.get("id"))
                and draft.get("target_commitish") == BRANCH,
                "The launch release is absent, public, invalid, or not targeted at main.")
        return draft

    def get_asset(self, asset_id: int, expected_size: int) -> bytes:
        require(positive_int(asset_id) and positive_int(expected_size) and expected_size <= MAX_HTML_BYTES,
                "Unacceptable asset ID or size.")
        return self.get(f"/repos/{REPOSITORY}/releases/assets/{asset_id}",
                        "application/octet-stream", expected_size)


def load_approval(path: Path) -> dict:
    try:
        require(path.is_file() and not path.is_symlink(), "Approval manifest missing or unsafe.")
        require(path.stat().st_size <= 4096, "Approval manifest too large.")
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise LaunchError("Approval manifest cannot be read.") from None
    keys = {"approved", "tag", "asset_name", "sha256", "bytes"}
    require(isinstance(obj, dict) and keys <= obj.keys() <= keys | {"release_id", "asset_id"},
            "Approval manifest schema invalid.")
    require(type(obj["approved"]) is bool and obj["tag"] == DRAFT_TAG
            and obj["asset_name"] == FINAL_ASSET, "Approval manifest identity invalid.")
    for key in ("release_id", "asset_id"):
        require(key not in obj or positive_int(obj[key]), f"Invalid approval {key}.")
    if obj["approved"]:
        require(isinstance(obj["sha256"], str) and bool(SHA256_RE.fullmatch(obj["sha256"]))
                and positive_int(obj["bytes"]) and obj["bytes"] <= MAX_HTML_BYTES,
                "Approved byte size / SHA-256 missing or invalid.")
    else:
        require(obj["sha256"] is None and obj["bytes"] is None,
                "Unapproved manifest must not arm a revision.")
    return obj


def choose_asset(draft: dict, name: str, size: int, asset_id: int | None = None) -> dict:
    require(draft.get("draft") is True, "Release is not a private draft.")
    assets = draft.get("assets")
    require(isinstance(assets, list) and all(isinstance(asset, dict) for asset in assets),
            "Malformed release-asset list.")
    matches = [asset for asset in assets if asset.get("name") == name]
    require(len(matches) == 1, "Expected exactly one asset with the required name in the draft.")
    asset = matches[0]
    require(positive_int(asset.get("id")) and asset.get("state") == "uploaded"
            and type(asset.get("size")) is int and asset["size"] == size,
            "Draft asset has invalid ID, status, or recorded size.")
    require(asset_id is None or asset["id"] == asset_id, "Draft asset ID differs from approved ID.")
    return asset


def verified_asset(api: GitHubAPI, draft: dict, name: str, size: int,
                   expected_sha: str, asset_id: int | None = None) -> bytes:
    asset = choose_asset(draft, name, size, asset_id)
    if asset.get("digest") is not None:
        require(asset["digest"] == "sha256:" + expected_sha, "GitHub asset digest differs from expected SHA-256.")
    data = api.get_asset(asset["id"], size)
    require(len(data) == size and sha256(data) == expected_sha, "Downloaded asset byte count or SHA-256 mismatch.")
    return data


def get_approved_html(api: GitHubAPI, draft: dict, approval: dict) -> bytes:
    require(approval["approved"] is True, "Final revision has not been explicitly approved; publication blocked.")
    require("release_id" not in approval or approval["release_id"] == draft.get("id"),
            "Draft release ID differs from approved ID.")
    data = verified_asset(api, draft, FINAL_ASSET, approval["bytes"], approval["sha256"], approval.get("asset_id"))
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise LaunchError("Approved HTML is not valid UTF-8.") from None
    require(b"\0" not in data, "Approved HTML contains invalid NUL bytes.")
    require(blob_sha(data) != PLACEHOLDER_BLOB, "Approval points to the placeholder, not a final revision.")
    return data


def git(root: Path, *args: str) -> str:
    # Never print git stderr (could contain URL/auth or file data).
    try:
        result = subprocess.run(["git", *args], cwd=root, check=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        raise LaunchError(f"Git operation failed ({args[0]}). Check repository and token permissions.") from None
    return result.stdout.strip()


def check_clean_repository(root: Path) -> tuple[str, bytes]:
    require(Path(git(root, "rev-parse", "--show-toplevel")).resolve() == root.resolve(),
            "Not the root of the expected checkout.")
    require(git(root, "symbolic-ref", "--short", "HEAD") == BRANCH,
            "Checkout is not attached to main.")
    require(git(root, "remote", "get-url", "origin") in {
        f"https://github.com/{REPOSITORY}", f"https://github.com/{REPOSITORY}.git"},
        "Unexpected origin repository.")
    require(git(root, "status", "--porcelain=v1", "--untracked-files=all") == "",
            "Checkout is not clean; no writes permitted.")
    cname_path = root / "CNAME"
    index_path = root / "index.html"
    require(cname_path.is_file() and not cname_path.is_symlink() and index_path.is_file()
            and not index_path.is_symlink(), "Expected non-symlink CNAME and index.html missing.")
    require(cname_path.read_bytes() in {CNAME.encode("ascii"), (CNAME + "\n").encode("ascii")},
            "CNAME differs from the authorized domain.")
    require(index_path.stat().st_size <= MAX_HTML_BYTES, "Existing index.html exceeds the safe limit.")
    current = index_path.read_bytes()
    current_blob = git(root, "rev-parse", "HEAD:index.html")
    require(blob_sha(current) == current_blob, "Working-tree index.html differs from the HEAD blob.")
    return current_blob, current


def assert_remote_tip(root: Path, expected_commit: str) -> None:
    remote = git(root, "ls-remote", "--heads", "origin", f"refs/heads/{BRANCH}")
    require(remote == f"{expected_commit}\trefs/heads/{BRANCH}",
            "Main advanced since checkout; abort and retry from a fresh commit.")


def write_artifact(root: Path, destination: Path, data: bytes) -> None:
    publish_path = destination.resolve()
    require(not publish_path.is_relative_to(root.resolve()) and not destination.exists()
            and not destination.is_symlink(), "Artifact directory must be new and outside the repo.")
    try:
        destination.mkdir(parents=False, exist_ok=False)
        (destination / "index.html").write_bytes(data)
    except OSError:
        raise LaunchError("Could not stage isolated Pages artifact.") from None
    require({p.name for p in destination.iterdir()} == {"index.html"}
            and (destination / "index.html").read_bytes() == data,
            "Artifact content verification failed.")


def website_matches(expected_sha: str, expected_size: int) -> bool:
    """Best-effort no-op detection after a previous deploy; no data printed."""
    try:
        response = subprocess.run([
            "curl", "--fail", "--silent", "--location", "--compressed", "--proto", "=https",
            "--proto-redir", "=https", "--connect-timeout", "5", "--max-time", "15",
            "--max-filesize", str(expected_size + 1024), "--header", "Cache-Control: no-cache",
            SITE_URL,
        ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return len(response.stdout) == expected_size and sha256(response.stdout) == expected_sha


def push_approved_index(root: Path, data: bytes, old_blob: str) -> str:
    publish_window()
    checked_blob, _ = check_clean_repository(root)
    require(old_blob == checked_blob == PLACEHOLDER_BLOB, "Expected placeholder changed before commit.")
    starting_commit = git(root, "rev-parse", "HEAD")
    assert_remote_tip(root, starting_commit)
    (root / "index.html").write_bytes(data)
    git(root, "add", "--", "index.html")
    require(git(root, "diff", "--cached", "--name-only") == "index.html"
            and git(root, "rev-parse", ":index.html") == blob_sha(data),
            "Staged commit would contain unexpected content.")
    git(root, "-c", "user.name=github-actions[bot]", "-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com", "commit",
        "-m", "Publish MODICUM research site | 2027-01-01")
    commit = git(root, "rev-parse", "HEAD")
    require(git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD") == "index.html"
            and git(root, "rev-parse", "HEAD:index.html") == blob_sha(data),
            "New commit includes unexpected files or changed HTML.")
    publish_window()
    # Deliberately non-force. If main changes concurrently, the operation fails closed.
    git(root, "push", "origin", f"HEAD:refs/heads/{BRANCH}")
    assert_remote_tip(root, commit)
    return commit


def execute(mode: str, root: Path, artifact: Path, api: GitHubAPI | None = None) -> dict[str, str]:
    if mode == "publish":
        publish_window()
    elif mode == "placeholder":
        require(utc_now() < LAUNCH, "Placeholder may not be redeployed after launch time.")
    else:
        require(mode == "preflight", "Unexpected workflow mode.")
    current_blob, current_bytes = check_clean_repository(root)
    approval = load_approval(root / APPROVAL_FILE)
    output = {"deploy": "false", "mode": mode, "sha256": "", "bytes": "", "commit": ""}
    if mode == "placeholder":
        require(current_blob == PLACEHOLDER_BLOB, "Placeholder index.html blob is not exactly the original.")
        assert_remote_tip(root, git(root, "rev-parse", "HEAD"))
        require(utc_now() < LAUNCH, "Placeholder deployment window closed.")
        write_artifact(root, artifact, current_bytes)
        return {**output, "deploy": "true", "sha256": sha256(current_bytes),
                "bytes": str(len(current_bytes)), "commit": git(root, "rev-parse", "HEAD")}

    # Fail before accessing any final asset if no approval exists at launch.
    if mode == "publish":
        require(approval["approved"], "No explicitly approved final revision; no publication performed.")
    api = api or GitHubAPI(os.environ.get("GH_TOKEN", ""))
    draft = api.get_draft()
    if mode == "preflight":
        if "release_id" in approval:
            require(approval["release_id"] == draft.get("id"), "Pinned release ID differs from draft.")
        verified_asset(api, draft, PREFLIGHT_ASSET, len(PREFLIGHT_BYTES), sha256(PREFLIGHT_BYTES))
        fixture = choose_asset(draft, PREFLIGHT_ASSET, len(PREFLIGHT_BYTES))
        print(f"Private draft release ID {draft['id']}; fixture asset ID {fixture['id']}; "
              f"{len(PREFLIGHT_BYTES)} bytes; SHA-256 {sha256(PREFLIGHT_BYTES)}")
        if approval["approved"]:
            data = get_approved_html(api, draft, approval)
            final = choose_asset(draft, FINAL_ASSET, approval["bytes"], approval.get("asset_id"))
            print(f"Approved final asset ID {final['id']}; {len(data)} bytes; SHA-256 {sha256(data)}")
            require(current_blob in {PLACEHOLDER_BLOB, blob_sha(data)}, "Main contains an unexpected index.html.")
            print("Preflight passed: private fixture and explicitly approved final revision verified; no deployment.")
        else:
            require(current_blob == PLACEHOLDER_BLOB, "Main no longer contains the original placeholder.")
            print("Preflight passed: private fixture downloaded/verified. Launch NOT armed; final approval pending.")
        return output

    data = get_approved_html(api, draft, approval)
    final_blob = blob_sha(data)
    require(current_blob in {PLACEHOLDER_BLOB, final_blob}, "Main contains an unexpected index.html; not overwritten.")
    if current_blob == final_blob:
        require(current_bytes == data, "Existing final index.html does not match the approved bytes.")
        commit = git(root, "rev-parse", "HEAD")
        assert_remote_tip(root, commit)
        if website_matches(approval["sha256"], approval["bytes"]):
            print("Approved final revision is already live over HTTPS; no duplicate deployment.")
            return {**output, "sha256": approval["sha256"], "bytes": str(approval["bytes"]), "commit": commit}
        print("Approved final revision already committed; retrying Pages deployment.")
    else:
        commit = push_approved_index(root, data, current_blob)
        print("Approved final revision committed to main; preparing Pages deployment.")
    publish_window()
    assert_remote_tip(root, commit)
    write_artifact(root, artifact, data)
    return {**output, "deploy": "true", "sha256": approval["sha256"],
            "bytes": str(approval["bytes"]), "commit": commit}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("preflight", "placeholder", "publish"), required=True)
    parser.add_argument("--artifact-dir", required=True, type=Path)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    try:
        output = execute(args.mode, args.root.resolve(), args.artifact_dir)
        output_file = os.environ.get("GITHUB_OUTPUT")
        if output_file:
            with open(output_file, "a", encoding="utf-8") as handle:
                for key, value in output.items():
                    handle.write(f"{key}={value}\n")
    except LaunchError as error:
        print(f"MODICUM: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError):
        # Unexpected data/filesystem error: avoid tracebacks containing draft content.
        print("MODICUM: Unexpected validation or filesystem error; blocked.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
