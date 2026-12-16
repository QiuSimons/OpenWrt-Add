#!/usr/bin/env python3
"""Fetch digest-pinned VC100 OCI images without Docker (standard library only)."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

REPOSITORY = "joaoeraphaela624/vc100"
REGISTRY = "https://registry-1.docker.io/v2/" + REPOSITORY + "/"
ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
MAX_BLOB = 512 * 1024 * 1024
MAX_BINARY = 128 * 1024 * 1024


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirect = super().redirect_request(req, fp, code, msg, headers, newurl)
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise ValueError("Registry redirect must use HTTPS")
        if redirect and urllib.parse.urlsplit(req.full_url).netloc != urllib.parse.urlsplit(newurl).netloc:
            redirect.remove_header("Authorization")
        return redirect


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def digest_value(value):
    if not isinstance(value, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("Invalid OCI SHA256 digest")
    return value


def atomic_write(path, data, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix="." + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def normalize_arch(arch):
    if arch == "x86_64" or arch == "amd64":
        return "amd64"
    if arch == "arm64" or arch == "aarch64" or arch.startswith("aarch64_"):
        return "arm64"
    raise ValueError("Supported architectures: x86_64 and aarch64 only")


def validate_binary(data, arch):
    if len(data) < 64 or len(data) > MAX_BINARY or data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected a little-endian ELF64 executable")
    if struct.unpack_from("<H", data, 18)[0] != {"amd64": 62, "arm64": 183}[arch]:
        raise ValueError("ELF machine does not match the requested architecture")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", data, 54)
    if phsize < 56 or not phnum or phoff + phsize * phnum > len(data):
        raise ValueError("Invalid ELF program header table")
    for index in range(phnum):
        if struct.unpack_from("<I", data, phoff + index * phsize)[0] in (2, 3):
            raise ValueError("Upstream binary is no longer statically linked")
    if b"\xff Go buildinf:" not in data or b"CGO_ENABLED=0" not in data:
        raise ValueError("Expected a Go binary built with CGO_ENABLED=0")


class Registry:
    def __init__(self):
        self.opener = urllib.request.build_opener(SafeRedirect())
        self.token = None

    def read(self, url, authenticated=False, limit=MAX_BLOB):
        headers = {"User-Agent": "openwrt-vc100/0.1", "Accept": ACCEPT}
        if authenticated:
            if self.token is None:
                auth_url = "https://auth.docker.io/token?" + urllib.parse.urlencode({
                    "service": "registry.docker.io", "scope": "repository:" + REPOSITORY + ":pull",
                })
                self.token = json.loads(self.read(auth_url, limit=1024 * 1024))["token"]
            headers["Authorization"] = "Bearer " + self.token
        for attempt in range(3):
            try:
                with self.opener.open(urllib.request.Request(url, headers=headers), timeout=60) as response:
                    data = response.read(limit + 1)
                    if len(data) > limit:
                        raise ValueError("Registry response exceeds the size limit")
                    return data
            except urllib.error.HTTPError as error:
                if error.code not in (429, 500, 502, 503, 504) or attempt == 2:
                    raise
            except OSError:
                if attempt == 2:
                    raise
            time.sleep(2 ** attempt)

    def object(self, path, expected=None, limit=4 * 1024 * 1024):
        data = self.read(REGISTRY + path, authenticated=True, limit=limit)
        actual = "sha256:" + sha256(data)
        if expected and actual != digest_value(expected):
            raise ValueError("OCI object digest mismatch")
        return json.loads(data), actual

    def binary(self, manifest, arch):
        # Upper layers replace or whiteout files from lower layers.
        for layer in reversed(manifest["layers"]):
            digest = digest_value(layer["digest"])
            if layer.get("size", MAX_BLOB + 1) > MAX_BLOB:
                raise ValueError("OCI layer is too large")
            payload = self.read(REGISTRY + "blobs/" + digest, authenticated=True)
            if "sha256:" + sha256(payload) != digest:
                raise ValueError("OCI layer digest mismatch")
            found = None
            removed = False
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
                for member in archive:
                    name = member.name
                    while name.startswith("./"):
                        name = name[2:]
                    name = name.lstrip("/")
                    if name in (".wh.ac", ".wh..wh..opq"):
                        removed = True
                    if name == "ac":
                        if not member.isfile() or member.size > MAX_BINARY:
                            raise ValueError("/ac must be a regular executable file")
                        found = archive.extractfile(member).read(MAX_BINARY + 1)
            if found is not None:
                validate_binary(found, arch)
                return found
            if removed:
                break
        raise ValueError("Image does not contain /ac")

    def resolve(self):
        index, index_digest = self.object("manifests/latest")
        platforms = {}
        binaries = {}
        for entry in index.get("manifests", []):
            platform = entry.get("platform", {})
            arch = platform.get("architecture")
            if platform.get("os") != "linux" or arch not in ("amd64", "arm64"):
                continue
            if platform.get("variant", "") not in ("", "v8"):
                continue
            if arch in platforms:
                raise ValueError("Ambiguous platform in upstream index")
            digest = digest_value(entry["digest"])
            manifest, _ = self.object("manifests/" + digest, expected=digest)
            config_digest = digest_value(manifest["config"]["digest"])
            config, _ = self.object("blobs/" + config_digest, expected=config_digest)
            if config.get("os") != "linux" or config.get("architecture") != arch:
                raise ValueError("Image configuration architecture mismatch")
            binary = self.binary(manifest, arch)
            platforms[arch] = {
                "manifest": digest, "created": config.get("created"),
                "sha256": sha256(binary), "size": len(binary),
            }
            binaries[arch] = binary
        if set(platforms) != {"amd64", "arm64"}:
            raise ValueError("Upstream must provide both amd64 and arm64")
        return {"schema": 1, "image": REPOSITORY, "tag": "latest",
                "digest": index_digest, "platforms": platforms}, binaries


def load_lock(path):
    lock = json.loads(Path(path).read_text())
    if lock.get("schema") != 1 or lock.get("image") != REPOSITORY:
        raise ValueError("Unexpected lock schema or repository")
    digest_value(lock["digest"])
    if not re.fullmatch(r"[0-9.]+", lock["version"]):
        raise ValueError("Invalid package version")
    if set(lock["platforms"]) != {"amd64", "arm64"}:
        raise ValueError("Missing locked architecture")
    for platform in lock["platforms"].values():
        digest_value(platform["manifest"])
        digest_value("sha256:" + platform["sha256"])
    return lock


def extract(lock_path, arch, output, cache):
    lock = load_lock(lock_path)
    arch = normalize_arch(arch)
    expected = lock["platforms"][arch]
    cached = Path(cache) / (expected["sha256"] + ".bin")
    binary = None
    if cached.is_file():
        candidate = cached.read_bytes()
        if sha256(candidate) == expected["sha256"]:
            binary = candidate
    if binary is None:
        client = Registry()
        digest = expected["manifest"]
        manifest, _ = client.object("manifests/" + digest, expected=digest)
        binary = client.binary(manifest, arch)
    validate_binary(binary, arch)
    if sha256(binary) != expected["sha256"] or len(binary) != expected["size"]:
        raise ValueError("Extracted binary does not match upstream.json")
    atomic_write(cached, binary, 0o755)
    atomic_write(output, binary, 0o755)
    print(arch + ": " + expected["sha256"] + " -> " + str(output))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("extract")
    command.add_argument("--lock", type=Path, default=Path(__file__).with_name("upstream.json"))
    command.add_argument("--arch", required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--cache", type=Path, required=True)
    args = parser.parse_args()
    extract(args.lock, args.arch, args.output, args.cache)


if __name__ == "__main__":
    main()
