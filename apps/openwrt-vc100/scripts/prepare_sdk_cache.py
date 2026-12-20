#!/usr/bin/env python3
"""Initialize the SDK at Docker build time so the upstream GHA cache includes it."""
import pathlib
import sys


def prepare(action_dir):
    dockerfile = action_dir / "Dockerfile"
    original = dockerfile.read_text()
    marker = "# Initialize SDK before exporting the Docker cache."
    if marker in original:
        return
    if original.count("ENTRYPOINT ") != 1:
        raise ValueError("Unexpected upstream SDK Dockerfile: expected one ENTRYPOINT")
    # Keep the upstream signature/checksum verification and archive extraction.
    # setup.sh is normally invoked at runtime, outside the cached image layers.
    layer = r'''# Initialize SDK before exporting the Docker cache.
RUN set -eu; \
    export UPSTREAM_URL="https://downloads.openwrt.org"; \
    printf "dns_timeout = 15\nconnect_timeout = 15\nread_timeout = 60\ntries = 5\nwaitretry = 5\nretry_connrefused = on\nretry_on_host_error = on\nretry_on_http_error = 429,500,502,503,504\ncontinue = on\n" > ~/.wgetrc; \
    if [ ! -x scripts/feeds ]; then bash setup.sh; fi; \
    test -x scripts/feeds; \
    test -f feeds.conf.default; \
    rm -f setup.sh

'''
    dockerfile.write_text(original.replace("ENTRYPOINT ", layer + "ENTRYPOINT ", 1))


if __name__ == "__main__":
    prepare(pathlib.Path(sys.argv[1]))
