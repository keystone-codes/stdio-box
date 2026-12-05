"""JWKS stand-in on the test network. The public test set only; no gateway."""

import json
import subprocess

from tests.support.facade import TEST_ISSUER, TEST_JWKS

JWKS_URL = "http://keystone-jwks:8080/.well-known/keystone-identity-jwks.json"
ISSUER = TEST_ISSUER
_PATH = "/.well-known/keystone-identity-jwks.json"


def box_identity_env() -> list[str]:
    return [
        "-e",
        f"BOX_IDENTITY_JWKS_URL={JWKS_URL}",
        "-e",
        f"BOX_IDENTITY_ISSUER={ISSUER}",
    ]


def start_jwks_container(*, name: str, network: str, image: str) -> None:
    """Run ``image`` as ``keystone-jwks`` and serve ``TEST_JWKS`` on port 8080."""
    if not name.startswith("dev-sb-0-"):
        raise RuntimeError("container name must start with dev-sb-0-")
    result = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            name,
            "--network",
            network,
            "--network-alias",
            "keystone-jwks",
            "--entrypoint",
            "python3",
            image,
            "-c",
            _server_source(),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


def _server_source() -> str:
    payload = json.dumps(TEST_JWKS, separators=(",", ":"))
    return (
        "import json\n"
        "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
        f"BODY = json.dumps(json.loads({payload!r})).encode()\n"
        f"PATH = {_PATH!r}\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        if self.path.split('?', 1)[0] != PATH:\n"
        "            self.send_response(404)\n"
        "            self.end_headers()\n"
        "            return\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type', 'application/json')\n"
        "        self.send_header('Content-Length', str(len(BODY)))\n"
        "        self.end_headers()\n"
        "        self.wfile.write(BODY)\n"
        "    def log_message(self, format, *args):\n"
        "        return\n"
        "ThreadingHTTPServer(('0.0.0.0', 8080), Handler).serve_forever()\n"
    )
