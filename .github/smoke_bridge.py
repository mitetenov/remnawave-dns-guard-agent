"""Start the built image with the bridge Compose file and verify its first heartbeat."""

import json
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Panel(BaseHTTPRequestHandler):
    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path != "/api/bridge/poll" or data.get("agent_id") != "smoke-bridge":
            self.send_error(400)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"bridge_batch_results":true,"jobs":[]}')
        self.server.polled.set()


def main():
    with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(("127.0.0.1", 0), Panel) as panel:
        panel.polled = threading.Event()
        threading.Thread(target=panel.serve_forever, daemon=True).start()
        root = Path(directory)
        for filename in ("docker-compose.yaml", "docker-compose.bridge.yaml"):
            shutil.copyfile(filename, root / filename)
        (root / ".env").write_text(
            "COMPOSE_FILE=docker-compose.bridge.yaml:smoke.yaml\n"
            "AGENT_ID=smoke-bridge\nAGENT_TOKEN=ci-only-bridge-token-0000000000000000\n"
            f"CONTROL_PLANE_URL=http://127.0.0.1:{panel.server_port}\n"
            "ALLOW_INSECURE_HTTP=true\nCONTROL_URLS=https://127.0.0.1\n"
        )
        (root / "smoke.yaml").write_text(
            "services:\n  agent:\n    image: dns-guard-agent:ci\n    network_mode: host\n"
        )
        compose = ["docker", "compose", "-p", "dns-guard-bridge-smoke"]
        try:
            subprocess.run([*compose, "up", "-d", "--wait", "--wait-timeout", "60", "--pull", "never"], cwd=root, check=True)
            if not panel.polled.is_set():
                raise RuntimeError("bridge did not poll the fixture")
            container = subprocess.check_output([*compose, "ps", "-q", "agent"], cwd=root, text=True).strip()
            config = json.loads(subprocess.check_output(["docker", "inspect", container]))[0]["HostConfig"]
            if (config["NanoCpus"], config["Memory"]) != (500_000_000, 64 * 1024**2):
                raise RuntimeError(f'unexpected resource limits: {config["NanoCpus"]}, {config["Memory"]}')
        finally:
            subprocess.run([*compose, "down"], cwd=root, check=True)
            panel.shutdown()


if __name__ == "__main__":
    main()
