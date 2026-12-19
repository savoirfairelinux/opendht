# Copyright (c) 2026 Savoir-faire Linux Inc.
# SPDX-License-Identifier: MIT

"""Stop dhtnode while a proxy PUT is waiting for its peer's reply."""

import http.client
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path


def wait_for(condition):
    deadline = time.monotonic() + 10
    while not condition():
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Waiting for {condition.__name__}")
        time.sleep(0.01)


@contextmanager
def node(state, *args):
    proc = subprocess.Popen([sys.argv[1], "--service", "-f", str(state), *args])
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def test_shutdown(root):
    with socket.socket(socket.AF_INET6) as probe:
        probe.bind(("::1", 0))
        port = probe.getsockname()[1]

    def connection():
        return closing(http.client.HTTPConnection("::1", port, timeout=5))

    def connected():
        try:
            with connection() as client:
                client.request("GET", "/node/info")
                response = client.getresponse()
                return response.status == 200 and json.load(response)["ipv4"]["good"] > 0
        except ConnectionRefusedError:
            return False

    with node(root / "peer") as peer:
        ports = root / "peer_port.txt"
        wait_for(lambda: ports.exists() and len(ports.read_text().split()) == 2)
        bootstrap = "127.0.0.1:" + ports.read_text().split()[0]
        state = root / "proxy"
        with node(state, "-b", bootstrap, "--proxyserver", str(port), "--proxy-addr", "::1") as proxy:
            wait_for(connected)
            key = "/key/0123456789abcdef0123456789abcdef01234567"
            with connection() as listener, connection() as writer:
                listener.request("GET", key + "/listen")
                stream = listener.getresponse()
                peer.send_signal(signal.SIGSTOP)
                try:
                    os.waitpid(peer.pid, os.WUNTRACED)
                    writer.request("POST", key, '{"id":"42","type":0,"data":"YQ=="}')
                    # The local listen fires before the remote announcement is acknowledged.
                    if json.loads(stream.readline())["id"] != "42" or select.select([writer.sock], [], [], 0)[0]:
                        raise AssertionError("Expected an unacknowledged local PUT")
                    proxy.terminate()
                    wait_for(state.exists)
                finally:
                    peer.send_signal(signal.SIGCONT)
                if proxy.wait(timeout=10) != 0:
                    raise subprocess.CalledProcessError(proxy.returncode, proxy.args)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        test_shutdown(Path(directory))
