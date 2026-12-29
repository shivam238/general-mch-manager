"""Lightweight headless MC Host Manager peer & local runner agent."""
from __future__ import annotations

import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from utils.cluster_api import handle_cluster_get, handle_cluster_post, win_providers
from utils.cluster_state import load_cluster_config
from utils.server_controller import ServerController

mc_agent_server = ServerController()


class AgentHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class AgentHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if handle_cluster_get(self, self.path, mc_agent_server):
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if handle_cluster_post(self, self.path, mc_agent_server):
            return
        self.send_response(404)
        self.end_headers()


def run_agent(bind_host: str | None = None, port: int | None = None) -> None:
    cfg = load_cluster_config()
    host = bind_host or os.environ.get("MC_AGENT_BIND", "0.0.0.0")
    listen_port = int(port or os.environ.get("MC_AGENT_PORT") or cfg.get("agent_port") or 7842)
    srv = AgentHTTPServer((host, listen_port), AgentHandler)

    def _shutdown(_signum, _frame):
        try:
            if mc_agent_server.is_running():
                mc_agent_server.stop(timeout_seconds=120.0)
            win_providers.stop_all()
        finally:
            raise SystemExit(0)

    for sig in ("SIGINT", "SIGTERM"):
        if hasattr(signal, sig):
            signal.signal(getattr(signal, sig), _shutdown)

    print(f"[mc-agent] Listening on {host}:{listen_port} (node_id={cfg['node_id']})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if mc_agent_server.is_running():
            mc_agent_server.stop(timeout_seconds=120.0)
        win_providers.stop_all()
        srv.server_close()


if __name__ == "__main__":
    run_agent()
