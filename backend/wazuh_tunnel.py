"""Local SSH tunnel to the Ubuntu VM for Wazuh Manager (55000) and Indexer (9200).

The backend talks to Wazuh at https://localhost:55000 and
https://127.0.0.1:9200 because the Wazuh certificates are issued for those
names. On the Windows host nothing listens there, so this script forwards
both ports over SSH to 127.0.0.1 on the VM, where Wazuh actually runs.

Credentials come from backend/.env (UBUNTU_SSH_*) and the VM host key is
pinned via UBUNTU_SSH_KNOWN_HOSTS_FILE. Run it in its own terminal and
leave it running while the backend is up:

    python wazuh_tunnel.py
"""

from __future__ import annotations

import select
import socket
import threading
import time
from pathlib import Path

import paramiko

ENV_PATH = Path(__file__).resolve().parent / ".env"
FORWARDS: list[tuple[int, int]] = [(55000, 55000), (9200, 9200)]  # (local, vm)


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def pump(source, dest) -> None:
    try:
        while True:
            readable, _, _ = select.select([source], [], [], 30)
            if source in readable:
                data = source.recv(65536)
                if not data:
                    break
                dest.sendall(data)
    except (OSError, EOFError):
        pass
    finally:
        try:
            dest.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client_conn: socket.socket, transport, dst_port: int) -> None:
    try:
        channel = transport.open_channel(
            "direct-tcpip", ("127.0.0.1", dst_port), client_conn.getpeername()
        )
    except Exception:  # noqa: BLE001 - one failed forward must not kill the tunnel
        client_conn.close()
        return
    threading.Thread(target=pump, args=(client_conn, channel), daemon=True).start()
    pump(channel, client_conn)
    try:
        channel.close()
    except Exception:  # noqa: BLE001
        pass
    client_conn.close()


def serve_forever() -> None:
    env = load_env()
    host = env.get("UBUNTU_SSH_HOST", "")
    port = int(env.get("UBUNTU_SSH_PORT", "22"))
    username = env.get("UBUNTU_SSH_USERNAME", "")
    password = env.get("UBUNTU_SSH_PASSWORD", "")
    known_hosts = env.get("UBUNTU_SSH_KNOWN_HOSTS_FILE", "")
    if not (host and username and (password or env.get("UBUNTU_SSH_PRIVATE_KEY_PATH"))):
        raise SystemExit("UBUNTU_SSH_HOST / USERNAME / credentials are not set in backend/.env")

    while True:
        client = paramiko.SSHClient()
        if known_hosts:
            client.load_host_keys(known_hosts)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        listeners: list[socket.socket] = []
        try:
            kwargs: dict = {
                "hostname": host,
                "port": port,
                "username": username,
                "timeout": 15,
                "banner_timeout": 15,
                "auth_timeout": 15,
            }
            if password:
                kwargs["password"] = password
            elif env.get("UBUNTU_SSH_PRIVATE_KEY_PATH"):
                kwargs["key_filename"] = env["UBUNTU_SSH_PRIVATE_KEY_PATH"]
            client.connect(**kwargs)
            transport = client.get_transport()
            transport.set_keepalive(30)
            for local_port, vm_port in FORWARDS:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", local_port))
                listener.listen(50)
                listener.settimeout(1.0)
                listeners.append(listener)

                def accept_loop(sock=listener, dst=vm_port, tr=transport) -> None:
                    while tr.is_active() and not sock.fileno() < 0:
                        try:
                            conn, _ = sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            return
                        threading.Thread(
                            target=handle, args=(conn, tr, dst), daemon=True
                        ).start()

                threading.Thread(target=accept_loop, daemon=True).start()
            print(
                f"Tunnel up: 127.0.0.1:55000 + 127.0.0.1:9200 -> {host} (VM localhost). "
                "Leave this running; Ctrl+C to stop.",
                flush=True,
            )
            while transport.is_active():
                time.sleep(2)
            print("SSH transport dropped; reconnecting in 5s...", flush=True)
        except KeyboardInterrupt:
            break
        except Exception as exc:  # noqa: BLE001 - keep retrying, tunnel is best-effort infra
            print(f"Tunnel error: {type(exc).__name__}: {exc}; retrying in 5s...", flush=True)
        finally:
            # Close listeners so stale accept loops bound to the dead
            # transport cannot keep grabbing (and resetting) connections.
            for listener in listeners:
                try:
                    listener.close()
                except OSError:
                    pass
            client.close()
        time.sleep(5)


if __name__ == "__main__":
    serve_forever()
