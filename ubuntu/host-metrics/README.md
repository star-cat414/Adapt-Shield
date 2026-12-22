# Restricted host-metrics helper

`ir-host-metrics` is a read-only companion to the UFW firewall helper. It reports Ubuntu
CPU/memory/disk/uptime/network counters as a single JSON object so the SOC dashboard System
Health page can show real host metrics without any arbitrary SSH or shell access.

## Security model (mirrors `ir-ufw-helper`)

- Dedicated system user `ir-metrics` (home `/var/lib/ir-metrics`, shell `/bin/bash` —
  sshd needs a real shell to execute the forced command; the restriction is the
  `authorized_keys` forced command below, not the shell).
- Key-only SSH. The single `authorized_keys` entry pins a **forced command**:
  `command="/usr/local/sbin/ir-host-metrics",no-agent-forwarding,no-port-forwarding,no-pty,no-X11-forwarding`
  — even with the private key, the holder can run nothing except this metrics script.
- The script needs **no sudo**: it reads only world-readable `/proc` + `/sys` counters and
  `statvfs("/")`, takes no arguments, ignores stdin, and never interpolates client input.
- The backend must present the key and verify the host key against its pinned
  `known_hosts` (`RejectPolicy`); see `backend/app/integrations/host_metrics/client.py`.

## Install (on Ubuntu, as an administrator)

```bash
sudo install -m 0755 -o root -g root ir-host-metrics /usr/local/sbin/ir-host-metrics
python3 -m py_compile /usr/local/sbin/ir-host-metrics

sudo useradd --system --create-home --home-dir /var/lib/ir-metrics \
  --shell /bin/bash ir-metrics
sudo install -d -m 0700 -o ir-metrics -g ir-metrics /var/lib/ir-metrics/.ssh
# authorized_keys contains exactly one forced-command line (see above) - mode 0600.
sudo install -m 0600 -o ir-metrics -g ir-metrics authorized_keys \
  /var/lib/ir-metrics/.ssh/authorized_keys

# Smoke test (should print one JSON object):
sudo -u ir-metrics /usr/local/sbin/ir-host-metrics
```

Backend configuration (gitignored `backend/.env`): `HOST_METRICS_ENABLED=true`,
`HOST_METRICS_SSH_USERNAME=ir-metrics`,
`HOST_METRICS_SSH_PRIVATE_KEY_PATH=<key path>` (host/port/known-hosts/timeouts reuse the
`UBUNTU_SSH_*` settings). Remove the user/key/helper to revoke access completely.
