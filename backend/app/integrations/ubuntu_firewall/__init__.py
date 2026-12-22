"""Ubuntu SSH firewall integration (Phase 8).

Key-based SSH only, host keys always verified, and the only remote command
ever sent is the fixed restricted-helper invocation in `ssh_client`:
`sudo -n /usr/local/sbin/ir-ufw-helper` with a validated JSON payload on
stdin. No shell interpolation, no arbitrary commands, no passwords.

Intentionally import-free (see policy_engine package note on cycles).
"""
