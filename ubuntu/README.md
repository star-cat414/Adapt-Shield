# Ubuntu Integration Assets

This directory is reserved for the Ubuntu Server side of the project:

- restricted firewall helper documentation;
- allow-listed helper scripts and their tests;
- deployment notes for the dedicated firewall user;
- audit and validation procedures.

**Phase 1 does not contain SSH execution, firewall commands or automated responses.** No
credentials belong in this directory. Do not add private keys or real host details.

The existing Ubuntu environment (Wazuh, Suricata, Nginx, UFW, SSH and dedicated firewall
user) was configured manually before this application foundation. Integration will be added
in a later phase through a narrow, explicitly allow-listed helper interface.

See `docs/architecture.md` for the trust boundaries.
