# Security notes

- **Entropy:** `mlkem768_keygen` / encaps require caller-supplied random seeds (`*_random` helpers use `/dev/urandom`). Do not use predictable seeds in production.
- **PSK / IDs:** `TUNNEL_PSK_HEX` and peer labels must be managed like any long-term secret and peer identity binding.
- **Memory:** Plaintext queues are bounded via `TUNNEL_MAX_QUEUE_MB` / `TUNNEL_MAX_QUEUE_BYTES` and `TUNNEL_QUEUE_DEPTH`; set caps for your deployment so the process cannot grow unbounded if peers flood data.
- **Scope:** This is a protocol integration prototype, not a full VPN product (routing, policy, hardening, and independent review still required before high-assurance deployment).
