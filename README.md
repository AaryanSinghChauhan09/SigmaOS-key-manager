# SigmaOS-key-manager

Encryption key lifecycle management for SigmaOS.

## Features

- **Key Types**: Symmetric, asymmetric, signature, KEK, DEK
- **Algorithms**: AES-256/128, ChaCha20-Poly1305, RSA-2048/4096, Ed25519, ECDSA-P256
- **Material References**: File paths, HSM handles, secret manager IDs — never inline key material
- **Lifecycle**: Active → PendingRotation → Revoked/Expired states
- **Rotation Tracking**: Mark rotations, find keys pending rotation by age
- **Expiry**: Configurable expiration per key
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/key-manager.json`

## CLI

```
sigmaos-key-manager keys
sigmaos-key-manager usable
sigmaos-key-manager add <id> <name> <type> <algo> <bits> <material-path>
sigmaos-key-manager remove <id>
sigmaos-key-manager get <id>
sigmaos-key-manager revoke <id>
sigmaos-key-manager rotate <id>
sigmaos-key-manager expire <id> <days>
sigmaos-key-manager pending-rotation <days>
sigmaos-key-manager stats
sigmaos-key-manager path
```

## Security Note

This manager stores **metadata only**. Key material must live in a file with restrictive permissions, an HSM, or a secret manager — referenced via `KeyMaterialRef`.

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-luks](https://github.com/AaryanSinghChauhan09/SigmaOS-luks) — LUKS disk encryption helpers for SigmaOS
- [SigmaOS-privilege-manager](https://github.com/AaryanSinghChauhan09/SigmaOS-privilege-manager) — SigmaOS privilege manager for sudo/doas-like privilege escalation
- [SigmaOS-security-scanner](https://github.com/AaryanSinghChauhan09/SigmaOS-security-scanner) — Security vulnerability scanning
