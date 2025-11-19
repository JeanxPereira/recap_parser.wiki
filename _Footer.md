---

## 12. Summary

This document describes:

- The full **asset loading pipeline** in Darkspore,
- The internal `TypeDesc` / `FieldDesc` system,
- How layout hashes (`layoutHash` / `typeCrc`) are used for compatibility checking,
- The exact semantics of the “fix-up” phase implemented by `sub_9CD2C0`,
- The structure of the asset catalog (`catalog_131.bin`),
- The role (and non-critical nature) of `MagicNumbers` for parsing.

With this information, a third-party parser can:

- read the same asset binaries that the game consumes,
- reconstruct the in-memory `AssetData::Xxx` structures as the game sees them,
- and remain robust across assets as long as `typeCrc` matches the reconstructed `TypeDesc` layout hash for the given type.
