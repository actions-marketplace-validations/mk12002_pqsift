# Known gaps and roadmap

What pqsift does not do well yet. When you close a gap, move it to the changelog; when a change
adds a limitation, list it here.

## Open, most valuable first

1. **Not on PyPI.** The name `pqsift` was free in December 2026 and the release workflow is ready;
   the first upload needs the maintainer's account ([steps](RELEASING.md)).
2. **Live endpoints.** Which groups and certificates a server really uses, above all whether it
   negotiates `X25519MLKEM768`. It would need network access, so it must be a separate, explicit
   command.
3. **Container images**, and more from compiled files: argument values on ARM and in Windows
   programs, Rust symbols, Android `.dex`, configuration files inside a `.jar`, and which functions
   of a Go program call cryptography directly.
4. **Reachability.** Separating cryptography your service can reach from code nobody calls.
5. **Wrappers.** Names that pass through several functions before the cryptographic call. Constants
   shared between files are followed, and names assembled within one file are worked out; deeper
   flow is not.
6. **No cache.** Every run reads everything. Measured speed is roughly 100 to 700 files per second on a laptop,
   depending on file size.
7. **More policies:** BSI TR-02102, PCI DSS. Their text must be checked at the source first.

## Limits of the approach

- A scan of files cannot see algorithms chosen at run time or negotiated by library defaults.
- A CBOM is an inventory. It does not prove correct use.
- Languages other than Python are matched by pattern, because a parser for each would end the
  zero-dependency rule.
- Home-made cryptography is recognised by published constants and a few shapes. S-boxes computed at
  start-up, obfuscated code and unusual designs are missed.
- Constant folding stops at anything that is not a plain text operation, by design: scanned code is
  never run.
- Keystores show their certificates and what protects them, not the keys inside.
- Policies check algorithms, and parameters where the source names them. Passing is not
  certification.

## Not planned

A hosted service, accounts, telemetry, automatic code rewriting, or anything that attacks
cryptography.
