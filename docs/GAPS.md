# Known gaps and roadmap

What Lattice does not do well yet. When you close a gap, move it to the changelog; when a change
adds a limitation, list it here.

## Open, most valuable first

1. **Not on PyPI.** The release workflow is ready; the first upload needs the maintainer's account
   ([steps](RELEASING.md)).
2. **Live endpoints.** Which groups and certificates a server really uses, above all whether it
   negotiates `X25519MLKEM768`. It would need network access, so it must be a separate, explicit
   command.
3. **Containers and binaries.** Cryptographic libraries inside images, and symbols in compiled
   files.
4. **Reachability.** Separating cryptography your service can reach from code nobody calls.
5. **Wrappers.** Names that pass through several functions before the cryptographic call. Constants
   shared between files are followed; deeper flow is not.
6. **No cache.** Every run reads everything. Measured speed is roughly 40 to 230 files per second on a laptop,
   depending on file size.
7. **More policies:** BSI TR-02102, PCI DSS. Their text must be checked at the source first.

## Limits of the approach

- A source scan cannot see algorithms chosen at run time or negotiated by library defaults.
- A CBOM is an inventory. It does not prove correct use.
- Languages other than Python are matched by pattern, because a parser for each would end the
  zero-dependency rule.
- Home-made cryptography is not recognised.
- Private keys stay closed, so a PKCS#8 key is listed without its algorithm.
- Policies check algorithms, and parameters where the source names them. Passing is not
  certification.
- `.gitignore`: root file only, no negation. It errs towards scanning more.

## Not planned

A hosted service, accounts, telemetry, automatic code rewriting, or anything that attacks
cryptography.
