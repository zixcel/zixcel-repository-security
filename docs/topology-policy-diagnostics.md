# Topology v1 diagnostic contract candidate

The Python entry point catches ValueError/OSError/subprocess failures and returns
failure. Its behavioral tests require license disagreements to be visible, but
do not promise the parser implementation's wording for broken JSON/TOML. The
Rust pilot preserves successful output and all managed admission decisions.

The corpus remains **87 cases**. Exactly 84 retain identical stdout/stderr.
Three existing cases explicitly record this proposed diagnostic-only change:

| Input | Python stderr | Proposed Rust stderr |
|---|---|---|
| Broken package.json (`not json`) | `Expecting value: line 1 column 1 (char 0)` | `Invalid package.json` |
| Broken OSS policy JSON (`not json`) | `Expecting value: line 1 column 1 (char 0)` | `Invalid OSS policy JSON` |
| TOML 1.1 inline-table newline | `Invalid initial character for a key part (at line 1, column 12)` | `Invalid manifest TOML` |

Each writes one newline-terminated diagnostic to stderr, no stdout, and exits 1.
All remain rejected; TOML 1.1 syntax is not admitted. These are intentional
contextual syntax diagnostics, not claims of byte-identical Python parser output.
No input value or source excerpt is emitted. Semantic policy messages (missing
files, forbidden tracked paths, invalid exception types, license mismatch) remain
unchanged. The fixture metadata asserts the exact old/new text for these three
cases; any additional diagnostic drift fails the oracle comparison.

Accepting this narrower syntax-message contract is an explicit cutover review
item. Until then the existing Topology Python/mypy workflow remains authoritative.
The local shadow script continues to reject any byte-level diagnostic difference.
