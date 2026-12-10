# Chunk read errors: pinned Node consumer qualification

The `node-chunk-read-recovery` CI job tests this Core candidate against Node
`86a254841276ede899b22379a9cdea4f9632465a`. Node's actual `zvm-core` gitlink
remains `29e6d9b30be94de3772c850c7a1e9811585a8833`. The job installs the
candidate through an explicit test-only module override.

The combined workflow compiles the candidate once. The same binary runs the
four existing full-client recovery groups and the chunk-read recovery test.
The job validates all five groups, all three chunk-read subtests, and the
empty MessagePasser compatibility subtest. Historical CI evidence remains
attached to the source reviewed in
[Core pull request 2](https://github.com/Zenoglyphs-VM/zvm-core/pull/2).

The positive test uses the unchanged real op-geth defaults, authenticated
catalyst API, file SQLite store, production CLI, original EOA order signatures
and original complete canonical-state oracle. NoM observations are synthetic.
After valid startup at momentum 7 / engine block 6 it separately injects an
invalid chunk author, an unreadable momentum, and a missing chunks table.
At least two actual production source requests for momentum 8, the production
read-error log, the unchanged SQL head and equal unchanged RPC/direct engine
headers must be observed before an owned exit 86 skips service cleanup.

The failed target is retained without repair. Another independent restore of
the untouched valid cold pair must process the same original momentum 8 and
reach momentum 9. All original canonical tables, balances, ownership, orders,
chunks, deferred data and receipt/state roots must match an independent
sequential reference. Initial signatures are never replaced or resubmitted.
The original source and backup must remain byte-identical.

The consumer fixture adds a test-only observer and updates the empty
MessagePasser case to match the combined Core. The real Engine's original
payload supplies the expected block hash. The test verifies that the Core
wrapper returns the bound empty root, the Engine accepts the payload, and
the same block becomes canonical. The other recovery cases and their state
oracles are retained. The module override lives outside tracked source.
Final source verification checks the declared deltas and module sums.

Acceptance of a real operator backup, independently signed NoM inputs,
kernel termination, hardware power loss, additional platforms and a
production release requires the corresponding operational evidence.
