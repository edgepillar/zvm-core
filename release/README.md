# Offline release and chain-epoch verification

This package is a local foundation for the release manifest. It does not publish
a release, provision trust keys, sign with a real maintainer key, pull images,
contact a chain, or attest a running service. Those acceptance gates remain open.

Every release has two independently reviewed inputs:

- A schema-1 policy lists the exact repositories, gitlinks, toolchains, images,
  compilers, file requirements and contract IDs, plus a signature quorum of 1..16. Each
  file requirement fixes its ID, kind, repository and relative path. Empty
  inventories are refused except for gitlinks. A gitlink policy key has the form
  `repository:relative/path`.
- A schema-1 manifest binds the canonical policy SHA-256, complete source
  commits/gitlinks, platform-specific tool/compiler artifact bytes, digest-only
  OCI image references, locks, genesis/configuration/deployment files, contract
  addresses and runtime-code hashes. Empty repositories are explicit and must
  verify as clean, unborn Git worktrees with no refs.

The policy is not generated from the manifest being checked. The release owner
must review its complete organization inventory, nested dependencies, supported
platforms, compiler versions, image set, locks and contracts before approving it.
The current organization includes an empty `.github` repository; an omitted repo
and a verified empty repo are different inputs.

`files` contains `id`, `kind`, `repository`, `path`, `bytes` and `sha256`. Exactly
one `rollup`, `l1-genesis`, `l2-genesis` and `deployments` pin is required. Other
kinds are `lock`, `artifact`, `config` and `runtime-code`. Files are read beneath
`files-root/repository/path`, with no link ancestors. Each file is at most 1 GiB;
the declared set is at most 4 GiB. Byte counts and hashes are streamed. A
toolchain/compiler's `fileId` must bind the same SHA-256 in an `artifact` pin.

Contract entries contain `id`, lowercase `address`, `runtimeFile` and
`runtimeCodeHash`. A runtime-code file contains hexadecimal deployed bytecode,
with an optional lowercase `0x` prefix and surrounding whitespace. Its decoded
EVM keccak256 must match `runtimeCodeHash`; raw file bytes are separately pinned
with SHA-256. Genesis predeploy code must also agree with the L2 allocation.
The pinned deployment bindings file is `{schema: 1, contracts: [...]}` with the
same contract records. It records expected code and does not prove live code.

The epoch includes an explicit nonzero 32-byte `id`, canonical decimal L1/L2 chain IDs, nonzero genesis block
hashes, raw rollup/deployment file SHA-256 values, and `isthmus` or `karst` EVM
rules. The verifier uses the normal strict rollup decoder and checks the
signed L2 genesis as bounded UTF-8 JSON with unique object members before
passing it to the execution client decoder. It reconstructs the supported L2
genesis and checks its execution rules and block hash. With an independently
provisioned NoM verifier, it reconstructs the height-1 momentum from the signed
L1 genesis and checks its chain ID and momentum hash against the epoch. The
strict rollup decoder binds the rollup's L1 chain ID to that same epoch.
The operator must rotate the epoch ID on every chain reset, including a reset
that deliberately reuses identical genesis files and chain IDs. A running node
must expose the independently accepted epoch identity before an application can
resume signing. This offline tool cannot detect an undeclared reset.

An epoch fingerprint hashes `ZVM chain epoch v1\n` followed by compact JSON of
the epoch and the contract records sorted by ID. Applications must retain it
with account and operation identity; changing a genesis, configuration,
deployment, address or code hash invalidates the old signing context even if a
chain ID is reused. This package alone does not implement application recovery.

## Canonical messages and signatures

Documents reject duplicate keys, case aliases, unknown nested fields, trailing
values, unsupported schemas and inputs over 1 MiB. Inventories are bounded to
1,024 entries per array. Repository/gitlink/artifact/file/contract collections
are sorted by their name, path or ID. Nil gitlink arrays normalize to `[]`.
Canonical JSON uses Go's compact `encoding/json` representation and the declared
schema field order; it is not an assertion of RFC-8785 conformance.

`release-message` emits the exact bytes to sign:

```sh
zvm release-message -manifest manifest.json -policy policy.json
```

The signing message is `ZVM release manifest v1\n` followed by canonical manifest
JSON, with no added trailing newline. Ed25519 signatures are detached. The
signature envelope is `{schema: 1, signatures: [...]}`; each signature has
`algorithm: "ed25519"`, `keySha256` (SHA-256 of the 32-byte public key) and `value`
(standard padded base64 of the 64-byte signature). Trust keys are supplied
independently as `{schema: 1, keys: [...]}`, containing standard base64 public
keys. No names, email addresses, private keys or machine paths belong in these
public documents. Keys supplied by a manifest are never accepted as trust roots.
Duplicate keys/signatures cannot satisfy a quorum.

```sh
zvm release-verify \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -files-root release-inputs -sources-root source-checkouts \
  -l1-genesis-verifier "$VERIFIER"
```

Build the helper in the independently reviewed go-zenon checkout used by the
release. `CORE_SOURCE`, `NOM_SOURCE` and `VERIFIER` are absolute paths chosen by
the verifier operator. The helper builds against go-zenon's existing module
lock and runs independently of the Core binary. The build requires a C
compiler for go-zenon's secp256k1 dependency.

```sh
CGO_ENABLED=1 GOWORK=off go -C "$NOM_SOURCE" build -mod=readonly -trimpath \
  -o "$VERIFIER" "$CORE_SOURCE/tools/nom-genesis/main.go"
```

The operator provisions and qualifies this executable independently of the
manifest. Core sends the exact SHA-256-pinned L1 genesis bytes to its standard
input, with a 16 MiB input limit and a 30-second execution deadline. The helper
uses go-zenon's genesis validation and construction. Its output must be one
JSON object containing `chainId` and `momentumHash`. An execution error or a
disagreement prevents a receipt. With the option omitted, the default offline
receipt includes `verifiedL1Genesis: false`. Release acceptance requires
`verifiedL1Genesis: true` and separate evidence about the running candidate.

Verification authenticates signatures before reading the input set or running
Git or the NoM helper. Git reads are bounded and do not fetch, initialize, reset or modify source
trees. Git must support `--no-lazy-fetch` and `--no-replace-objects`; an unsupported
Git fails rather than falling back to network access or replacement objects.
Hooks, fsmonitor, global configuration and credential prompts are disabled.
Only builtins inspect repositories and recursive gitlinks; locally configured
submodule commands are not invoked. Every repository must be clean at its
declared HEAD, including initialized recursive dependencies. Each dependency
lock pin must match the bytes of its tracked file at the declared commit,
including a lock inside an initialized gitlink. The verifier streams the
committed Git blob and compares its byte count and SHA-256 to the signed pin.
The source walk is bounded to 1,024 worktrees, depth eight and one minute
total. Each Git read has a ten-second deadline. Metadata output streams have
a 2 MiB limit, and each lock blob has its signed byte limit.
Receipts contain digests/counts and `runtimeObserved: false`, without local paths.
Image references, declared platform/version labels, running binary/image identity,
independent node agreement and production behavior require
separate qualification. A valid offline receipt cannot turn those gates green.

The offline verifier and service assertion producer use the same rollup
configuration rules as the file loader. Repeated members are refused even
when the file digest and signature quorum match. This includes members
with equal values and names that match after JSON unescaping or case folding.

Tests use synthetic tool/image labels, ephemeral signing keys and throwaway Git
repositories. CI tests the shipped L2 configuration/genesis and the matching
NoM genesis profiles offline. CI produces the chain-69 input with the same
`zvm l1-genesis` command used by Devnet and a timestamp from the tracked rollup.
No wallet, container or live chain is started.

## Independent chain observations

After offline verification, an observer can compare the signed release against
two independently operated NoM endpoints and two independently operated L2
execution endpoints at explicit post-genesis heights.

```sh
zvm release-observe-chain \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -l1-rpc "$L1_PRIMARY" -l1-witness-rpc "$L1_WITNESS" -l1-height "$L1_HEIGHT" \
  -l2-rpc "$L2_PRIMARY" -l2-witness-rpc "$L2_WITNESS" -l2-height "$L2_HEIGHT"
```

Use separately selected HTTP or HTTPS authorities for each layer. The
observer provisions their addresses and confirms their operational independence.
The CLI authenticates the manifest before requesting chain IDs, genesis and
common-height headers. It computes L2 block hashes from execution headers and
checks every signed contract code hash on both L2 endpoints at the agreed
block hash using [EIP-1898](https://eips.ethereum.org/EIPS/eip-1898) canonical
block selection. It checks the common heights again before issuing the record.
Any disagreement or unavailable observation prevents a record.

The record contains the manifest and epoch digests, agreed heights and hashes,
signature count and checked contract count. Its scope is chain and bytecode
agreement at those observed heights. Live epoch identity, finality and image
and process identity require their own evidence. Each HTTP response is limited
to 8 MiB and ten seconds and the observation has a two-minute deadline.

Supply `-node-epoch-url`, `-node-witness-epoch-url` and `-files-root`
together to compare the loaded rollup configuration of two operators' ZVM
nodes as part of the same observation. Use their full `/api/epoch` URLs and
verify their operational identity and transport. The verifier checks the raw
rollup file against its signed digest and parses it under the release rules.
It hashes the resulting `rollup.Config` as encoded by Go's `encoding/json`
`Marshal`. Both nodes must report the schema 1 digest and matching L1 and L2
chain IDs and L2 genesis hash before and after the common-height checks.
The receipt includes the loaded configuration digest and two observations
while keeping endpoint URLs local. The response cap is 4 KiB per node read.
Node reports describe the configuration loaded for derivation. Host and
container identity, runtime configuration changes and finality remain
subject to independent observation.

## Candidate verification

`release-verify-candidate` verifies one signed manifest with its source,
file, genesis and saved build inputs, then observes its Docker services,
completed jobs and chain state. The observer supplies the source and file
roots, a trusted NoM genesis verifier, the local Docker project and OCI blobs,
and independent endpoints for the chain and loaded configuration checks.

```sh
zvm release-verify-candidate \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -files-root release-inputs -sources-root release-sources \
  -l1-genesis-verifier "$NOM_GENESIS_VERIFIER" \
  -project "$COMPOSE_PROJECT" -docker-context "$DOCKER_CONTEXT" -oci-root "$OCI_ROOT" \
  -l1-rpc "$L1_PRIMARY" -l1-witness-rpc "$L1_WITNESS" -l1-height "$L1_HEIGHT" \
  -l2-rpc "$L2_PRIMARY" -l2-witness-rpc "$L2_WITNESS" -l2-height "$L2_HEIGHT" \
  -node-epoch-url "$NODE_EPOCH" -node-witness-epoch-url "$NODE_WITNESS_EPOCH"
```

The observer verifies signatures once and uses the rollup configuration
parsed during offline verification for the Node checks. It reads the signed
process files before contacting chain witnesses and confirms the same file
and mount identities, processes, job records and inventory when those reads
finish. Confirmation uses metadata from the hashed files. A failed stage
prevents the candidate record. The record carries matching manifest and
epoch digests for the offline, Docker and chain observations.

The observer verifies the identity and independence of the selected
endpoints. Production finality, historical job writes, child process
coverage and owner acceptance require their own evidence.

## Docker image observations

An observer can verify the image selected by a running Docker container
against one signed release image. Provide the complete container ID from an
independently selected Docker context and place the exact OCI JSON documents in
`oci-root/blobs/sha256/<hex-digest>`.

```sh
zvm release-observe-image \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -image execution -container "$CONTAINER_ID" \
  -docker-context "$DOCKER_CONTEXT" -oci-root "$OCI_ROOT"
```

The verifier authenticates the signed manifest before reading blobs. The
reference may select an OCI or Docker v2 manifest, or an index with a unique
direct image manifest descriptor for the signed platform. The verifier hashes
the exact manifest and configuration bytes and checks descriptor sizes and
platform metadata. It reads a small projection of `docker container inspect`.
When Docker supplies a selected manifest descriptor, its digest must match the
resolved platform manifest. The classic image store is checked by matching the
container's image ID to the configuration digest. The command uses previously
supplied local blobs and one inspection.

The record contains release, epoch and image digests and the signed platform.
It omits container IDs, Docker contexts, local paths and environment values.
The observation covers one container's image configuration at inspection time.
Registry layer content, mounted files, the running process and complete service
coverage require separate evidence. Each OCI document is limited to 4 MiB and
the Docker observation has a ten-second deadline.

## Docker process and configuration observations

`release-observe-process` extends the image observation on the Linux Docker
host that owns the selected container. The observer must have permission to
read its init process through local procfs. The kernel must provide pidfds,
`openat2` and `statx` mount identities.

```sh
zvm release-observe-process \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -image execution -container "$CONTAINER_ID" \
  -docker-context "$DOCKER_CONTEXT" -oci-root "$OCI_ROOT" \
  -files-root release-inputs
```

Include a `runtime-process-policy` file of kind `config` in the independently
reviewed file inventory and the signed manifest. In this example, both
`execution-binary` and `execution-config` are signed file IDs.

```json
{
  "schema": 1,
  "services": [
    {
      "image": "execution",
      "executable": "execution-binary",
      "files": [
        {"path": "/etc/execution/config.json", "file": "execution-config", "mounted": true}
      ]
    }
  ]
}
```

Each service names a signed image ID, an executable pin of kind `artifact`,
and its list of configuration paths and file pins. A path with
`mounted: true` must resolve on a separate mount from the process root.
An empty list is explicit for a service with no additional file pins.

The observer matches the Docker PID to a local process handle and container
cgroup. It hashes the actual executable and signed paths in the process
filesystem view, then rechecks the Docker snapshot and file and mount
identities. The receipt contains the image evidence, executable and process
policy digests, and file counts. The executable and file bytes are read once
with a shared buffer. Kernel access errors, mismatches and identity changes
prevent a receipt. [Linux process root](https://man7.org/linux/man-pages/man5/proc_pid_root.5.html)

The record covers the Docker init executable and selected files at observation
time. Loaded application state, child executables and all required services
need their own evidence.

## Compose services and completed jobs

`release-observe-services` checks the signed process policy against the running
containers and required completed jobs in the selected Compose project on the
observer's Linux host.

```sh
zvm release-observe-services \
  -manifest manifest.json -policy policy.json \
  -signatures signatures.json -trusted-keys trusted-keys.json \
  -project "$COMPOSE_PROJECT" -docker-context "$DOCKER_CONTEXT" \
  -oci-root "$OCI_ROOT" -files-root release-inputs
```

Add `name` and `replicas` to the service entries in the signed process policy.
`name` matches the Compose service label and must be unique. Multiple named
services may reference the same signed image and select their own executable
and file pins. An omitted name uses the image ID and an omitted replica count
uses one. Review the complete required running inventory against the pinned
deployment definition before signing. [Docker Compose service labels](https://docs.docker.com/reference/compose-file/services/#labels)

The command checks the exact count for every role and refuses undeclared
running roles in the selected project. It authenticates the release once,
resolves each distinct OCI image once, and checks every container's image,
init executable and signed file paths. It rechecks each Docker process
snapshot and the project membership before returning the aggregate receipt.
The receipt contains signed role names, digests and counts. Project names,
container IDs and host configuration paths stay in the observer's environment.
Each container's files are observed during its own checked interval.

For a project with required one-shot jobs, add a `jobs` array alongside
`services` in the signed process policy. A job name must be distinct from
every running service name and match its Compose service label. The observer
requires exactly one retained Compose service container per job. It checks
successful exit, the signed image and the SHA-256 of Docker's configured
executable and arguments. The digest input has a NUL byte after each element,
including the last. For example, the digest for `["/bin/sh", "/genesis.sh"]`
can be calculated with `printf '%s\0' /bin/sh /genesis.sh | sha256sum`.
Keep secrets out of command arguments.

```json
{
  "jobs": [
    {
      "name": "genesis",
      "image": "core",
      "commandSha256": "ba972779a0cfec14a9bdc02c346655cc9c4d58e7eb0c450a3e304519497fe36f"
    }
  ]
}
```

The verifier rechecks every required job and the selected container inventory.
It omits unrelated stopped roles and reports successful jobs separately from
running counts. The receipt contains digests and exit codes. Container IDs,
raw commands, start and finish times and environment values stay local.

A job can also name the signed output files exposed to running services. Add
`outputs` to its job entry. `path` is the output path in the job's writable
local Docker volume. `servicePath` is the consumer's absolute path. It must be
present as a mounted file with a signed digest in the named service policy.
For example, Devnet's `genesis` job and `l1-pillar` share the NoM volume at
different paths.

```json
{
  "outputs": [
    {"path": "/nom/genesis.json", "service": "l1-pillar", "servicePath": "/devnet/genesis.json"}
  ]
}
```

The verifier uses Docker's recorded volume and the local kernel file identity
to check that each consumer replica sees the same file on a read-only mount.
It hashes the process-visible bytes against the signed file and checks identity
again before accepting the observation. The observer needs local access to
the selected Docker volume and the consumer process. The receipt reports job
output counts while keeping volume names, paths and identities local.
[Docker volume mounts](https://docs.docker.com/engine/storage/volumes/)

Job records cover the latest retained invocation and the current output files
visible to their declared consumers. Historical writes, files read by the
exited process and application-loaded state need independent evidence.

## Saved contract build material

A release can declare an additional file with `id: "contract-build-policy"`,
`kind: "config"`. Both the manifest and the independently reviewed policy must
inventory this file. `release-verify` checks it after signatures, files, genesis
construction and clean Git snapshots. An absent file returns
`verifiedContractBuilds: 0`; it establishes no reconstruction coverage. A complete
release acceptance policy must require the file explicitly.

The schema-1 document contains `epochId`, `rollupSha256`, `l2GenesisHash` and
`builds`. These identity fields must equal the signed release epoch. Each build
has `id`, `compiler`, `bundleFile`, `inputSha256`, `sources` and `contracts`:

- `compiler` references an inventoried compiler with platform
  `emscripten/wasm32`, version such as `0.8.30+commit.73712a01`, and an artifact
  pin no larger than 16 MiB. Its SHA-256 remains bound by the signed manifest.
- `bundleFile` references an `artifact` pin containing the exact
  `{schema: 1, compilerVersion, input, output}` document from a Standard JSON
  compilation. `compilerVersion` must equal the compiler version followed by
  `.Emscripten.clang`. `inputSha256` hashes the exact UTF-8 JSON bytes inside
  `input`, including its formatting. Each bundle is at most 16 MiB; at most 64
  builds and 64 MiB of bundles are accepted.
- A source is `{unit, file}`. Each relative `unit` names one input source with
  literal `content`, never `urls`. `file` references an `artifact` pin whose
  bytes, for an ordinary Git source, must match both that content and the same
  repository-relative file in the declared clean source checkout. A locked npm
  source uses the explicit archive/member binding below. Source files are at
  most 1 MiB each and 16 MiB per build. The input's complete source set must match
  this inventory.
- A contract target contains `contract`, `unit`, `name`, `creationSha256`,
  `storageLayoutSha256` and `metadataSha256`. `contract` references its release
  contract ID. The creation hash covers decoded creation bytes; the metadata
  hash covers the compiler's metadata string. The layout hash covers compact
  UTF-8 JSON with recursively sorted object keys and no HTML escaping. Array
  order is preserved. Source IDs, metadata compiler/target/source hashes and
  compiler diagnostics are checked. A compiler JSON error is a refusal.

Build targets must cover every release contract exactly once, and the release
must contain every predeploy embedded by the supported genesis constructor.
Omitting a predeploy from both inventories cannot turn partial reconstruction
into complete coverage. Invalid, duplicate, linked or immutable references are
refused. Runtime bytes must match in full, including metadata; there is no
metadata stripping, wildcard replacement or on-chain substitution. Typed policy
documents reject unknown fields and aliases. Compiler documents also reject
duplicate keys throughout dynamic/ignored objects, invalid UTF-8, trailing data,
nesting beyond 64 levels and excessive structure.

Receipts report the number of verified saved contract targets and always
`compilerExecuted: false`, `runtimeObserved: false`. A saved compiler output can
be authored without running its compiler. Authenticating that output establishes
consistency of declared bytes, not an execution witness. Retain separate bounded,
exact-source fresh-compiler command evidence and qualify its runtime. The node
repository's `contracts/rebuild-predeploys.cjs` supplies fresh reconstruction for
ZVMBridge and WrappedQSR only. Its locked layout vectors also bind the genesis
fee slots in this package's regression suite. Ten other predeploys, application
and benchmark artifacts, immutable/constructor witnesses, hosted build CI and
independent release acceptance remain open. This format deliberately cannot
accept their missing evidence as a completed reconstruction.

### Locked external package sources

An npm source adds `member`, `lockFile`, `packageKey`, `packageName` and
`packageVersion` to its `{unit, file}` record. All five fields are required
together. `file` pins the compressed distribution archive as an `artifact`;
`member` is its complete `package/.../*.sol` path. The unit must equal
`packageName + "/" + member-without-"package/"`. The archive is a release input,
not a file invented inside the source Git tree.

`lockFile` references a `lock` pin in the same owning repository. Its exact bytes
must agree in both the release file root and the declared clean source checkout.
The verifier supports npm lock versions 2 and 3 and looks up the exact
`packageKey`, such as `node_modules/@openzeppelin/contracts`. Its locked version
must equal `packageVersion`, its canonical single SHA-512 integrity must match
the entire SHA-256-pinned archive, and its distribution label must be HTTPS with
no credentials or fragment. The URL is never contacted. Linked/workspace and
ambiguous package entries are refused. The archive's own `package/package.json`
must independently agree with the declared name and exact version.

Archives are read in memory without extraction, installation, lifecycle scripts
or compiler execution. The accepted format is the pinned USTAR subset with gzip
checksum validation. All headers are checked, including unselected members;
links, PAX/GNU extensions, unsafe paths, case aliases, missing members, extra
nonzero trailing data and inconsistent identities are refused. A build admits
at most 16 distinct archive pins, 16 MiB per compressed archive, 32 MiB compressed
in total, 64 MiB expanded in total and 4,096 archive members in total. Parsing and
byte/member budgets are cached across source units rather than restarted for
each import. Cached content cannot be rebound to a different lock integrity.
Selected source and package identity files are limited to 1 MiB each.

The literal member bytes must equal the compiler input, and existing metadata
source hashes still have to agree. Ordinary Git-source checks and complete
genesis/release coverage remain required. Package integrity is a declared,
commit-bound supply input; it does not execute a compiler, establish constructor
or immutable behavior, or replace independent release acceptance.

## Service assertions

`Manifest.NewAssertion` checks the configured policy, independent trust keys and
signature quorum, then binds the exact rollup bytes used to start a service.
`DecodeAssertionInputs` provides the same operation for bounded input documents.
The public assertion contains the base64 signing message, detached signatures,
manifest and epoch fingerprints, and `runtimeObserved: false`. It contains no
trust-key list, credentials or local paths. This startup check does not inspect
the release's other files or source checkouts; qualify those separately with
`release-verify` before accepting a release.

The deterministic assertion vector is fixture-only and is checked by the Go
assertion tests. Its keys must never be used as operator trust keys. Browser
verification and application integration require separate implementation and checks.

## Release-pinned protocol stop policies

`DecodeProtocolConfiguration` accepts the same four independent release inputs,
the exact startup rollup bytes, and an optional protocol policy. The signed
manifest and the independently reviewed inventory must both include its file as
`id: "protocol-activation-policy"`, `kind: "config"`. Its exact SHA-256 and byte
count are checked. A declared policy cannot be silently omitted; an extra policy
without the signed inventory entry is refused. A release without that entry
remains supported, with protocol enforcement explicitly reported as disabled.

The policy has `schema: 1`, `epochId`, `chainId`, `genesisHash`, `rollupSha256`
and `requirements`. Identity fields must match the accepted release. Each
requirement contains an ASCII `rule` identifier, a positive uint32 `version`
and a positive uint64 activation `momentum`. At most 64 requirements and 64 KiB
are accepted. Duplicate keys, aliases, unknown fields, trailing values, null
scalars, duplicate activations and non-increasing versions are refused.
Repeated requirements for one rule must increase in both version and height.

Compiled capability version 1 describes the currently implemented `derivation`,
`evm-isthmus`, `evm-karst`, `gas`, `wire`, `native-fee` and `fee-market` rule
families. This is candidate implementation metadata, not an agreed global
protocol version or evidence that a running execution client implements it.
The policy must include the first activation of every enabled family at the
height already fixed by the accepted rollup configuration. It cannot activate
an implemented family that configuration disables. Future rule names or higher
versions are stop conditions: `ProtocolGuard.Check` returns `ProtocolHalt` at
their first unsupported momentum and every later momentum, before a consumer
plans that block. It also refuses a changed normalized configuration.

The guard and its snapshots retain independent copies. It does not change fork
logic, authorize an activation, receive or authenticate a NoM upgrade notice, or
establish a compiled real-chain activation table. Consumers must call it before
planning and before any reconciliation that could modify an unsupported head.
Real old/new-node fork rehearsals and independent deployment acceptance remain
separate requirements. No operator policy or real network activation is shipped.

## Typed saved contract material (schema 2)

The same signed `contract-build-policy` file may explicitly select schema 2.
It retains `epochId`, `rollupSha256`, `l2GenesisHash` and `builds`. Each build is
`{id, kind, definition}`. The complete release contract inventory and all twelve
supported genesis predeploys remain mandatory. Partial EIP or factory packages
cannot satisfy this gate. Schema 1 retains its original fields and rejects every
immutable substitution and every new typed definition.

The supported kinds have separate definitions:

| Kind | Definition |
| --- | --- |
| `solidity` | `{build, runtimeContexts}`; `build` has the schema-1 Solidity fields and the same ID as its enclosing typed build. |
| `solc-yul-fixed-return-v1` | `{compiler, bundleFile, inputSha256, sources, contracts}` for the reviewed solc 0.5.8 deterministic factory creation program. |
| `eip-evm-assembly-v1` | `{source, contracts}` for one final EIP-4788 or EIP-2935 document and its canonical system address. |

Every Solidity target must have one `runtimeContexts` entry keyed by its release
contract ID. All contexts include `kind` and `runtimeTemplateSha256`, the SHA-256
of the complete unfilled compiler runtime. Only these contexts are accepted:

- `exact` has no additional fields and requires an empty immutable map.
- `permit2-domain-cache` additionally declares `chainId`, `chainIdImmutable` and
  `domainImmutable`. It applies only to Permit2 at its supported canonical
  address. The two words are derived from the canonical decimal chain identity
  and `keccak256(abi.encode(typeHash, keccak256("Permit2"), chainId, address))`,
  with the fixed domain type
  `EIP712Domain(string name,uint256 chainId,address verifyingContract)`.
- `entrypoint-sender-creator` additionally declares `immutable`, `childContract`
  and `childNonce`. It applies only to the canonical EntryPoint. The nonce must
  be the explicit decimal string `"1"`; the child must be the release's canonical
  SenderCreator and equal `CREATE(entryPointAddress, 1)`.

The complete compiler reference map must equal the declared binding inventory.
Every range is exactly 32 bytes, non-overlapping and zero in the original
template. IDs and range fields are canonical and case-sensitive; at most 256
ranges are accepted. The verifier derives the declared words independently and
compares every resulting byte, including metadata, with the signed release code.
It accepts no observed runtime word or general-purpose masking expression.
Historical construction context is explicit: Permit2's chain-10 cached words do
not assert construction on the current ZVM chain. Ordinary fresh-copy constructor
and current-genesis behavior proofs retain their own contexts. Other application
immutable and library witnesses require a separate supported format.

The Yul kind requires one exact literal Git source and the pinned
`0.5.8+commit.23d335f2` WASM compiler identity. Its targets contain `contract`,
`unit`, `name`, `creationSha256` and `runtimeSha256`. Both factory release
addresses may reference the same `Proxy` output. The complete 83-byte creation
program must retain the exact 14-byte copy/return prefix followed by its 69-byte
runtime. This creation-only compiler output must not invent Solidity ABI,
metadata, storage layout or a deployed-output object. Library and immutable
references remain refused.

The EIP kind requires one ordinary signed Git source, bounded at 64 KiB. Its
target contains `contract`, `eip`, `assemblySha256`, `creationSha256` and
`runtimeSha256`. The document must have one matching EIP identity, one `Final`
status, one literal `caller` assembly section and one creation input. A finite
assembler accepts the reviewed instructions and exact-width lowercase PUSH
operands, with no macros, labels, expressions or callbacks. The complete source
program, nine-byte creation prefix and runtime must match all declared pins and
the release contract code. No Solidity compiler, ABI or layout is claimed.

Typed definitions reject omissions, unknown fields, duplicate keys, case aliases
and null required values. Compiler bundles remain individually bounded at
16 MiB, unique per build, and collectively bounded at 64 MiB across at most 64
builds. The bounded npm archive reader and its cumulative compressed, expanded,
archive/member and digest authority are shared across the typed policy.

These checks run after signatures, independent inventories, file/genesis checks
and clean source snapshots. The receipt still reports `compilerExecuted: false`
and `runtimeObserved: false`. Saved material consistency and deterministic source
assembly do not establish fresh compiler provenance, actual constructor state,
canonical deployment, system-call/block processing, supported-platform or
independent operator/release acceptance. No real policy, key or release is shipped.
