## [0.19.0-rc.15] - 2026-12-10

### 🚀 Features

- *(controller)* Verify a signature against its signer's latest keys
- *(sdk)* Authenticate a signer against its latest keys
- *(sdk)* Anchor seals in an identifier's own KEL with provider keys

### 🐛 Bug Fixes

- *(core)* Delete key state notices once they are superseded
- *(core)* Cap the page cache of a redb event database at 64 MiB

### ⚙️ Miscellaneous Tasks

- *(fmt)* Format the workspace with rustfmt
## [0.19.0-rc.14] - 2026-12-02

### 🐛 Bug Fixes

- *(sdk)* Publish a delegated inception once its approval is accepted

### 📚 Documentation

- *(sdk)* Call a group's signer a member, not a device
## [0.19.0-rc.13] - 2026-12-01

### 🚀 Features

- *(sdk)* Keep key labels and endpoint locations as typed store records
- *(sdk)* Delegate and change group members with provider-held keys
- *(sdk)* Remove a group member, sign as the group and hand on the end role
## [0.19.0-rc.12] - 2026-11-05

### 🚀 Features

- *(sdk)* Snapshot a store's databases while it is open
## [0.19.0-rc.11] - 2026-11-04

### 🐛 Bug Fixes

- *(watcher)* Serve other endpoints' locations as they signed them
- *(controller)* Sign as the key that made the signature, not the group's first

### ⚙️ Miscellaneous Tasks

- *(core)* Drop the unused key state notice version serializer
- *(watcher)* Drop the unused signed key state notice helper
## [0.19.0-rc.10] - 2026-11-03

### 🐛 Bug Fixes

- *(controller)* Send to the location an endpoint announced last
## [0.19.0-rc.9] - 2026-11-02

### 🚀 Features

- *(workspace)* Witnesses and watchers write KERI 2.0 by default
- *(core)* [**breaking**] Write and read exchange messages as the KERI specification defines them
- *(core)* Read the KERI 2.0 OOBI query and replies
- *(core)* [**breaking**] Read routed messages of any route and the xip, pro and bar types
- *(core)* Accept superseding recovery rotations
- *(core)* Keep the disputed branch of a superseded KEL
- *(core)* Apply superseding rule C through chains of delegators
- *(core)* [**breaking**] Number events in first-seen order and recover witnessed KELs
- *(core)* [**breaking**] Write key state notices in keripy's shape
- *(core)* [**breaking**] Know the endpoint roles keripy and the specification use
- *(core)* [**breaking**] Forward a message nested in the exchange, as keripy does
- *(core)* Build typed events under any version string
- *(teliox)* Read and write ACDC 2.0 registry messages and blinded states
- *(core)* Read the digests a key event's seals commit to
- *(teliox)* Verify an ACDC 2.0 registry against the Issuer's KEL
- *(teliox)* Keep, issue and accept ACDC 2.0 registries
- *(sdk)* Re-export the key provider interface
- *(teliox)* Present a credential with its registry
- *(sdk)* [**breaking**] Issue credentials as ACDC 2.0 with a registry each
- *(witness)* [**breaking**] Stop backing and serving TELs
- *(watcher)* [**breaking**] Stop relaying TELs
- *(teliox)* Grant and admit credentials by IPEX
- *(sdk)* Hand credentials over by IPEX grant and admit
- *(controller)* [**breaking**] Collect receipts by KEL query and hand forwards to the app
- *(witness)* [**breaking**] Keep no mailbox and take no forwards

### 🐛 Bug Fixes

- *(sdk)* Do not roll a member's keys twice when retrying a group rotation
- *(watcher)* Verify the signer of TEL queries
- *(watcher)* Refuse mailbox queries instead of panicking
- *(sdk)* Keep the witness threshold on rotations that do not set one
- *(controller)* Report an unexpected mailbox response instead of panicking
- *(core)* Report unreachable locations instead of panicking in transports
- *(core)* Build with only the oobi feature
- *(controller)* Refuse to verify streams that carry no signature
- *(core)* Refuse unknown cesrox codes instead of panicking
- *(sdk)* Keep transferable keys across rotations
- *(controller)* Report a missing watcher or location for TEL messages
- *(controller)* Reach peers that advertise only https locations
- *(watcher)* Refuse mailbox queries in process_op instead of panicking
- *(core)* Refuse non-OOBI replies in OOBI storage and the reply escrow
- *(controller)* Finalize end_role_cut replies instead of panicking
- *(controller)* Refuse stray exchanges and unexpected delegate events
- *(core)* Refuse bodies whose version string names another kind
- *(core)* Refuse a non-transferable prefix that commits to next keys
- *(core)* Refuse weighted thresholds that can never be met
- *(core)* Require registrar backer seals under the RB trait
- *(core)* Read only KERI version strings as KERI versions
- *(watcher)* Keep the tracked AIDs across restarts
- *(core)* Drop escrowed events after a 15 minute timeout
- *(core)* Answer client-side query errors with 4xx
- *(sdk)* Read the signed replies of a reply stream
- *(core)* Do not take an unanchored delegated event for duplicity
- *(core)* Store event type tags alike whatever the build's features

### 🚜 Refactor

- *(core)* Read and write only CESR 2.0 attachments
- *(teliox)* Build registries on acdc-rust and judge them by policy
- *(teliox)* [**breaking**] Remove the KERI 1.0 TEL
- *(core)* Verify a forward apart from keeping it
- *(core)* [**breaking**] Name the forward messages exchange, not mailbox

### 📚 Documentation

- *(sdk)* Drop TEL entries from the cookbook

### 🧪 Testing

- *(watcher)* Corrupt the query signature without overflowing
- *(tests)* Bound the watcher polling loops and run tel_from_watcher in CI
- *(controller)* Run test_kel_managing_with_witness against local witnesses
- *(tests)* Say why three stream vectors are not accepted
- *(core)* Compile the library tests without the query feature
- *(teliox)* Pin how a validator judges a registry disclosure cut short

### 📦 Build

- *(deps)* Take acdc 0.2.0 from crates.io

### ⚙️ Miscellaneous Tasks

- *(github)* Move off the unmaintained actions-rs actions and outdated majors
## [0.19.0-rc.8] - 2026-10-23

### 🚀 Features

- *(workspace)* Let clients follow the KERI version the servers write
- *(workspace)* Name KERI versions as the specifications do

### 🐛 Bug Fixes

- *(watcher)* Catch up with events after the ones already held
- *(watcher)* Keep the event database across restarts
## [0.19.0-rc.7] - 2026-10-23

### 🐛 Bug Fixes

- *(sdk)* Write location replies and group forwards in the configured KERI version
## [0.19.0-rc.6] - 2026-10-23

### 🚀 Features

- *(witness)* Report identifier state and refuse abandoned identifiers with 410
- *(watcher)* Stop polling abandoned identifiers and report their state
- *(controller)* Abandon single, group and delegated identifiers
- *(controller)* Resend a delegated event to witnesses once its delegator approves
- *(sdk)* Abandon identities and remove them from a store
- *(core)* Read KERI 2.0 rotations with configuration traits, migrating stored events
- *(core)* Write key events and receipts in KERI 2.0 on request
- *(core)* Write attachments in CESR 2.0 for KERI 2.0 messages
- *(core)* Read and write KERI 2.0 queries and replies with their sender
- *(core)* Answer a key state query in the version it was asked in
- *(core)* Read and write KERI 2.0 exchange messages
- *(workspace)* Choose the KERI version each node and client writes
- *(workspace)* Advertise KERI 2.0 support and count clients by release
- *(workspace)* Refuse keriox clients older than a configured release
- *(core)* Read the KERI 2.0 seal types
- *(core)* Read and apply nested weighted thresholds
- *(sdk)* Move an identity to a new identifier and follow contacts that moved

### 🐛 Bug Fixes

- *(core)* Check prior next keys and witness changes on delegated rotation
- *(core)* Refuse every event after an identifier's log ends
- *(controller)* Route delegated rotations by type tag and keep group-finalized state current
- *(core)* Require the delegator's anchor for a delegated rotation received over the wire
- *(core)* Enforce the KERI key list and threshold rules on establishment events
- *(core)* Count each key once towards a threshold
- *(core)* Fail verification of an unusable signature couple instead of panicking
- *(core)* Keep one end role record per endpoint and nullify it on cut
- *(core)* Refuse exchange messages and signature groups without signatures
- *(witness)* Receipt only the events of identifiers that designate the witness
- *(core)* Enforce the EO and DND configuration traits
- *(core)* Release every delegated event a delegating event approves
- *(core)* Write key state notices in hex and with the right last events
- *(core)* Count only verified signatures and record only verified duplicity
- *(core)* Refuse replies signed by transferable keys as couples or not in KERI
- *(oobi)* Read a location reply with an empty url as nullifying it
- *(core)* Enforce the KERI witness list rules on establishment events
- *(core)* Check delegations as the KERI specification describes
- *(witness)* Refuse malformed TEL input instead of panicking

### 📚 Documentation

- *(workspace)* Describe identifier abandonment
- *(tests)* Refresh the KERI vector failure table after the recent fixes
- *(release)* Name the release commit as cargo-release writes it

### 🧪 Testing

- *(tests)* Run the test infrastructure on ephemeral ports
- *(tests)* Add KERI protocol interop vectors from the specification and keripy
- *(core)* Silence the unreachable arm warning in the abandonment tests
- *(tests)* Run the compatibility scenarios against nodes started outside

### ⚙️ Miscellaneous Tasks

- *(workspace)* Ignore the Python environments of test-vector generators
## [0.19.0-rc.5] - 2026-10-22

### 🐛 Bug Fixes

- *(sdk)* Keep JSON field order without turning on preserve_order for everyone
## [0.19.0-rc.4] - 2026-10-22

### ⚙️ Miscellaneous Tasks

- *(release)* Publish only after the checks pass on the tagged commit
## [0.19.0-rc.3] - 2026-10-21

### ⚙️ Miscellaneous Tasks

- *(test)* Give the test job a Postgres database
## [0.19.0-rc.2] - 2026-10-21

### 🚀 Features

- *(workspace)* [**breaking**] Migrate to cesrox and said 2.0
- *(core)* Write the attachment format deployed clients read

### 🐛 Bug Fixes

- *(core)* Verify the SAID of every key event
- *(core)* Decode CBOR and MessagePack bodies and reject what is not a message
- *(core)* Reject keys and signatures with non-zero pad bits
- *(core)* Accept only message bodies keriox can reproduce exactly
- *(workspace)* [**breaking**] Sign with TransIdxSigGroups for transferable signers
- *(core)* Escrow events that arrive before their inception

### 🧪 Testing

- *(core)* Encode integration fixtures with cesrox 2.0 counter codes
- *(keyprovider)* Import KeyProviderError in host callback tests
- *(vectors)* Check keriox against the shared CESR V2 interoperability vectors
- *(vectors)* Check key event logs against what keripy accepts
- *(vectors)* Publish what keriox writes as vectors and confirm them with keripy
- *(vectors)* Read keriox's default output with the keriox clients run
- *(compat)* Check deployed clients and this keriox together over HTTP

### 📦 Build

- *(deps)* Use cesrox and said 2.0.0-rc.2 from crates.io
- *(deps)* Pin said 2.0.0-rc.3 and cesrox 2.0.0-rc.2 exactly

### ⚙️ Miscellaneous Tasks

- *(changelog)* List build commits in the changelog
- *(vectors)* Run the interoperability vectors and their keripy confirmation
## [0.18.0] - 2026-10-05

### 🚀 Features

- Make redb storage optional with feature-flagged and add in-memory db
- Abstract NotificationBus for swappable dispatch
- Add EscrowSet and KeriRuntime for serverless composition
- Add postgres storage backend with SQLx support
- Postgres config for customizable connection pool size
- Feat: add Postgres OOBI storage backend and generalize OobiManager
storage

Signed-off-by: Zdravko Iliev <zdravko.iliev@vereign.com>
- Generalize OobiManager storage and fix Postgres error handling
- *(teliox)* Abstract storage layer and add PostgreSQL backend
- *(controller)* Add PostgreSQL storage backend and integration tests
- Add postgres and redb controller implementations
- *(keri-sdk)* High-level API, KeriStore, signing/TEL modules, and docs
- Introduce tracing to improve logging
- *(watcher)* Proactive witness polling, health tracking, and KEL sync fixes
- Expose delegaation logic via sdk
- *(keriox-sdk)* Expose multi-signature over SDK
- *(keri-keyprovider)* Decoupled key storage with multiple backends
- Simplify API for multi-signature and delegation
- *(mobile)* Add mobile feature flags, rustls TLS gating, and build profile
- *(keyprovider)* Add HostCallbackKeyProvider for platform keystore delegation
- *(store)* Add save_id method for FFI-layer identifier persistence
- *(controller)* Replace rusqlite query_cache with redb
- *(sdk)* Add process and process_tel_stream to Controller
- Complete cesrox v2 API migration across all crates
- *(sdk)* Add keys module with Ed25519 key generation helpers
- *(sdk)* Add sign_to_cesr helper for raw JSON CESR signing
- *(sdk)* Add string-accepting variants for credential operations
- *(sdk)* Add KeriStore::rotate() for one-call key rotation
- *(sdk)* Add key provider integration in KeriStore
- *(sdk)* Reorganize re-exports with advanced module
- Add dirty and sha to the version for witness and watcher
- *(sdk)* Add protocol module with re-exports for CLI consumers
- Add Https variant to OOBI Scheme enum
- *(sdk)* Add OobiStore wrapping RedbOobiManager for persistent OOBI storage
- Re-export teliox in sdk
- *(transport)* Share reqwest client across transport layers
- Prometheus /metrics + tracing spans on watcher and witness hot paths
- *(watcher)* Health-prioritised witness queries with first-success fan-out
- *(watcher)* Parallelise per-AID polling with bounded concurrency
- *(watcher)* Circuit-breaker cool-down for repeatedly-failing witnesses
- *(observability)* Admin port for metrics + scaling KPIs
- *(core)* Support ECDSA secp256r1 (P-256) signing keys
- *(keyprovider)* Add P-256 software/file backends + fix secp256k1 sig encoding
- *(sdk)* [**breaking**] Add P-256 generators; require explicit transferability
- *(core,sdk)* Algorithm-aware Signer; wire P-256 through inception
- *(sdk)* [**breaking**] Algorithm-aware KeriStore::create / create_delegated / rotate
- *(core)* Make CryptoBox + generate_key_pair algorithm-aware
- *(sdk)* Multisig direct-CESR plumbing; cover mixed-curve 2-of-2
- *(oobi)* Add Messagebox end-role generator

### 🐛 Bug Fixes

- Cleanup todos
- Double ref
- Unrawps on deserialize
- Align PostgresOobiStorage save_oobi with redb backend
- Propagate errors in Postgres TEL storage and escrow processors
- Add RedbIdentifier and PostgresIdentifier type aliases
- Make SimpleController generic over OobiStorageBackend
- Make OobiManager generic over storage backend and fix database conflicts
- *(transport)* Handle empty error bodies in HTTP responses
- *(transport)* Add HTTP connect and request timeouts
- *(watcher)* Add HTTP timeouts to watcher-to-witness transport
- *(watcher)* Query witnesses in parallel in forward_query_from
- Chore: expose low level keri functionality for clients
- Improve actions related with multi sig and delegation
- *(sdk)* Support query_cache feature in RedbIdentifier construction
- Address compilation warnings and run fmt
- *(prefix)* Update from_text_to_bytes calls and remove SeedCode::RandomSeed128
- Remove Blake2B256/Blake2S256 inner Vec<u8> for cesrox v2
- Rename MaterialPath::to_path to create_from_str for cesrox v2
- Update reply_escrow test to use new cesrox v2 parse API
- Silence all build warnings across workspace
- Recover LastEstablishment signer from MailboxQuery context
- Implement old CESR counter code support and fix all test failures
- Align CESR counter codes with CESR 2.0 specification
- Update test data to use spec-aligned CESR group codes
- Align test data with CESR V2 counter codes and fix 0E/0F digest
- Update cesrox and said, introduce protocol level api for sdk
- Name of the build images
- *(sdk)* Use &encoded instead of .as_bytes() on Vec<u8> in oobi.rs
- *(sdk)* Cache Arc<Controller> per db_path in KeriStore to eliminate redb flock race
- Address redb locks when working with multi identifiers
- *(core)* Preserve transferable signer prefix on CESR encode
- *(controller)* [**breaking**] Wrap nontransferable signatures in correct curve code
- *(sdk)* Multisig group rotation uses next signer; cover P-256 1-of-1 e2e
- *(sdk)* Rotate_multisig_group signs with current signer, not next
- *(keys)* Reject small-order Ed25519 keys and signatures
- *(processor)* Reject out-of-range signature indexes instead of panicking
- *(state)* Count each witness once towards a weighted receipt threshold

### 🚜 Refactor

- Postgres tests to use helper functions and reduce boilerplate
- Remove unused ksn log methods and PostgresWriteTxnMode usage
- *(controller)* Make KnownEvents, Communication, Controller and Identifier generic over storage backends
- Add raw_db accessor to RedbDatabase and update usage
- *(sdk)* Add signature verification, signing, hashing, and OOBI helpers

### 📚 Documentation

- Update root README with SDK and pluggable architecture
- Update keriox_core README with feature flags and abstractions
- Add keriox_sdk README documenting KeriRuntime and Controller
- Add mobile support section to README
- *(performance)* Consolidated guide for metrics, tracing, and the A/B
- Scaling proposal for witness, watcher, controller
- Install ca-certificates in watcher and witness images

### 🧪 Testing

- Perf_watcher harness for measuring watcher AID-verification latency
- *(perf)* Slow-witness scenario + fetch_kel mode for step 3 validation
- *(witness)* Cover disaster recovery via controller KEL replay
- Add witness_count_perf regression test
- *(sdk)* P-256 wire format round-trip; fix prefix FromStr truncation
- *(sdk)* P-256 rotation chain + KeyProvider-backed inception
- P-256 delegation e2e (uniform + mixed-curve) + signing_code coverage

### 📦 Build

- Release against cesrox from crates.io

### ⚙️ Miscellaneous Tasks

- Update base image for docker
- *(mobile)* Add GitHub Actions workflow for mobile target verification
- Add .cargo/config.toml with local cesrox/said patches
- Bump cesrox to 2.0.0-alpha.3 and said to 0.5.2 in all crate Cargo.toml files
- Add debug print for op stream
- Improve build process for docker images
- Remove .cargo/config.toml from repo
- Bump docker img version for rust
- *(core)* Replace eprintln/dbg debug noise with tracing
- Bump reqwest version
- Remove unused import
## [0.17.13] - 2026-03-25

### ⚙️ Miscellaneous Tasks

- Add keri sdk action for publishing
- Revert consolidate commit to avoid multiple commits for each crate
## [0.17.12] - 2026-03-25

### ⚙️ Miscellaneous Tasks

- Bump rust version for docker images
## [0.17.11] - 2026-03-25

### 🐛 Bug Fixes

- Set correctly version for release commit

### ⚙️ Miscellaneous Tasks

- Remove println causing issue with parsing output
- Bump cesrox and said
- Clean release configuration and provide developer guide
- Improve git cliff and changelog generation
- Fix release version for the commit
- Update changelog, set filter unconvential to false
## [0.17.9] - 2025-09-04

### 🚀 Features

- Add get_state method in keri-sdk to retrieve identifier state
- Add `from_sn`, `limit` parameters for `get_log_query` in keri-sdk
## [0.17.8] - 2025-08-27

### 🐛 Bug Fixes

- Add "oobi" feature to keri-core dependency in keri-sdk
## [0.17.7] - 2025-08-27

### 🚀 Features

- In keri-sdk add watcher management and loading identifier

### 🚜 Refactor

- Separate OobiManager into its own module
## [0.17.6] - 2025-07-24

### 🚜 Refactor

- Remove acdc dependency from keri-sdk in test
## [0.17.5] - 2025-07-22

### 🐛 Bug Fixes

- Add version for keri-core dependency in teliox
## [0.17.4] - 2025-07-22

### 🐛 Bug Fixes

- Pin acdc dependency to specific version and revision in keri-sdk
## [0.17.3] - 2025-07-22

### 🚀 Features

- Enhance database abstraction in keri-core
- Use redb to store events
- Add keriox_sdk

### 🐛 Bug Fixes

- Update workspaces

### 🚜 Refactor

- Add database trait in teliox
- Parameterize kel database in teliox
- Remove transport module from teliox
- Remove unwraps and run cargo fmt
- Remove unused feature flags
- Use redb in teliox out of order escrow
- Use redb in teliox missing issuer escrow
- Use redb in teliox missing registry escrow
- Remove sled dependencies
- Update Tel struct to support generic EventDatabase
## [0.17.2] - 2025-05-09

### 🚀 Features

- Remove sled from partially signed escrow

### 🐛 Bug Fixes

- Fix failing tests
- Use index in table instead of event sn in mailbox db
- *(mailbox)* Prevent saving the same element multiple times
- *(mailbox)* Allow getting messages from index
- Resolve feature dependency issues

### 🚜 Refactor

- Add partially_signed_escrow submodule
- Move tests to partially_signed_escrow submodule
- Remove sled from delegation escrow
- Remove unused code
- Add reply escrow submodule
- Add duplicitous event submodule
- Store accepted replys in redb
- Remove sled from reply escrow
- Use redb for mailbox storage
- Remove SledEventDatabase from keri_core workspace
- Align workspaces with changes
- Remove sled db from oobi module
- Remove sled dependency

### 🧪 Testing

- Add mailbox table test

### ⚙️ Miscellaneous Tasks

- Cargo fmt
## [0.17.1] - 2025-04-30

### 🚜 Refactor

- Update verify_from_cesr arguments
## [0.17.0] - 2025-04-17

### 🚀 Features

- Add query_cache feature

### 🐛 Bug Fixes

- Remove async-std from watcher
- Update tests workspace
## [0.17.0-rc5] - 2025-04-08

### 🚀 Features

- Add finalize_group_event function

### 🐛 Bug Fixes

- Update incept_registry and issue functions
- Update finalize group event function
## [0.17.0-rc4] - 2025-03-27

### 🐛 Bug Fixes

- Correct test failures
- Correct signature index computation
## [0.17.0-rc3] - 2025-03-26

### 🐛 Bug Fixes

- Refactor escrow database
- Adjust delegation tests
- Validate receipt signatures in pw escrow
- Allow setting next threshold in group incept

### 🚜 Refactor

- Add partially witnessed escrow submodule
- Adjust partially escrow tests

### ⚙️ Miscellaneous Tasks

- Remove unused imports
## [0.17.0-rc2] - 2025-03-12

### 🐛 Bug Fixes

- Update watcher dependencies
- Update failing test

### ⚙️ Miscellaneous Tasks

- Update dependencies
## [0.17.0-rc1] - 2025-02-27

### 🚀 Features

- Derive rkyv's Archive, Serialize, and Deserialize for IdentifierState
- Persist identifier key states in events_db for better tracking
- Replace compute_state function with get_key_state in EventStorage
- Change keys in database
- Use redb in out of order escrow

### 🐛 Bug Fixes

- Compute signature index instead of using 0
- Return receipts as attachments
- Save published receipts sn in db
- Execute add_kel_finalized_event operations in transaction
- Update witness and watcher workspaces

### 🚜 Refactor

- Remove unnecessary clone
- Split redb module into multiple files

### 🧪 Testing

- Add delegation tests
- Add assertions for key_state in test_retrieve_kel

### ⚙️ Miscellaneous Tasks

- Reformat and fix warnings
- Add processing events benchmark
- Cargo fmt and update test
- Update rust version in dockers
## [0.16.0] - 2025-01-29

### 🚀 Features

- Add NontransferableIdentifier struct
- Add limit argument to query
- Setup infrastructure for tests

### 🐛 Bug Fixes

- Warnings and failing tests
- Fix test_updates
## [0.15.1] - 2025-01-16

### 🐛 Bug Fixes

- Add bundled feat to rusqlite
## [0.15.0] - 2025-01-16

### 🚀 Features

- Use redb crate
- Save nontransferable receipts
- Save transferable receipts
- Use redb for event storing
- Implement rkyv traits for SerializationInfo
- Implement rkyv::Serialize for KeiEvent

### 🐛 Bug Fixes

- Update tables keys
- Fix validation test
- Cargo fmt
- Fix failing tests
- Update teliox workspace
- Align workspaces with db changes

### 🚜 Refactor

- Implement EventDatabase for sled
- Reformat
- Update EventDatabase trait
- Redb submodule cleanup
- Use rkyv crate in redb submodule
- Use rkyv for storing attachments
- Restructure rkyv submodule
- Reformat and fix warnings
- Reformat and fix warnings
## [0.14.2] - 2024-12-11

### 🚀 Features

- Save last asked index in database

### ⚙️ Miscellaneous Tasks

- Update README.md
## [0.14.1] - 2024-12-06

### 🐛 Bug Fixes

- Extract routes
- Append instead of start from scratch after each restart

### ⚙️ Miscellaneous Tasks

- Update README.md
## [0.14.0] - 2024-11-25

### 🚀 Features

- Add info endpoint for witness and watcher
## [0.13.0] - 2024-09-04

### 🚀 Features

- Expose `verify_from_cesr` function
## [0.12.7] - 2024-08-30

### 🐛 Bug Fixes

- *(watcher)* Accept query without sn
- *(watcher)* Improve efficiency

### ⚙️ Miscellaneous Tasks

- Update README.md
- Update README.md
- Update README.md
## [0.12.6] - 2024-08-08

### ⚙️ Miscellaneous Tasks

- Update ci.yml
- Create publish.yml
## [0.12.5] - 2024-08-07

### ⚙️ Miscellaneous Tasks

- Add CHANGELOG.md
## [0.12.4] - 2024-08-07

### ⚙️ Miscellaneous Tasks

- Update docker-images.yml
## [keri-controller-v0.12.2] - 2024-08-07

### ⚙️ Miscellaneous Tasks

- Update docker-images.yml
## [keri-controller-v0.12.1] - 2024-08-07

### ⚙️ Miscellaneous Tasks

- Update docker-images.yml
## [keri-controller-v0.12.0] - 2024-08-07

### 🐛 Bug Fixes

- *(watcher)* Prevent overwriting tel
## [keri-controller-v0.4.1] - 2024-08-01

### 🚀 Features

- Make watcher resolve registry id oobi
- Add tel to watcher

### 🐛 Bug Fixes

- Update receipt storing
- Free identifier if response not ready
- Query watchers parallelly
- Publish events to witness parallelly
- Query witnesses parallerlly
- Fix tests
- Remove unwraps
- Minor refactor
- Add route for query tel
- *(watcher)* Store tel to forward in file
- *(watcher)* Save registry ids in file
- Set watcher storage paths in tests

### 🚜 Refactor

- Change ResponseNotReady to NotFound
- Restructure watcher module
- Minor changes

### ⚙️ Miscellaneous Tasks

- Add comments to config files
- Reformat and minor refactor
- Add release section
- Update README
- Update release section
## [keri-controller-v0.4.0] - 2024-05-21

### 🚀 Features

- Notify if any updates after finalize_query
- Track finalize_query outcome

### 🐛 Bug Fixes

- Broadcast witness receipts to all witnesses
- Align workspaces with previous changes
- Fix failing test
- Split `finalize_query`
- Fix errors
- Fix failing tests
- Tests in keriox_tests module
- Clippy warnings
- Don't save the same receipt twice
- Fix failing test
- Features build error

### 🚜 Refactor

- Add verification error
- Add MoreInfo error
- Split MechanincsError
- Rename functions
- Add mechanics submodule
- Cargo fmt
## [keri-controller-v0.3.0] - 2024-04-11

### 🐛 Bug Fixes

- Watcher gets receipts from all witnesses
- Fix quering watcher
- Fix signing and verifing
- Fix test_tel_managing
- Fix group_incept test
- Fix delegation test
- Fix tests module
- Update sign function
- Add watcher to `tel_from_witenss` test

### 🚜 Refactor

- Minor changes and reformat
- Rename Controller -> KnownEvents
- Separate communication from KnownEvents
- Add new Controller and Identifier structures
- Add kel managing submodule
- Add publishing submodule
- Remove unused code
- Cargo fmt
- Fix clippy warnings
- Reformat and cleanup
- Tests cleanup
## [keri-controller-v0.2.0] - 2024-03-22

### 🐛 Bug Fixes

- Fix clippy warnings
- Allow setting next threshold in rotation
- Impl serialize and deserialize for SeedPrefix
- *(controller)* Store events that need to be publish
- Reformat and cargo clippy
- Tests
- Add logs rout to queries
- Allow get kel until sn
- Remove log route
- Fix failing tests
- Save not fully witnessed state
- Fix errors

### 🧪 Testing

- Add basic kel managing test
- Add test for kel with witness
- Add comments
- Add watcher to `indirect_mode_signing` test
- Add witness rotation test
- Update signing test
- Update watcher tests

### 📦 Build

- Update watcher.Dockerfile

### ⚙️ Miscellaneous Tasks

- Update package name
- Update cargo.toml
- Update cargo.toml
- Rename package controller to keri-controller
- Update cargo toml
- Add description
- Add description
- Update README.md
## [0.1.0] - 2023-03-29

### 🚀 Features

- *(deps)* Add ursa as dependancy
- *(wasm)* Add wasm-bindgen as a dependancy
- *(derivation)* Initial empty impl
- *(derivation)* Initial enum
- *(drv)* Impl FromStr+PartialEq+Display for Derivation
- *(drv)* Add stubbed derivation procedure modules
- *(drv)* Implement blake2b and the SHA digests
- *(drv)* Impl Debug for Derivation
- *(wasm)* Expose derivation procedures to wasm
- *(prefix)* Initial prefix mod added
- *(prefix)* Prefix struct and stub traits
- *(parse)* Implement FromStr for prefix
- *(prefix)* Padding util fns
- *(prefix)* Impl to_str for Prefix
- *(serde)* Add serde support to Prefix
- *(events)* Initial events mod
- *(configs)* Add KeyConfig and WitnessConfig structs
- *(events)* Add stubbed event data types
- *(events)* Add Event struct & EventData enum
- *(event_message)* Event message struct
- *(events)* Fix EventData ser/der
- *(versioned messages)* Add VersionedEventMessage
- *(dfs ser)* Impl DepthFirstSerializer
- *(error)* Add initial Error type
- *(CryptoError)* Add a wrapper for CryptoError
- *(state)* Initial state type
- *(semantics)* Add EventSemantics trait
- *(Signatory)* Add Signatory type
- *(Delegated)* Add DelegatedIdentifierState type
- *(sem)* Impl EventSemantics for Event and EventMessage
- *(icp)* Impl EventSemantics for icp event
- *(verify)* Defn and use Verifiable trait
- *(verification)* Mostly impl Verifiable
- *(verify)* Impl verify using Prefixes
- *(state)* Derive debug for state
- *(readme)* Add basic readme
- *(deps)* Add convenience wasm-pack optional features
- *(prefix)* Impl a prefix enum type
- *(drv)* Remove unnecessary derivation code
- *(codes)* Update derivation codes
- *(cargo)* Remove unnecessary dep
- *(sigs)* Rename sigs -> idxs
- *(ddo)* Add ddo and convenience fns
- *(validate)* Use kel instead of string
- *(ursa)* Export ursa from lib
- *(el)* Define & impl EventLog
- *(err)* Better ser/de errors
- *(pref)* Better prefix types
- *(pref)* Propagate prefix types
- *(dbug)* Derive Debug on event data types
- *(events)* Update serialized sig representation
- *(clone)* Derive clone for eventmessage
- *(vs)* Add size to version string
- *(delegated)* Wip delegated
- *(selfaddressing)* Test a simple self-addressing
- *(hex)* Use unpadded hex strings for all ints
- *(ser)* Impl better version string logic
- *(sigs)* Impl parsing a signature stream
- *(parse)* Move signed event parsing to file
- *(derive)* Impl derive basic from seed
- *(sed)* Impl parse/transcode of sed from event str
- *(parse)* Impl parse&validate stream
- *(blake3)* Add blake3 digests
- *(icp_ver)* Validate icp event prefixes
- *(dc)* Impl derivation codes themselves
- *(sigs)* Add attached sig codes
- *(prefix)* Use codes in prefix impls
- *(sigs)* Improve ergo, fix attached sig struct
- *(rotation)* Semantics of rotation event
- *(ixn)* Initial ixn event structure
- *(seal)* Add seals
- *(rot)* Add data to rot, rename prev -> dig
- *(vrc)* Initial validator receipt definition
- *(signer)* Add signer module
- *(signer)* Add CryptoBox struct
- *(keri)* Add keri module
- *(d evt)* Delegated inception & rotation structures
- *(wits)* All witnesses are basic prefixes, always
- *(nxt)* Verify nxt, update tests
- *(kc)* Ensure sig set params fit key config exactly
- *(db)* Wip new trait
- *(lmdb)* WIP stab at lmdb impl
- *(trait)* Remove generics and lifetimes
- *(db)* Get state from db
- *(bc)* Use bincode for value storage
- *(lmdb)* Impl new and simplify basic insertions
- *(bc)* Use bincode for all writing
- *(proc)* Add event application errors
- *(proc)* Escrow partially signed event
- *(proc)* Process validator receipt
- *(nxt)* Update nxt creation to use xor
- *(icp)* Improved icp creation
- *(kc)* Update keyconfig usage
- *(parse)* Parse &[u8] instead of &str
- *(parse)* Parse gives ref to original bytes
- *(deser)* Add Deserialized enum to get receipts deser right
- *(events)* Make Dip/Drt fields pub and add rct fields
- *(escrow)* Add escrow fns for receipts
- *(proc)* Use Deserialized enum for processing
- *(delegation)* Dip event processing
- *(delegation)* Add delegator field to state
- *(delegation)* Drt event processing
- *(dip)* Verify identifier binding for dip event
- *(event)* Check delegator before applying event
- *(mgpk)* Add messagePack error type & encoder
- *(mgpk)* Impl mgpk_message
- *(mgpk_sed)* Impl sed extraction for mgpk
- *(sa pref)* Impl new icp logic for SA icp
- *(icp)* New inception process for icp and dip
- *(ver binding)* Allow verify_binding to use DummyEvent
- *(no nxt)* Add support for abandonment/no nxt
- *(eq)* Derive PartialEq for lots of stuff
- *(get_kerl)* Impl get_kerl on db and processor
- *(keri)* Add get_state_for_seal function
- Feat(sled) last_event_at_sn() implemented
- Feat(sled) SledEventDatabase proper instantiation
- Feat(sled) tables restructure
- Feat(sled) tables restructure
- Feat(sled) IdentifierPrefix DB id get + set
- Feat(sled) log_event() and last_event_at_sn() impl
- Feat(sled) get_kers() impl
- Feat(sled) tables docs + cleanup
- Feat(sled) has_receipt() impl
- Feat(sled) NEW db api examples to work with structs directly
- Feat(sled) TimestampedEvent impl
- Feat(sled) db getters and setters except receipts
- Feat(sled) v0.7 DB replacement initial
- Feat(sled) processor compute_state & compute_state_at_sn refactor
- Feat(sled) get_last_establishment_event_seal & get_key_at_event refactor
- Feat(sled) validate_seal refactor
- Feat(sled) process_event() refactoring
- Feat(sled) get_kerl() initial refactoring
- Feat(sled) get_kerl() .serialize() refactoring
- Feat(sled) get_kerl pre receipts

Co-authored-by: Edyta Pawlak <edyta@postacnormalna.pl>
- Feat(sled) has_receipt refactoring
- Feat(sled) has_receipt check all under given sn
- Feat(sled) process_validator_receipt refactoring
- Feat(sled) process_witness_receipt part refactoring. receipt transformation needed
- Feat(sled) process_witness_receipt refactoring v2
- Feat(sled) processor refactoring compiles
- Feat(sled) process_validator_receipt refactor allign + keri mod tests
- Feat(sled) get_event_at_sn impl and refactoring
- Feat(sled) keri mod tests refactor compile
- Feat(sled) test_direct_mode ok
- Feat(sled) processor alignment
- *(thresh)* Add WeightedThreshold to KeyConfig
- *(thresh)* Update verify in KeyConfig
- *(thresh)* Update threshold serialization
- *(thresh)* Fix threshold parsing
- *(thres)* Add multi clauses threshold
- Feat(witness rotation) rotation event extended processing
- Feat(witness rotation) minus clone
- Feat(process_escrow) DB remove implementation for some tables
- Feat(unified_tables) out of order table cleanup and compute_state() ignore out_of_order
- Feat(unified_tables) event comparison fix and test improvements
- Feat(unified_tables) out_of_order single table refactoring
- Feat(kerl) transferable receipts inclusion
- Feat(async) processing ALMOST working
- Feat(async) process with String errors
- Feat(async) process with reader only
- Feat(async) async stream processing done
- Feat(crates update) k256, base64 version bumps
- Feat(async) single message processing
- Feat(async) message metadata processing
- Feat(async) whole chunk of received data processing
- Feat(async) KERI instance and response generation
- Feat(async) payload size enum and parser
- Feat(async) payload size parser inclusion
- Feat(async) async processor stream parser improvements
- Feat(async) PayloadType extension with master_code_size() method
- Feat(async) Base64 master code parsing for attachments done
- Feat(async) Arc shared pinned Keri instance
- Feat(serializer) serializer error impl
- Feat(serializer) initial KeriSerializer impl
- Feat(serializer) impl Serializer and SignedEvenMessage serialization with master code
- Feat(serializer) serialization working
- Feat(serializer) additional test
- Feat(serializer) serialization for both DB and qb64 alligned
- Feat(response) respond_single method implementation
- Feat(respones) async respond_single use
- Feat(hash) derive Hash for IdentifierPrefix
- Feat(test) keri test module comile only on tests, not on build
- Feat(async) channel to track processed message for sync purposes
- Feat(async) replaced mpsc::Sender with async_std::channel::Sender
- Feat(async) Arc for DB in Keri instance for safe thread sharing
- Feat(wallet-rs) wallet-rs as KeyProvider; Arc and RefCell for KeyProvider for thread safety;
- Feat(SignedNontransferableReceipt) Keri make_ntr() and generate_ntr() methods
- Feat(NTR) new() and serialize() for NontransferableReceipt
- Feat(wallet) feature annotation move
- Feat(interaction) basic inter-identifier interaction
- *(ev_msg)* Add Counter enum
- *(parse)* Move parsing counter to parse module
- *(del)* Add atachements to SignedEventMessage
- *(del)* Remove seal from delegating event
- *(delegation)* Fix validate seal test
- *(delegation)* Fix delegation test
- *(delegation)* Add pack sn function
- *(delegation)* Minor refactor
- *(attachment)* Add event seal as atachment
- *(parse)* Add attachment parsing
- *(msg_builder)* Add receipts builder
- *(qry)* Add structs for qry message
- *(qry)* Add generic argument to EventMessage
- *(qry)* Add query msg parsing
- *(qry)* Add query messages parsing
- *(qry)* Refactor Attachment enum
- *(qry)* Add qry message processing
- *(rpy)* Add reply message draft
- *(qry)* Add `ksn` msg
- *(qry)* Add KeyStateNotice serialization
- *(qry)* Reply with ksn on qry message
- *(qry)* Add ksn message escrow
- *(rpy)* Add ksn processing draft
- *(qry)* Add bada logic and ksn processing tests
- *(qry)* Add query escrow
- *(ev_msg)* Add event digest checking
- *(state)* Allow weighted witness threshold
- *(witness)* Check if there's enough receipts
- *(escrow)* Add partially witnessed event escrow
- *(witness rot)* Add witness rotation test
- *(witness)* Add function for getting receipts
- *(witness)* Add processor for witness
- *(escrow)* Add out of order escrow
- *(escrow)* Add partially signed escrow
- *(key_config)* New next keys format
- *(parsing)* Add indexed witness sigs parsing
- *(rot)* Add partial rotation test
- *(rot)* Split test for simple and weighted thres
- *(oobi)* Prepare Reply msg for oobis
- *(oobi)* Implement hash and eq
- *(oobi)* Add oobi module
- *(oobi)* Add get oobi func
- *(oobi)* Add getters to oobi struct
- *(oobi)* Add oobi contructor
- *(oobi)* Parse oobi from url
- *(oobi)* Use url instead of string
- *(oobis)* Add database for oobis
- *(oobi)* Add end/role/cut route
- *(oobi)* Implement notifier for oobi manager
- Initial gossip impl (#5)
- *(parsing)* Add first seen attahcment parsing
- *(attachment)* Process attached witness receipt
- *(proc)* Add query message preocessing
- *(demo)* Add witness binary
- *(demo)* Add issuer-witness demo
- *(qry)* Process query message
- *(demo)* Add watcher binary
- Ignore not signed events while escrowing
- Remove stale events from out of order escrow
- Remove stale data from partially signed escrow
- Add partially witness escrow cleanup
- *(watcher)* Sync latest ksn
- Transport trait (#29)

### 🐛 Bug Fixes

- *(prefix)* Deriv code strs already padded
- *(sigs)* Fix verification and make sig codes explicit
- *(message)* Fix event message and prefix issues
- *(iwk)* Make IcpWithKeys fields public
- *(m)* Fix parsing and serializing signed events
- *(basic_pref)* Fix ed25519 codes
- *(attached)* Fix codes and index decoding
- *(parsing)* Fix signed json parsing & improve icp
- *(ev parsing)* Fix event sig splitting
- *(sig parse)* Allow incomplete sigs to err, not fail
- *(stream)* Fix fail on no event, stub stream test
- *(event_sig)* Use correct data for event sig/ver
- *(RoT)* Fix verifying identifier and tests
- *(state)* Backhash checking
- *(state)* Serialize last event without signature
- *(vrc)* Use EventSeal instead of just any Seal
- *(dm)* Use EventLog struct
- *(tests)* Generate nxt correctly
- *(evmsg)* Return out of order and duplicate error
- *(proc)* Minor refactor
- *(parse)* Make message non-pub
- *(test)* Fix db test
- *(db)* Use specific witness/non-attached sig types
- *(parse)* Update signed_event_stream_validate
- *(keri)* Update keri/mod for Deserialized
- *(apply)* Apply EventMessage not Event
- *(seal)* Fix seal deserialization
- *(state)* Rename delegated_keys field
- *(msg)* Separate fns for getting inception data
- *(proc)* Escrow delegated out of order events
- *(tests)* Fix seals and event tests
- *(db_test)* Update test vector in db test
- *(db)* Add open/create db tolerance
- *(seal)* Add sn field and update tests
- *(tests)* Update test vectors in delegation test
- *(delegation)* Update validate seal function
- *(receipt)* Rename validator_seal field
- *(process)* Update validator receipt processing
- *(tests)* Update validate seal test
- *(seed)* Make key generation match keripy
- *(keri)* Update responding to icp event
- *(keri)* Add get_kerl function
- *(keri)* Fix vrc generation
- *(vrc)* Remove validator receipt event type
- *(test)* Update test_process_receipt
- *(rct)* Transferable receipts parsing + reformat
- *(tests)* Update and fix tests
- *(processor)* Fix get_keys_at_event
- *(test)* Comment tests that need delegation update
- Fix(ed25519) sig crate update allignment
- Fix(cleanup) warnings cleaned up
- Fix(keri) typo fix
- Fix(incept_with_extra_keys) verification key ordering - should be first
- Fix(warnings) feature-gated async functionality to prevent dead code
- Fixme(event) event named property repetitive cumbersomeness cleanup
- Fix(signatures) faulty signatures detection on verification
- Fix(conflicts) merge conflicts resolution
- *(key)* Remove derive (de)serialize for priv key
- Fix(merge #78) renaming alligned with new changes
- *(tests)* Fix tests and reformat
- *(codes)* Move code calculations to payload_type
- *(attachement)* Change structures names
- *(all)* Fix typos
- *(ev_builder)* Pass prefix by ref
- *(del)* Remove DelegatedRotationEvent struct
- *(attachement)* Return error instead of todo
- *(msg builder)* Derive prefix from multiple keys
- *(msg_builder)* Allow setting next threshold
- *(keri)* Remove unused argument
- *(msg_builder)* Reformat
- *(ev_msg)* Nontransferable receipts parsing
- *(transrct)* Remove attached seal from prefix mod
- *(test)* Fix delegation test
- *(qry)* Remove unused code
- *(tests)* Fix event parsing tests
- *(test)* Update test vectors in parse module
- *(tests)* Update test vectors
- *(icp)* Fix digest computing for inception event
- *(tests)* Fix qry and rpy parsing tests
- *(test)* Test_process_receipt
- *(tests)* Fix delegation tests
- *(tests)* Update test vectors
- *(tests)* Fix query tests
- *(test)* Fix ksn test
- *(direct_mode)* Fix returning receipts
- *(test)* Fix direct_mode_test
- *(ev_msg_builder)* Set witness_threshold
- *(witness)* Remove todo
- *(keri)* Remove todo
- *(escrow)* Avoid saving the same receipt
- *(test)* Fix process query test
- *(witness)* Accept partially witnessed event
- *(tests)* Fix reply escrow test
- *(all)* Fix building issue
- *(test)* Fix witness rotation test
- *(all)* Fix clippy warnings
- *(witness)* Add functions for getting events
- *(tests)* Fix tests in event_parsing module
- *(test)* Fix more tests
- *(tests)* Update test vectors
- *(test)* Update processor tests
- *(test)* Fix next commitment test
- *(tests)* Fix query tests
- *(key_config)* Remove unused code
- *(test)* Fix signed message parsing test
- *(test)* Remove depreciated code
- *(witness)* Use nontrans prefix for witnesse
- *(oobi)* Fix try_from oobi
- *(oobis)* Add role to oobi
- *(features)* Remove oobi from default features
- *(reply)* Fix reply parsing and reformat
- *(test)* Fix query test
- *(test)* Fix witness rotation test
- *(all)* Fix some warnings
- *(parsing)* Fix double import
- *(all)* Fix build error
- *(demo)* Set watcher priv key
- *(bin)* Fix watcher and witness binaries
- *(demo)* Use seed instead of priv key in config
- *(demo)* Add_initial oobis to watcher config
- *(demo)* Remove tcp settings
- *(demo)* Update witness and watcher demo
- Fix field order in query msg
- Fix test_query in witness
- Fix test_qry_rpy in witness
- Fix mbx test
- Fix warnings
- Fix processor tests
- Fix test not fully witnessed
- Fix test_mbx
- Fix test_validate_seal
- Fix controller example
- Fix warnings
- Fix tests
- Fix tests
- Fix oobi processing in controller
- Update anchor function in controller
- Add missing signatures verification
- Fix warnings
- Fix test_ksn_query
- Save escrowed events into separate file
- Fix tests
- Fix remaining errors
- Fix electing leader
- Fix test attempt 1
- Fix error
- Fix errors

### 🚜 Refactor

- *(EventData)* Move EventData def to event_data
- *(state)* Rename State -> IdentityState
- *(sem)* Use Error for result error types
- *(sem)* Move EventSemantics def to state/mod
- *(serde)* Clean up serde renames, threshold types
- *(derivation)* Simplfy and restructure Derivations
- *(utils)* Use refs
- *(sig)* Move sig parsing to file
- *(parse sig)* Rename signature->attached_signature
- *(dfs)* Impl dfs ser more rigourously
- *(sed)* Use transcode fn as recommended
- *(clean)* Remove unused extra seals, use verify_binding
- *(keys)* Make KeyConfig useful, use in State
- *(dlgt)* Remove delegated state, unused
- *(db)* Move higher fns to trait def
- *(proc)* Split into multiple files
- *(ser)* Dont use & for enums
- *(ver)* Remove Verifiable trait, doesnt always fit
- *(proc)* Avoid clones and fix borrows with match
- *(labels)* New labels in serialized events
- *(tests)* Refactor event_message test utils
- *(all)* Minor refactor
- *(keri)* Update keri mod to use processor
- *(keri)* Use event_msg_builder
- *(signer)* Add KeyManager trait
- Refactoring complete - tests failing
- *(thresh)* Add separate threshold mod
- *(thresh)* Rename limen
- *(thresh)* Refactor enough_sigs function
- *(signer)* Refactor CryptoBox struct
- *(keys)* Split keys into public and private
- *(keys)* Move public key back to keys module
- *(signer)* Remove seeds from cryptobox
- *(ev_msg)* Separate signed message submodule
- *(log)* Remove log module
- Refactor RefCell -> Box for Keri struct's KeyManager
- Use notification bus as processor field
- Enable choosing processing strategy
- Make process return messages
- Change processor module structure
- Move oobi processing to component
- Remove respond function
- Update witness tests
- Move witness_processor to witness crate
- Refactor watcher
- Remove direct mode test
- Remove component struct
- Remove clone
- Rename base module to actor
- Remove components/controller workpsace
- Features cleanup
- Remove unwraps
- Split processor and escrow tests

### 📚 Documentation

- *(drv)* Add some basic rustdoc comments
- *(derivation)* Add some rustdoc to Derivation
- *(rct)* Add some context doc to receipt types
- Docs
- Docs and var names

### 🎨 Styling

- *(use)* Make traits nicer

### 🧪 Testing

- *(prefix)* Add simple tests for Prefix
- *(event)* Add small ser/de test
- *(verify)* Add a unit test for verify
- *(event)* Fix deser test, add prev to rot event
- *(message)* Test for creating/applying an event
- *(event_message)* Fix event message test
- *(stream)* Add test for keriox-generated stream
- *(parse)* Fix test with new sig ver
- *(stream)* Fix test fail case, add new case
- *(pref)* Add prefix test and ev len check test
- *(prefix)* Add prefix serialization tests
- *(event_msg)* Test applying event msg to state
- *(ixn)* Test applying ixn event msg to state
- *(dm)* Add direct mode test
- *(db)* Add basic test for dbs
- *(proc)* Test process function
- *(proc)* Add process receipt test
- *(nxt)* Add test for correct nxt creation
- *(nxt)* Minor neatness
- *(all)* Update tests so they run
- *(proc)* Update test vectors
- *(parse)* Event parsing test
- *(proc)* Make `test_process` pass
- *(proc)* Dip event processing test
- *(delegation)* Drt event processing test
- *(delegation)* Delegated event applying test
- *(event)* Update parsing and processing tests
- *(em)* Update event_message parse test vectors
- *(proc)* Update processor tests
- *(seed)* Add keypair derivation test
- *(thres)* Add verify test
- *(parse)* Add attachment parsing test
- *(rpy)* Add reply escrow test
- *(qry)* Add query message test
- *(processor)* Add not fully witnessed test
- *(escrow)* Add partially signed test
- *(oobi)* Add oobi tests
- Query mbx with multiple controllers
- Test wip 1
- Ksn query forwarding
- Test transport initial impl
- Test remote error
- Test 2 witnesses wip

### ⚙️ Miscellaneous Tasks

- *(rename)* Rename keriox -> keri
- *(license)* Add DIF as licensor
- *(dfs)* Remove dfs serializer, no longer used
- *(ursa)* Change ursa branch ref to main
- *(ursa)* Pin ursa commit to pre-build-issues
