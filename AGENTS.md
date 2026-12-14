# Repository Guidelines

## Purpose of the project

We are developing a distributed container orchestration system that is highly scalable and fault-tolerant using Rust, Capn'proto, CRDTs, Merkle Search Trees (MSTs) and Redb for durable storage. There is no central authority (or commonly called: Primary/Master nodes), all nodes are treated equally. Scheduling is distributed, and nodes reserve resource slots onto other nodes (or itself) before proceeding and deploying tasks. Networking will use eBPF for efficient packet processing.

The system needs to be:

- _Performant_ (low latency, high throughput)
- _Scalable_ (could scale to tens of thousands of nodes)
- _Fault-tolerant_ (any node could fail without impacting the rest of the system)
- _Storage efficient_ (distributed garbage collection of stale values)

## General Guidelines

- Avoid overly verbose and complex solutions, focus on simple solutions that could scale.
- Avoid spawning external tools when Rust libraries can perform the operation. Always prefer a suitable Rust library over invoking a command, and check available libraries before adding an external tool dependency.
- If a problem requires a complex implementation/solution, first work on proper abstractions before implementing it and ask for validation.
- Always refactor your own code if there is a better way. Consider the runtime complexity of your solution and improve it if possible (example: you use an O(n) approach while an O(log(n)) or constant time approach is possible).
- Use a hard cutover approach and never implement backward compatibility. If a new feature overlaps or make another part of the code completely obsolete, clean-up the obsolete part.
- More code = more cpu cycles and memory used/wasted. We need to stay lean and to the point if we want to reach our ambitious scaling goals.

## Project Structure & Module Organization

- `src/`: Rust sources. Entrypoint in `src/main.rs`; public modules in `src/lib.rs` (client, server, node, topology, store, crypto, gossip, task, etc.).
- `crates/`: Rust crates for reusable components, contains the merkle search tree store (`mst_store`), `client` (for communication with local socket and capnp rpc service), but also `health` for healthchecks, etc.
- `src/schema/`: Cap’n Proto schemas compiled by `build.rs`.
- `tests/`: Integration tests using Tokio and a `TestNode` harness (`tests/common/*`).
- `notes/`: Design notes and docs.
- `Cargo.toml` / `build.rs`: Dependencies and code generation.
- `setup-dev-cluster.sh`: Optional Lima/QEMU script to spin up local dev VMs.

## Build, Test, and Development Commands

- Build: `cargo build` (requires Cap’n Proto tooling: `capnp`, `libcapnp-dev`).
- Run CLI: `mantissa init` | `mantissa nodes list` | `mantissa join --anchor 127.0.0.1:6578 --join-token <TOKEN>`
- Tests: `cargo test` (verbose logs: `RUST_LOG=debug cargo test -- --nocapture`).

## Coding Style & Naming Conventions

- Rust 2024 edition. Format with `cargo fmt --all`. Lint with `cargo clippy --all-targets -- -D warnings`.
- Naming: modules/files `snake_case`; types/traits `CamelCase`; functions `snake_case`; constants `SCREAMING_SNAKE_CASE`.
- Errors: prefer `thiserror` for library errors and `anyhow::Result` at the application edges.
- Logging: use `tracing` (`info!`, `warn!`, `debug!`); enable via `RUST_LOG=mantissa=debug`.
- Code needs to be well-structured and maintainable, following best practices for Rust programming.
- Use variables directly inside print statements, ie. instead of `print!("{}", output);` use `print!("{output}");`.
- unwrap() is allowed only in tests. Never use in production code.
- The source code needs to _breathe_. In new and modified code, use blank lines to separate logical steps within methods, such as validation, data transformation, policy handling, and response construction. Readers should be able to locate these groups while reviewing the method.
- In function and method bodies, including tests, leave a blank line before a standalone
  comment when it follows code in the same block. Keep consecutive comment lines together
  and next to the code they describe so readers can spot each section while skimming.
- Keep related setup and variables together with the loop or operation that uses them. After that computation, put a blank line before processing its result or starting the next independent step.
- Keep statements that form one logical step together. Do not add blank lines mechanically after every statement. Use whitespace to show these groups without adding comments that merely label each step.
- Write distinct validation and policy rules as separate checks in the order they
  apply. Return early when a check determines the result. Keep parts of a
  condition together when they express one rule that reads clearly.
- Apply the same grouping to tests: separate fixture setup, execution, and related assertion groups. Expand dense expected values, such as nested JSON objects, across multiple lines so their structure is easy to review.

## Writing comments for first-time readers

- Give every function and method a header comment, including script functions
  and test helpers. Start with the purpose of the whole operation. Explain
  what it accomplishes and why the caller needs it. For tests, describe the
  behavior the test protects.
- Assume the reader has no knowledge of the task, the discussion, or the
  implementation history. Name the relevant components and data directly.
  Use short, plain sentences. Avoid restating the signature or narrating
  the steps you took to write the code.
- Put the reason for a particular check, ordering decision, or cleanup step
  beside the code it explains. If the step protects correctness or safety,
  say what could go wrong without it. Include a constraint in the header
  when callers need to know it to use the function correctly.
- If code is hard to follow, first improve the names or structure. Use an
  inline comment for context the reader still cannot infer from the code.

For example, the header for `create_registry_identity` should explain that
it creates a certificate Docker can verify at each local registry address.
The reason for deleting the signing key belongs beside the deletion.

## Naming, wording and commit messages

- Never use semicolons in answers, code comments, or documentation.
- Use the same word for the same idea each time.
- Avoid abstract words and umbrella terms that could be confusing. Crystal clear words are preferred.
- Avoid opaque terms like soak, seam, seal, etc. Use proper and easily understood terms, even if they are longer.
- Do not use idioms, slang, or jargon.
- Commit messages should not be a boring enumeration of changes: they should be crystal clear and use clear wording on the context behind this change and the reasons we are including it.
- Code comments should follow the same conventions and standards.

## Testing Guidelines

- Framework: Tokio (`#[tokio::test]`) with helpers in `tests/common/testkit.rs` and `local_test!` macro.
- Add new integration tests under `tests/` (e.g., `tests/<area>_*.rs`). Keep tests deterministic; avoid arbitrary sleeps: use helpers like `wait_roots_equal` and `assert_cluster_size` to check convergence.
- Scope tests by name: `cargo test register_node_tcp`.
- Never trigger multiple test runs (ie. multiple instances of `cargo test`) at the same time.
- Review test code with the same readability standards as production code. Make
  fixture values and expected behavior clear without requiring readers to decode
  binary formats, hexadecimal strings, or unnamed field positions. Prefer format
  libraries, named fields, and focused helpers. Give table cases clear names and
  include the failed expectation in assertion messages.
- Only release tags may build, sign, and publish Firecracker guests in GitHub
  Actions. Keep the signing key in the protected release environment. Ordinary
  pushes and pull requests must never publish a guest or access the key.
- Run privileged VM tests locally with `scripts/run-firecracker-tests.sh`.
  Never run them in GitHub Actions.

## Review

- Read each changed condition alongside the code it controls. A reader should be
  able to identify when the rule applies and what happens next from one reading.
- Before finishing a patch, read each new or changed header with the function
  body hidden. What does the function accomplish? Why does its caller need it?
  Rewrite the header if a first-time reader needs the body or the history of
  the change to answer either question. Use clear examples from the repository
  as a guide.
- Then read each new or changed inline comment alongside the code it explains.
  Check that it connects the local decision to the function's purpose. Remove
  comments that only repeat the code.

## Commit & Pull Request Guidelines

- Run `cargo fmt`, `cargo clippy`, and `cargo test` before marking work as complete. Note protocol/schema changes explicitly.
- Commit style: `<area>: <summary>` (examples: `topology: fix leave`, `store: refactor MST`, `tests: add testkit`). After and beneath the commit title, add a complete description of the changes made and why it was necessary. Lines should not exceed 80 characters. Use paragraphs and do not abuse bullet points. Explain the change assuming this will be read by humans, figuring out the reasons and context behind it.
- Never commit yourself, simply output the commit at the end of each atomic change or step and let the user commit.
- Never leave git commands hanging in the background after you complete some work or end a session.

## Security & Configuration Tips

- Join tokens are secrets: never commit or paste them in PRs; rotate with `mantissa token rotate`.
- Prefer localhost or private networks for TCP tests; avoid exposing ports publicly.
