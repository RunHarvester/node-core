# Contributing to RunHarvester Node core

Thank you for helping. This guide explains how to propose a change and what a pull request needs to be merged.

## Where to start

- **Bug:** open an issue with the bug form. Search first; add your details to an existing issue if there is one.
- **Question or idea:** start a thread in [Discussions](https://github.com/RunHarvester/node-core/discussions).
- **Security problem:** never in public. Follow [SECURITY.md](SECURITY.md).
- **Larger change** (protocol, update format, new dependency, public API): open an issue or a discussion first, so we
  can agree on the approach before you invest time.

Issues labelled `good first issue` are a good entry point.

## Development setup

You need Rust stable with `rustfmt` and `clippy`; on Linux also `pkg-config` and `libdbus-1-dev`.

```sh
git clone https://github.com/RunHarvester/node-core
cd node-core
cargo test --workspace
```

### Working on core and an app together

The apps depend on a tag of this repository. To try a core change in an app, clone both side by side and add an
override to the app repository's `.cargo/config.toml` (the file is listed in the app's `.gitignore`; never commit it):

```toml
[patch."https://github.com/RunHarvester/node-core"]
rh-node-core = { path = "../node-core/crates/rh-node-core" }
rh-node-update = { path = "../node-core/crates/rh-node-update" }
rh-tunnel-protocol = { path = "../node-core/crates/rh-tunnel-protocol" }
```

List only the crates the app uses (the ESP32 firmware uses `rh-tunnel-protocol` and `rh-node-update`). A change that
the apps need is released as a new core tag first; the apps then move to it in their own pull requests.

## Before you open a pull request

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p rh-node-update --no-default-features
```

- Add or update tests for the behaviour you change.
- Update `docs/ARCHITECTURE.md` when the contract changes, and `CHANGELOG.md` ("Unreleased") for user-visible changes.
- Follow the rules in [AGENTS.md](AGENTS.md): English comments that explain why, no ticket IDs, no personal paths or
  hosts, product addresses only in the `config` module.

## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/):

```text
fix(update): refuse a manifest whose expires_at has passed

The cached copy of a stale manifest could hold nodes on an old release.

Signed-off-by: Your Name <you@example.com>
```

Types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `style`, `revert`. A breaking change adds `!` after the
type and a `BREAKING CHANGE:` footer.

The subject is at most 100 characters. CI checks every commit and the pull request title (it becomes the squash
commit on `main`). The same check runs locally before each commit once you turn on the repository's hooks:

```sh
git config core.hooksPath .githooks
```

## Developer Certificate of Origin

Every commit must be signed off. By adding a `Signed-off-by` line you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change or otherwise have
the right to submit it under this project's license.

```sh
git commit -s                         # signs off a new commit
git rebase --signoff origin/main      # signs off the commits already on your branch
```

The name and e-mail must match the commit author. A pull request with an unsigned commit fails the `DCO` check. We do
not ask for a contributor license agreement.

## Review and merge

- CI must be green. The first workflow run of a new contributor waits for a maintainer's approval; that is a security
  measure, not a judgement of your change.
- A maintainer reviews every pull request. Expect questions about compatibility with the apps and the gateway.
- Pull requests are squash-merged into `main`; the title becomes the commit subject, so make it a good Conventional
  Commit.

## License of contributions

Your contribution is licensed under the license of the files it changes: GPL-3.0-or-later for `rh-node-core` and
`rh-node-update`, Apache-2.0 for `rh-tunnel-protocol`. The names and logos of RunHarvester are not part of the license;
see [TRADEMARKS.md](TRADEMARKS.md).
