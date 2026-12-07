## What and why

<!-- What does this change, and why? Link the issue it resolves, e.g. "Closes #123". -->

## How it was tested

<!-- The commands you ran and what they showed. Screenshots for anything visible. -->

## Checklist

- [ ] Every commit is signed off (`git commit -s`), see [CONTRIBUTING.md](https://github.com/RunHarvester/node-core/blob/main/CONTRIBUTING.md#developer-certificate-of-origin).
- [ ] The checks pass locally: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- [ ] Comments say why, in English; no ticket IDs, personal paths, hosts or secrets in code, tests or docs.
- [ ] User-visible changes are listed under "Unreleased" in `CHANGELOG.md`.
- [ ] README and `docs/` match the new behaviour.
