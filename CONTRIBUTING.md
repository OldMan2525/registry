# Contributing

- Add or update a core by a pull request that changes `cores/<id>.toml` only (how: README, "Publish a core"). The checks run on it; the team (Alex, Mike, Rick) reviews and merges.
- What works, what is missing and which ROMs a core needs stand in `notes/<id>.toml` (README, "Notes"); the maintainer changes it by a pull request and the team merges it.
- An entry has a table per FPGA part, `[t50]` and `[t100]`: `<id>.cor` and `<id>_100T.cor` of one release, one version. Do not remove the table of a part you do not update.
- A trusted maintainer (a table in `maintainers.toml`) may sign the entry; a signed pull request that changes only his cores (his by their entry or by `core-ids.toml`, or free ids) merges by itself.
  He appends lines with his own login to `core-ids.toml` the same way; any other change there waits for the team's review. The pull request may come from a GitHub App whose bot login (`<slug>[bot]`) stands in his table.
- An app patch (`.txp`) on a maker's firmware is an entry too: [docs/patch-authors.md](docs/patch-authors.md).
- An orphaned core is taken over by a pull request that changes `maintainer`; the team merges it.
- The registry holds text. No `.cor`, `.txu`, `.txp`, `.cfw`, `.ue2`, ROM or disk image: the file is a release asset of a published full release of any GitHub repository, never a pre-release or draft (`https://github.com/<owner>/<repo>/releases/download/<tag>/<file>`); `repository` in the entry is only the project page the README links.
- A ROM `fetch` in an install hook may name only a host of `free-sources.toml`.
- Changes to `tools/`, `tests/`, `.github/`, `maintainers.toml`, `free-sources.toml` and every `host-*` entry stay Alex's (code owner approval). Run `python3 -I -m unittest` first.
- Let your release workflow publish the entry: call `.github/workflows/publish-entry.yml` of this repository after your GitHub release is published (`on: release: types: [published]`, not a CI pre-release; README, "Publish from your release workflow"; register as a maintainer first with `trx64mc-cli setup-publish`). It derives the entries from the release's files, signs core entries with your key and opens the pull requests.

## Website downloads

After publication, the registry requests a Pages build for https://trx64.org/mc/.
Set the registry Actions secret `TRX64_PAGES_DISPATCH_TOKEN` to a fine-grained token
with Actions write access to `trex64-dev/trex64-dev.github.io` only.
If the secret is missing or refused, the publish run is red; the index is published all the same,
and the website still refreshes every six hours.
