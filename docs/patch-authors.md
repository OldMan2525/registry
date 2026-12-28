# Publish an app patch (.txp) in the registry

For the author of a patch on a maker's firmware. The board lists the patch in F5, installs it to the SD card's `patches` folder and offers updates. The file stays in your
release; the registry holds its link, size, SHA-256 and version.

## Once

1. A signing key without a passphrase (the workflow signs unattended): `ssh-keygen -t ed25519 -N "" -C "<login> trx64 registry signing" -f registry_key`.
2. A classic token of your account with the scopes `public_repo` and `workflow` (GitHub, Settings, Developer settings, Personal access tokens, Tokens (classic)).
3. Both as secrets of your repository: `gh secret set REGISTRY_SSH_KEY < registry_key` and `gh secret set REGISTRY_TOKEN` (it asks for the token).
4. A pull request to this repository that adds your table to `maintainers.toml`: `login` = your GitHub login, `key` = the one line of `registry_key.pub`. It is merged by hand, once.
5. The file [patch-registry.yml](patch-registry.yml) as `.github/workflows/registry.yml` on your default branch, with your ids in `patch-id` and `maintained` (at most 27 characters: `a-z`, `0-9`, `_`, `-`)
   and the commit of this repository in place of `<commit>`.

The secrets are the ones a core uses. `trx64mc-cli setup-publish` does these steps for a core and needs a core's `trx64.toml`, so a patch is set up by hand. Without the key the pull
requests are unsigned and the team merges them; without the token the run only leaves the entry as an artifact.

## For every release

Publish a full GitHub release with the `.txp` and a `SHA256SUMS` that lists it (`sha256sum *.txp > SHA256SUMS`), both attached before you publish. The workflow then checks the file, signs
the entry and opens a pull request from your account, which merges by itself. For a release that is out already, start the workflow by hand with its tag. A release that another workflow
publishes with `GITHUB_TOKEN` starts no workflow; start this one by hand then.

- **Pre-releases** (GitHub's mark) are never listed.
- **A second line** on newer sources can have an entry of its own beside the stable one, for example `prkl-next` beside `prkl`. Its versions end in `nN` (`1.2.1s2p24n1`), and the workflow picks the
  entry by that. Publish such a release as a full release and take away the mark "Set as the latest release", so your page still recommends the stable one. Give it a name of its own in the .txp's
  manifest (`name`), so people can tell the two rows in F5 apart. A release of one line never replaces the entry of the other.
- **Version**: the one in the .txp's manifest, `x.y.z`, `x.y.zsApB` or `x.y.zsApBnC`, at most 23 characters. `1.2.1s2p24` is newer than `1.2.1s2p9`: within one firmware the number after `p` decides. A
  release older than the registry's entry is refused.
- **One `.txp`** per release. It may name one bitstream per FPGA (50T and 100T); the board offers it on each of them.
- **The firmware it belongs to** comes from the bitstreams the .txp names, not from its text. The registry knows the makers' firmware by their bitstreams and looks at the makers' pages once a
  day; a patch for a firmware that came out today is accepted from tomorrow on.
- When the maker publishes a newer firmware, the board says that your patch does not fit yet, until a release of yours names the new bitstream. Your entry stays for those with the older one.

To see the entry before anything is sent, add `dry-run: true` under `with:`; the run leaves it as the artifact `registry-entries`. This is the one of prkl, made this way from its public
release:

```toml
id = "prkl"
name = "prkl"
kind = "patch"
state = "maintained"
maintainer = "jusii"
repository = "jusii/prkl_ultimate"
firmware = "fw-commodore"
firmware_version = "1.2.1"

[t50]
version = "1.2.1s2p24"
url = "https://github.com/jusii/prkl_ultimate/releases/download/v1.2.1s2p24/Prkl_1.2.1s2p24.txp"
size = 1302704
sha256 = "5f660cc67c8d29f62347d2fad1cfa7eaed5364fff14ea3409272412327d0218e"
idcode = "0362c093"
bitstream = "d481e39167d3cc464f7d7acea01304c53ba0156aff94784b4a1745828d4dc763"

[t100]
version = "1.2.1s2p24"
url = "https://github.com/jusii/prkl_ultimate/releases/download/v1.2.1s2p24/Prkl_1.2.1s2p24.txp"
size = 1302704
sha256 = "5f660cc67c8d29f62347d2fad1cfa7eaed5364fff14ea3409272412327d0218e"
idcode = "03631093"
bitstream = "aef8a9da589b941cb52611dba902c76811f018e88d55d1b99dd69ae437905edc"
```
