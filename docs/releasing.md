# Building and releasing

`mise.toml` pins Go and the tools CI uses (buf, zizmor, communique); `mise install` in the checkout
gets them.

| Command | Does |
|---|---|
| `go test -race ./...` | Every test |
| `go generate ./...` | Regenerates `gen/` from `proto/` with buf |
| `scripts/build.sh [version]` | The release binaries, in `dist/` |
| `go build -o gh-ets-iron . && gh extension install .` | Installs the checkout as the extension |

## Binaries

`scripts/build.sh` cross-compiles one static binary per platform, named the way
`gh extension install` looks for them:

| Asset | Platform |
|---|---|
| `gh-ets-iron-linux-amd64` | Linux, x86-64 |
| `gh-ets-iron-linux-arm64` | Linux, arm64 |
| `gh-ets-iron-darwin-amd64` | macOS, Intel |
| `gh-ets-iron-darwin-arm64` | macOS, Apple silicon |

`SHA256SUMS` beside them holds their checksums. `gh ets-iron version` prints the release; built
without a version it prints `dev`.

No Windows binary is built. The service protects the token with the Unix socket's file mode, which
Windows does not enforce, and there is no service manager support for it.

## CI

`.github/workflows/ci.yml` runs on every pull request and on each push to `main`.
[zizmor](https://docs.zizmor.sh) audits the workflows first, with its pedantic persona; the other
jobs wait for it:

- **Lint**: gofmt, `go vet`, then `go mod tidy` and `go generate`, which must change nothing.
- **Test**: the whole suite, with the race detector.
- **Build**: every binary; the Linux one is run once and the checksums are checked.
- **CI passed**: one check for branch protection, green only when all the others are.

Each of lint, test and build ends by failing when the working tree is not clean
(`scripts/porcelain.sh`): a `go.mod` that was not tidy, generated code that was out of date, a build
output that is not ignored.

The workflows have no permissions by default, and each job asks for what it needs. Every action is
pinned to the commit of its latest release, with the release as a comment, and no checkout keeps
its credentials. Run the audit locally with `zizmor --persona=pedantic .`.

## Releasing

Run the **Release** workflow from the Actions tab on `main`, choosing patch, minor or major. It:

1. audits the workflows with zizmor;
2. works out the next version from the newest `vX.Y.Z` tag (the first release is `v0.0.1`,
   `v0.1.0` or `v1.0.0`) with `scripts/next-version.sh`;
3. runs the tests, builds the four binaries and checks that the Linux one reports that version;
4. attests the binaries' build provenance (below);
5. tags the commit, has [communique](https://github.com/jdx/communique) write the release notes from
   the commits and pull requests since the last tag (`communique.toml` sets its model and context),
   and publishes the GitHub release with the notes, the binaries and `SHA256SUMS`.

If writing the notes or publishing fails, the tag is deleted again, so running it once more gives
the same version.

Only the last job can write to the repository. The binaries are built in a job with read access,
and attested in one that can sign but not write contents.

### Attestation

The `attest` job uses GitHub's
[artifact attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations):
a build provenance statement for each binary's digest, signed keylessly with the job's OIDC identity
and stored with the repository. It says the binary was built by `release.yml` in this repository,
from which commit. To check a downloaded binary, or the installed extension:

```sh
gh attestation verify gh-ets-iron-linux-amd64 --repo disintegrator/gh-ets-iron
gh attestation verify ~/.local/share/gh/extensions/gh-ets-iron/gh-ets-iron --repo disintegrator/gh-ets-iron
```

Attestations need a public repository (or GitHub Enterprise Cloud for a private one).

### Release notes and the `release` environment

The release job runs in the `release` environment. communique has no Anthropic API key: it trades
the job's GitHub OIDC token for a short-lived access token through Anthropic's [workload identity
federation](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation), which
is why the job asks for `id-token: write`.

Set it up once:

1. Create the `release` environment in the repository's settings and restrict it to `main`, so no
   other branch or workflow can get a token.
2. Add three secrets to the environment: `ANTHROPIC_FEDERATION_RULE_ID`,
   `ANTHROPIC_ORGANIZATION_ID` and `ANTHROPIC_SERVICE_ACCOUNT_ID`.
3. Scope the federation rule to this repository's `release` environment and to this workflow on
   `main`: the subject ends in `:environment:release` (`gh api
   repos/disintegrator/gh-ets-iron/actions/oidc/customization/sub` shows the format the repository
   uses), with `job_workflow_ref` set to
   `disintegrator/gh-ets-iron/.github/workflows/release.yml@refs/heads/main`.
