# gh-ets-iron

A [GitHub CLI](https://cli.github.com) extension that lets agents and tools
running behind [iron-proxy](https://github.com/ironsh/iron-proxy) use GitHub
without ever holding a GitHub token.

The sandbox authenticates with a **placeholder**. iron-proxy hands each GitHub
request to this service over gRPC, and the service swaps the placeholder for
the real token it gets from `gh auth token`. With gh's expiring OAuth logins
that token is short-lived and gh rotates it; this service stores nothing.

```
sandbox                               iron-proxy                      gh ets-iron serve (host, runs as you)
GH_TOKEN=iron-github-placeholder ──►  grpc transform, rules:    ──►   check host, swap placeholder → real token
git password=iron-github-placeholder  api.github.com, github.com      token cache ◄── `gh auth token` every 2m
```

The real token exists only in gh's credential store, this process's memory and
the requests leaving iron-proxy for GitHub.

## Install

```sh
gh extension install disintegrator/gh-ets-iron
gh auth login --expiring       # an expiring login that gh refreshes itself
gh ets-iron service install    # systemd user unit on Linux, launchd agent on macOS
gh ets-iron status             # ok: service at unix://… swaps the placeholder …
```

The service works with any gh login, but only an expiring one gets you
short-lived tokens. `gh auth status` shows which kind you have; to switch, run
`gh auth logout` and then `gh auth login --expiring` (or set it as the default
with `gh config set expiring_credentials enabled`). `gh auth token` refreshes
an expired or near-expiry token before printing it, which is what keeps the
service's token current.

`service install` runs the extension binary directly and pins the absolute
path of the `gh` it found, because service managers start with a minimal
`PATH`. If that path changes when gh is upgraded (version managers such as
mise do this), pass a stable one: `gh ets-iron service install --gh-path /path/to/gh`.
Any other `serve` flag can be passed the same way. `gh ets-iron service print`
shows the definition without installing it, and `service uninstall` removes it.

Logs: `journalctl --user -u gh-ets-iron -f` on Linux,
`~/Library/Logs/gh-ets-iron.log` on macOS.

## iron-proxy configuration

Add the transform after your allowlist, and make sure the allowlist permits the
same hosts:

```yaml
transforms:
  - name: grpc
    config:
      name: "github-token"
      target: "unix:///run/user/1000/gh-ets-iron/transform.sock"
      send_request_body: false
      send_response_body: false
      rules:
        - host: "api.github.com"
        - host: "github.com"
        - host: "uploads.github.com"
```

The default socket is `$XDG_RUNTIME_DIR/gh-ets-iron/transform.sock` on Linux
and `~/Library/Application Support/gh-ets-iron/transform.sock` on macOS;
`gh ets-iron serve` logs the path it listens on. Change it with `--listen`.

If the service is down iron-proxy answers GitHub requests with a 502, and if
it has no usable token it answers with a 503: it fails closed.

## Sandbox configuration

```sh
export GH_TOKEN=iron-github-placeholder
export GITHUB_TOKEN=iron-github-placeholder
git config --global credential.https://github.com.helper \
  '!f() { echo username=x-access-token; echo password=iron-github-placeholder; }; f'
```

The sandbox must trust iron-proxy's CA, and must **not** be able to reach the
transform socket, your keychain or `~/.config/gh`.

## What the service does to a request

Only the `Authorization` header is inspected, and only for allowed hosts.

| Request | Result | Audit annotation `github_token` |
| --- | --- | --- |
| `token <placeholder>`, `Bearer <placeholder>`, or `Basic` with the placeholder as password or username | placeholder replaced with the real token | `injected` |
| no `Authorization` header | forwarded untouched | `passthrough` |
| host not in `--allowed-hosts` | forwarded untouched, placeholder and all | `passthrough` |
| any other credential, e.g. a real `ghp_…` token | rejected with 403 | `rejected:foreign-credential` |
| placeholder present but no valid token | rejected with 503 | `rejected:token-unavailable` |

Rejecting other credentials makes the proxy the only way to authenticate to
GitHub. Turn it off with `--allow-foreign-credentials`.

## Token refresh

`gh auth token` runs at startup and then every `--refresh-interval` (2m),
never on the request path. If a refresh fails the last good token is kept
for up to `--max-token-age` (8h) since it was last confirmed. A 401 from
GitHub for a request carrying the cached token triggers an early refresh.
`GH_TOKEN` and `GITHUB_TOKEN` are hidden from the gh child process so it
always reads the stored login.

## `gh ets-iron serve` flags

| Flag | Default | |
| --- | --- | --- |
| `--listen` | per-user Unix socket | `unix:///path` or `host:port` |
| `--socket-mode` | `0600` | use `0660` if iron-proxy runs as another user in your group |
| `--placeholder` | `iron-github-placeholder` | |
| `--allowed-hosts` | `api.github.com,github.com,uploads.github.com` | hosts the real token may be sent to |
| `--gh-path` | `$GH_PATH`, then `PATH` | |
| `--gh-host` | `github.com` | gh login to use; for another host, `--allowed-hosts` defaults to it |
| `--refresh-interval` | `2m` | |
| `--max-token-age` | `8h` | |
| `--allow-foreign-credentials` | off | |
| `--tls-cert`, `--tls-key`, `--client-ca` | | TLS / mTLS for TCP listeners |
| `--log-level` | `info` | `debug` logs every injection |

### Listening on TCP

Anyone who can call the service can obtain the token, so prefer the Unix
socket. TCP is for setups where a socket cannot be shared, such as iron-proxy
in Docker Desktop on macOS. Loopback TCP without mTLS works but logs a
warning; any other address requires `--tls-cert`, `--tls-key` and
`--client-ca`, with iron-proxy presenting a client certificate:

```yaml
target: "host.docker.internal:7443"
tls: { enabled: true, ca_cert: /certs/ca.crt, cert: /certs/iron.crt, key: /certs/iron.key }
```

## Verifying a release

Release binaries carry a GitHub build provenance attestation. To check the
installed extension was built by this repository's release workflow:

```sh
gh attestation verify ~/.local/share/gh/extensions/gh-ets-iron/gh-ets-iron \
  --repo disintegrator/gh-ets-iron
```

## Development

```sh
mise install        # Go, buf, zizmor and communique at the pinned versions
go test -race ./...
go build -o gh-ets-iron . && gh extension install .
go generate ./...   # regenerate gen/ from proto/
```

`proto/transform/v1/transform.proto` is an unmodified copy from iron-proxy at
commit `5ac773f`. Re-copy it when iron-proxy changes the transform contract.

CI and the release process are described in [docs/releasing.md](docs/releasing.md).

## License

[MIT](LICENSE)
