# ets-iron

A small daemon that lets agents and tools running behind
[iron-proxy](https://github.com/paradigmxyz/iron-proxy) use GitHub, Google Cloud and
other services without ever holding a real token.

The sandbox authenticates with **placeholders**. iron-proxy hands each request
for a configured host to this service over gRPC, and the service swaps the
placeholder for the real token that a CLI on the host prints: `gh auth token`,
`gcloud auth print-access-token`, or any command you configure. Tokens can also
come from a file or an environment variable. Each source is a **provider** in the
config file, and **profiles** say which machine may use which providers, and for
what.

```
sandbox                                 iron-proxy                  ets-iron serve (host, runs as you)
GH_TOKEN=__secret_github_token    ──►   grpc transform,       ──►   check the caller's profile, swap
ADC: authorized_user stub file          rules: api.github.com,      placeholder → real token
                                        *.googleapis.com, …         token cache ◄── `gh auth token`,
                                                                    `gcloud auth print-access-token`, every 2m
```

The point of the service, compared to iron-proxy's built-in credential
transforms (`gcp_auth`, `oauth_token`, …): those load a credential once and need
a restart after you log in again. ets-iron re-reads the live token from the CLI
in the background, keeps the last good one, refreshes early when upstream answers
401, and never exits because one provider is logged out. Log in again on the host
and the next request works, without restarting anything.

The real tokens exist only in the CLIs' own credential stores, this process's
memory and the requests leaving iron-proxy. ets-iron writes nothing to disk and
never logs a token.

## Install

```toml
# ~/.config/mise/config.toml
[tools]
"github:disintegrator/ets-iron" = "latest"
```

```sh
mise install
$EDITOR ~/.config/ets-iron/config.cue    # see Configuration below
ets-iron config check                    # validates it, and shows who can use what
ets-iron service install                 # systemd user unit on Linux, launchd agent on macOS
ets-iron status                          # ok    github: swaps its placeholder on api.github.com …
```

Release assets are bare binaries named `ets-iron-<os>-<arch>` with a
`SHA256SUMS` file and GitHub build provenance attestations, which is what mise's
`github` backend installs as `ets-iron` (see [docs/releasing.md](docs/releasing.md)).

## Configuration

The config file is written in [CUE](https://cuelang.org), at
`$XDG_CONFIG_HOME/ets-iron/config.cue`, or `~/.config/ets-iron/config.cue` when
`XDG_CONFIG_HOME` is unset (on macOS too). Every command takes `--config <path>` to
use another one. The smallest useful one has a single provider, and lets every
caller use it:

```cue
providers: github: {
	placeholder: "__secret_github_token"
	hosts: ["api.github.com", "github.com", "uploads.github.com"]
	schemes: ["bearer", "token", "basic"]
	source: {
		command: ["gh", "auth", "token", "--hostname", "github.com"]
		unset_env: ["GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"]
	}
}
```

With several accounts and machines, add profiles and callers:

```cue
// Anything under "let" is only a name for reuse in this file.
let github = {
	placeholder: "__secret_github_token"
	hosts: ["api.github.com", "github.com", "uploads.github.com"]
	schemes: ["bearer", "token", "basic"]
}

providers: {
	github_work: github & {source: file: "~/.secrets/github_work"}
	github_personal: github & {source: {
		command: ["gh", "auth", "token", "--hostname", "github.com"]
		unset_env: ["GH_TOKEN", "GITHUB_TOKEN"]
	}}
	anthropic: {
		placeholder: "__secret_anthropic_key"
		hosts: ["api.anthropic.com"]
		headers: ["x-api-key"]
		source: file: "~/.secrets/anthropic"
	}
	gcloud: {
		placeholder: "__secret_gcloud_token"
		hosts: ["*.googleapis.com"]
		source: {
			command: ["gcloud", "auth", "print-access-token"]
			unset_env: ["CLOUDSDK_AUTH_ACCESS_TOKEN"]
		}
		stubs: [{host: "oauth2.googleapis.com", path: "/token"}]
	}
}

let base = {anthropic: {}} // {} sets no limits

profiles: {
	personal: base & {github_personal: {}, gcloud: {}}
	work: base & {
		github_work: only: [
			{methods: ["GET", "HEAD"], paths: ["/repos/acme/*"]},
			{methods: ["POST"], paths: ["/repos/acme/*/pulls"]},
		]
	}
}

callers: {
	work_vms: {tailscale: tags: ["tag:work-vm"], profile: "work"}
	laptop_vm: {addresses: ["192.168.64.3"], profile: "personal"}
}
```

The VMs export the same `GH_TOKEN=__secret_github_token`; which account it stands
for depends on the VM.

Names with only letters, digits and `_` need no quotes in CUE; others do
(`"github-work"`). The file is self-contained: it can import CUE's own packages,
such as `strings`, but no others. Unknown fields are errors. `ets-iron config
check` prints what the file amounts to once CUE has put it together.

Edits take effect within a few seconds, without a restart (`SIGHUP` makes it
immediate). Providers whose source is unchanged keep their token. A file that is
not valid is logged, and shown by `ets-iron status`; the service goes on with the
config it had. Only `listen`, `socket_mode` and the TLS settings need a restart.

`ets-iron config schema` prints the schema, with every field, its default and its
rules in comments. That makes it the thing to give a coding agent: have it read the
schema, write a draft, run `ets-iron config check --config <draft>` until that
passes, and then replace the file. Do this on the host: a sandbox that can write the
config can grant itself anything.

CUE's own tools can use the schema too, but they see only the shape of the file. The
rules marked `CHECKED` need `config check`.

```sh
{ ets-iron config schema; echo '#Config'; } > schema.cue
cue vet -c schema.cue config.cue
```

### Profiles and callers

A **profile** lists the providers its callers can use:

- `github: {}` allows every request to the provider's hosts;
- `github: only: [...]` allows the requests that match any entry of the list. An
  entry has `methods`, `paths`, or both, and both must match.

A profile can only narrow a provider: `hosts` of the provider still decides where its
token may go. A profile built from another with `&` can add providers and limit those
that had no limits, but not loosen a limit; CUE reports the conflict.

A **caller** is one or more machines, with one profile. It is recognised by exactly
one of:

- `tailscale: tags: ["tag:sandbox"]`: machines in this host's tailnet with any of
  those tags. A new VM needs no change to the config, and the same config works on
  every host.
- `addresses: ["192.168.64.3", "10.0.5.0/24"]`: machines with any of those addresses,
  as iron-proxy sees them. An address comes before a tag, so one machine can be made
  an exception.

To recognise some machines by tag and some by address, write two callers with the same
profile. A caller is a machine, not a process on it, and an address is only as good as
the network: on a tailnet, a peer cannot use another's. A tag or an address belongs to
one caller.

- **With no profiles** in the file, every caller can use every provider.
- **With profiles**, a caller that is not listed can use nothing, unless
  `default_profile` names a profile for it.
- Within a profile, a placeholder on a host must mean one provider. Providers that
  share both have to be in different profiles.

For tags, ets-iron runs `tailscale status --json` when it starts and every 30 seconds;
a request waits for it (20 to 30 ms) only when it comes from a machine not seen yet.

- A machine that loses a tag can keep its access for up to 30 seconds.
- While Tailscale does not answer, machines already known keep their access for up to 5
  minutes. Others get a 503 (`rejected:caller-unknown`), and never the
  `default_profile`.
- A machine whose tags match callers with different profiles is refused.
- Tags are used and not host names, because a VM chooses its own host name, while the
  tailnet's policy says who can give out a tag. Machines shared from other tailnets do
  not count.
- `ets-iron status` lists the machines that each caller stands for.

`paths` patterns match segment by segment. `*` stands for anything within a segment;
as the last segment it matches everything below, and the parent: `/repos/acme/*`
matches `/repos/acme/web/pulls/1`, while `/repos/acme/*/pulls` matches only the pulls
of one repository. A path that could be read in two ways (`..`, `//`, an encoded slash
that changes the match) is not covered by any pattern. With `methods`, a method
override header (`X-HTTP-Method-Override`) must name an allowed method too.

What the limits do *not* do:

- They limit the use of **tokens**, not access to hosts. A request without a
  credential passes; blocking it is the job of iron-proxy's allowlist.
- They do not see request bodies or query strings. GraphQL reads and writes are the
  same `POST /graphql`, so `gh`, which uses GraphQL for much of what it does, cannot
  be made read-only this way. Give the provider a token with fewer permissions
  instead.
- `git` over HTTPS reads with `POST /<owner>/<repo>.git/git-upload-pack` and writes
  with `…/git-receive-pack`, so allow or leave out those paths rather than `POST`.

### Top-level settings

| Key | Default | |
| --- | --- | --- |
| `providers` | required | by name: see [Provider settings](#provider-settings) |
| `profiles`, `callers`, `default_profile` | none | see [Profiles and callers](#profiles-and-callers) |
| `listen` | per-user Unix socket | `unix:///path` or `host:port`; see [Listening on TCP](#listening-on-tcp) |
| `socket_mode` | `"0600"` | `"0660"` if iron-proxy runs as another user in your group; access for others is refused |
| `log_level` | `"info"` | `"debug"` logs every swap (never the token) |
| `path` | none | directories searched for provider commands before `PATH`, and put in front of the commands' `PATH` |
| `tls_cert`, `tls_key`, `client_ca` | none | TLS and mTLS for TCP listeners |

The default socket is `$XDG_RUNTIME_DIR/ets-iron/transform.sock` on Linux
(falling back to `/run/user/<uid>/…`) and
`~/Library/Application Support/ets-iron/transform.sock` on macOS.

### Provider settings

The name is used in profiles, logs, audit annotations and `status --provider`.

| Key | Default | |
| --- | --- | --- |
| `source` | required | where the token comes from: see [Token sources](#token-sources) |
| `placeholder` | required | what the sandbox authenticates with; printable ASCII without spaces or `:` |
| `hosts` | required | hosts the real token may be sent to: exact (`api.github.com`) or wildcards (`*.googleapis.com`) |
| `headers` | `["Authorization"]` | headers the placeholder is swapped in; in any but `Authorization` it must be the whole value |
| `schemes` | `["bearer"]` | `Authorization` schemes the placeholder is accepted in: `bearer`, `token` (gh) and `basic` (git, placeholder as password or username) |
| `refresh_interval` | `"2m"` | how often the source is read |
| `max_token_age` | `"8h"` | how long the last good token is used when the source keeps failing |
| `allow_foreign_credentials` | `false` | forward requests that carry some other credential instead of rejecting them with 403 |
| `stubs` | none | token endpoints the service answers itself; see [Stubbed token endpoints](#stubbed-token-endpoints) |

Several providers can claim the same host. The placeholder picks one of them, among
those the caller can use.

### Token sources

`source` has exactly one of:

| Key | |
| --- | --- |
| `command` | the program and arguments that print the current token on stdout |
| `file` | a file that contains the token, read again at every refresh |
| `env` | an environment variable of the ets-iron process; a service does not get those of your shell |

With `command` there are also:

| Key | Default | |
| --- | --- | --- |
| `unset_env` | none | environment variables hidden from the command, so it reads its stored, refreshable login rather than a fixed token |
| `set_env` | none | environment variables set for the command, e.g. `set_env: CLOUDSDK_CONFIG: "/Users/me/.config/gcloud"` |
| `timeout` | `"30s"` | after which the command and its children are killed |

When a command or file gives JSON, `json` says where the token is, and optionally when
it expires (an RFC 3339 time with a zone, or a Unix time in seconds):

```cue
source: {
	command: ["gcloud", "config", "config-helper", "--format=json"]
	json: {token: "credential.access_token", expiry: "credential.token_expiry"}
}
```

A token with an expiry is replaced from a minute before it, and never used after it.

**Hosts** match the way iron-proxy's own rules do, so the two configs mean the
same thing: matching ignores ASCII case and the port, and `*.googleapis.com`
matches every subdomain at any depth *and* `googleapis.com` itself. Patterns
broader than that (`*`, `*.com`, globs inside a name) are refused, as are hosts
with non-ASCII characters.

**The command** is looked up every time it runs: a name with a slash (or
starting with `~/`) is used as is, a bare name is searched for in the
top-level `path`, then in `PATH`. Relative directories are skipped. A CLI that
is missing when the service starts, or moves when it is upgraded, is found on the
next run without a restart. Only stdout is read, and it must be the token alone
(surrounding whitespace is fine); stderr is ignored unless the command fails, so
warnings such as the one `gcloud --impersonate-service-account=…` prints do no
harm. Stdout is never logged or shown in an error. A failing command's stderr is
logged with anything that looks like a token, and the cached token itself,
redacted. A command that prints the placeholder (because it read it from an
environment variable `unset_env` misses) is treated as failing.

## iron-proxy configuration

Add one gRPC transform, after your allowlist, with rules for every provider's
hosts, and make sure the allowlist permits the same hosts, token endpoints
included (`*.googleapis.com` covers `oauth2.googleapis.com`):

```yaml
transforms:
  - name: allowlist
    config:
      domains: ["api.github.com", "github.com", "uploads.github.com", "*.googleapis.com"]
  - name: grpc
    config:
      name: "ets-iron"
      target: "unix:///run/user/1000/ets-iron/transform.sock"
      send_request_body: false
      send_response_body: false
      rules:
        - { host: "api.github.com", ports: [443] }
        - { host: "github.com", ports: [443] }
        - { host: "uploads.github.com", ports: [443] }
        - { host: "*.googleapis.com", ports: [443] }
```

A real token only ever goes on a request that reached iron-proxy over TLS. The
service checks this itself: iron-proxy passes transforms the TLS server name
(SNI) of each request it intercepts, leaves it empty for plain HTTP, and refuses
TLS whose server name is missing or differs from the `Host` header. A
placeholder on a plain-HTTP request to a provider's host is answered with a 403
(`rejected:plaintext`) and the token is not even fetched.

`ports: [443]` additionally keeps plain-HTTP requests away from the transform
altogether (iron-proxy does not accept `require_tls` on gRPC transform rules).
It needs iron-proxy 0.65.0 or later: 0.64.0 and earlier ignore `ports` without
an error, which the check above makes harmless.

The transform's annotations appear in iron-proxy's audit log under the
transform's name: `outcome` (`injected`, `passthrough`, `stubbed`,
`rejected:foreign-credential`, `rejected:not-granted`, `rejected:caller-unknown`,
`rejected:token-unavailable`, `rejected:plaintext`), `provider`, `caller`,
`profile`, and, for `token-unavailable`, `error` (redacted).

If the service is down, iron-proxy refuses the matching requests (a 502, or, for
a client using it as an explicit proxy, the `CONNECT`, since the transform also
runs on that); if a provider has no usable token the service answers with a 503.
It fails closed.

## Sandbox configuration

The sandbox must trust iron-proxy's CA (below), and must **not** be able to reach
the transform socket, your keychain, `~/.config/gh` or `~/.config/gcloud`.

### GitHub

```sh
export GH_TOKEN=__secret_github_token
export GITHUB_TOKEN=__secret_github_token
git config --global credential.https://github.com.helper \
  '!f() { echo username=x-access-token; echo password=__secret_github_token; }; f'
```

### gcloud and Google SDKs

The `gcloud` CLI takes an access token from the environment:

```sh
export CLOUDSDK_AUTH_ACCESS_TOKEN=__secret_gcloud_token
export CLOUDSDK_CORE_PROJECT=my-project   # the sandbox has no gcloud config to take it from
```

Google's client libraries use Application Default Credentials. Give them a stub
`authorized_user` file; none of its values is a secret:

```json
{
  "type": "authorized_user",
  "client_id": "placeholder",
  "client_secret": "placeholder",
  "refresh_token": "placeholder"
}
```

```sh
export GOOGLE_APPLICATION_CREDENTIALS=/etc/sandbox/adc.json
export GOOGLE_CLOUD_PROJECT=my-project
```

The library first exchanges the "refresh token" at
`POST https://oauth2.googleapis.com/token`. ets-iron answers that request itself
with the gcloud provider's placeholder as the access token; the library then
calls the API with `Authorization: Bearer __secret_gcloud_token`, which is
swapped like any other request. A real refresh token in the sandbox would never
reach Google either: the exchange is always answered by the stub.

The sandbox gets whatever the host's token can do: the scopes and identity of
`gcloud auth print-access-token`. Scopes the library asks for are ignored. To
hand out your Application Default Credentials instead (their scopes, their quota
project), use `command = ["gcloud", "auth", "application-default",
"print-access-token"]`.

### Trusting iron-proxy's CA

Install the CA in the sandbox's system store, and point the runtimes that keep
their own list at it:

```sh
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt          # OpenSSL-based tools
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt     # Python requests (google-auth uses it)
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/iron-proxy-ca.pem      # Node.js
export CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE=/etc/ssl/certs/ca-certificates.crt   # gcloud
export GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=/etc/ssl/certs/ca-certificates.crt     # gRPC-based Google clients
```

## Stubbed token endpoints

A provider's `stubs` name endpoints the service answers
itself, with a `200` and
`{"access_token":"<placeholder>","expires_in":3600,"token_type":"Bearer"}`.
`host` is a host pattern as above; `path` is matched like iron-proxy's rule
paths: exact (`/token`), a glob, or a prefix ending in `/*`. Stubs are checked
before anything else, because the token endpoint usually also matches the
provider's hosts. A profile's `only` does not apply to them, as they hand out
nothing but the placeholder; a caller that cannot use the provider at all gets a
403.

The gRPC transform contract has no "stub" action: a transform answers a request
itself by returning `TRANSFORM_ACTION_REJECT` with a response. iron-proxy sends
that response, status code included, to the client, and its audit log records the
request as rejected with status 200, with `outcome=stubbed` among the annotations.

Like iron-proxy's `gcp_auth`, a stub leaves alone JWT-bearer requests for an
**ID token** (a `target_audience` claim), which need a real ID token. Telling
them apart needs the request body, which iron-proxy sends only with
`send_request_body: true`; without it every request to the endpoint is stubbed.
With the sandbox set up as above there are no such requests: they come from
service account key files.

## What the service does to a request

| Request | Result | `outcome` |
| --- | --- | --- |
| to the stub endpoint of a provider the caller can use | answered with the provider's placeholder, never forwarded | `stubbed` |
| placeholder in one of the provider's `headers`, and for `Authorization` in one of its `schemes` | placeholder replaced with the real token | `injected` |
| no credential in the headers that are checked | forwarded untouched | `passthrough` |
| host that no provider claims | forwarded untouched, placeholder and all | `passthrough` |
| any other credential: a real token, the placeholder of a provider for other hosts, the placeholder in a scheme not in `schemes` | rejected with 403 | `rejected:foreign-credential` |
| placeholder of a provider that the caller's profile does not grant, or not for this request | rejected with 403 | `rejected:not-granted` |
| the same, when Tailscale does not say which machine is calling | rejected with 503 | `rejected:caller-unknown` |
| placeholder on a request that did not reach iron-proxy over TLS (plain HTTP) | rejected with 403 | `rejected:plaintext` |
| placeholder present but no usable token | rejected with 503 | `rejected:token-unavailable` |

The headers checked are `Authorization` and those in `headers`, of every provider
that claims the host, whether or not the caller can use it. So a real credential in
`Authorization` is also refused on the hosts of a provider that uses `x-api-key`.

The 403 and 503 bodies are JSON with the message both where GitHub clients look
(`message`) and where Google clients look (`error.message`). Rejecting other
credentials makes the proxy the only way to authenticate to those hosts; turn it
off per provider with `allow_foreign_credentials: true`.

## Token refresh

Each provider's source is read when the service starts and then every
`refresh_interval`, in the background, never on a request with a usable token.
Providers are independent: one that fails does not hold up the others.

- **A failed run** keeps the last good token for up to `max_token_age` since it
  was last confirmed. The failure is logged once (repeats are logged at debug).
- **A 401** from upstream for a request that carried the cached token triggers an
  early run.
- **No usable token** (logged out at startup, or expired): a request with the
  placeholder triggers a run and waits for it (up to 20s), unless one ran in the
  last 15s, in which case it gets a 503 and the run follows within 15s. So
  after `gh auth login` or `gcloud auth login` on the host, the next request
  works; nothing needs restarting.
- Early runs are at least 15s apart.

`gh auth token` refreshes an expiring login before printing it. `gcloud auth
print-access-token` refreshes the stored token when it has less than five
minutes left (`_CREDENTIALS_EXPIRY_WINDOW = '300s'` in gcloud 596.0.1), so keep
the gcloud provider's `refresh_interval` under 5m; the default 2m means the
cached token always has a few minutes left. gcloud takes a second or more to
start, which is why it runs on a timer and not per request. Its output carries no
expiry; the 401-triggered refresh covers a token that dies early, and
`gcloud config config-helper` (above) does give one.

## Commands

| Command | |
| --- | --- |
| `ets-iron serve [--config path] [--log-level level]` | run the service in the foreground |
| `ets-iron config check [--config path]` | validate the config file and show what each profile can use |
| `ets-iron config schema` | print the schema of the config file |
| `ets-iron status [--config path] [--provider name] [--profile name]` | check the running service; exits 0 only when it runs with the config file as it is now, every provider checked swaps its placeholder and every stub answers with it |
| `ets-iron service install [--config path] [--exe path]` | write the systemd user unit / launchd agent and (re)start it |
| `ets-iron service print [--config path] [--exe path]` | show that definition without installing it |
| `ets-iron service uninstall` | stop the service and remove its definition |
| `ets-iron version` | |

`status` sends the service, for each provider, the request iron-proxy would
(the placeholder in the provider's first scheme, to its first exact host or the
apex of its first wildcard) and a token request to each stub with a literal path.
With profiles, it does so as a caller of the first profile that grants the provider,
or of the one given with `--profile`, with a method and path the profile allows.
It never prints a token. For a provider without a token it shows the command's
error and what to fix on the host. `status` also takes `--listen`, and
`--tls-ca`, `--tls-cert`, `--tls-key` for a TCP listener.

### Running as a service

`service install` checks the config, then writes a systemd user unit
(`~/.config/systemd/user/ets-iron.service`) or a launchd agent
(`~/Library/LaunchAgents/io.github.disintegrator.ets-iron.plist`) that runs
`<this executable> serve --config <absolute config path>`.

Service managers start programs with a minimal `PATH`, so the definition records
the `PATH` of the shell you install from (its absolute entries, plus the
standard system directories). Provider commands given by name are then found as
they are in that shell, and so is what they need in turn (`gcloud` is a script
that needs `python3`). It warns about any command it cannot find; the service
starts anyway and picks the command up once it exists. If a command lives
somewhere your shell's `PATH` does not cover, add the directory to the config's
`path`, or give `command[0]` as an absolute path.

The definition names the executable it was installed with. With mise that is
one installed version: run `ets-iron service install` again after upgrading, or
pass `--exe` with a path that follows upgrades.

Logs: `journalctl --user -u ets-iron -f` on Linux, `~/Library/Logs/ets-iron.log`
on macOS.

### Listening on TCP

Anyone who can call the service can obtain the tokens, so prefer the Unix
socket. TCP is for setups where a socket cannot be shared, such as iron-proxy in
Docker Desktop on macOS. Loopback TCP without mTLS works but logs a warning; any
other address requires `tls_cert`, `tls_key` and `client_ca`, with iron-proxy
presenting a client certificate:

```yaml
target: "host.docker.internal:7443"
tls: { enabled: true, ca_cert: /certs/ca.crt, cert: /certs/iron.crt, key: /certs/iron.key }
```

## Upgrading from TOML

Versions before the switch to CUE read `config.toml`. That file is no longer read;
write a `config.cue` next to it, and point `--config` at it where a service
definition names the old one. The settings are the same, in these places:

| TOML | CUE |
| --- | --- |
| `key = value` | `key: value` |
| `[[provider]]` with `name = "github"` | `providers: github: {…}` |
| `command`, `unset_env` | `source: command`, `source: unset_env` |
| `env` | `source: set_env` |
| `command_timeout` | `source: timeout` |
| `[[provider.stub]]` | `stubs: [{host: …, path: …}]` |

## What has and has not been verified

Verified by tests, and, for the version before profiles and the CUE config, end to
end with iron-proxy 0.64.0 and 0.65.0 (installed with mise) in front of the service,
using fake `gh` and
`gcloud` commands, and a stand-in upstream that records what it receives. Real
clients, through iron-proxy:

- `curl`, the `gh` CLI with `GH_TOKEN` set to the placeholder, and `git` with a
  credential helper that hands out the placeholder (`token`, `Bearer` and
  `Basic` swaps);
- Google's Go `authorized_user` ADC code (`golang.org/x/oauth2/google`), which
  accepts the stubbed token response and sends the placeholder on, where it is
  swapped.

Also checked:

- The stub's REJECT reaches the client as a 200, and iron-proxy's audit log
  records it as `action=reject`, `status_code=200`, `outcome=stubbed`.
- With `send_request_body: true`, an ID-token request is forwarded to the real
  token endpoint.
- The following are refused, and nothing reaches the upstream:
  - foreign credentials (403);
  - a placeholder over plain HTTP (403 from the service on 0.64.0; skipped by
    `ports` on 0.65.0);
  - a logged-out provider (503), which recovers once it is logged in, without a
    restart;
  - every request while the service is down.
- A 401 from upstream triggers a refresh.
- No token appears in either program's logs.

Verified with the CUE config and profiles, on macOS as a launchd agent, with
iron-proxy 0.65.0 as an explicit proxy and Linux VMs on a tailnet:

- the real `gh` as the provider command; the `gh` CLI, and `git` cloning a private
  repository and doing a dry run of a push, from a VM;
- callers recognised by address and by Tailscale tag, and limits on methods and paths;
- reloading an edit, and keeping the previous config after a broken one.

Not verified yet, other than by tests: real `gcloud` as the provider command, `file`,
`env` and `json` sources, headers other than `Authorization`, several accounts behind
one placeholder, the other Google SDKs (Python, Node, Java), gRPC-based Google clients
through iron-proxy, iron-proxy's DNS-interception mode, and the agent as written by
`ets-iron service install`.

## Verifying a release

Release binaries carry a GitHub build provenance attestation:

```sh
gh attestation verify "$(mise which ets-iron)" --repo disintegrator/ets-iron
```

## Development

```sh
mise install        # Go, buf, zizmor and communique at the pinned versions
go test -race ./...
go build -o ets-iron . && ./ets-iron serve --config ./config.cue
go generate ./...   # regenerate gen/ from proto/
```

`proto/transform/v1/transform.proto` is an unmodified copy from iron-proxy at
commit `5ac773f`. Re-copy it when iron-proxy changes the transform contract.

CI and the release process are described in [docs/releasing.md](docs/releasing.md).

## License

[MIT](LICENSE)
