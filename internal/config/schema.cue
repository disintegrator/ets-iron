// The schema of ets-iron's config file, config.cue.
//
// ets-iron sits behind iron-proxy and swaps placeholder credentials in requests
// for real tokens. The file says where tokens come from (providers), what may be
// done with them (profiles), and which machine may do it (callers).
//
// The file is a single CUE document with the fields of #Config at its top level.
// It needs no package clause, and can import only CUE's own packages.
//
// The rules marked CHECKED are enforced by `ets-iron config check`, not by the
// types here, so `cue vet` or an editor does not report them. Run the check on
// every edit; it also prints the access that results:
//
//	ets-iron config check --config <file>
//
// A running service picks up a valid edit within seconds, so check a draft in
// another file before replacing the one in use.
//
// Example:
//
//	providers: github: {
//		placeholder: "__secret_github_token"
//		hosts: ["api.github.com", "github.com"]
//		schemes: ["bearer", "token", "basic"]
//		source: {
//			command: ["gh", "auth", "token"]
//			unset_env: ["GH_TOKEN", "GITHUB_TOKEN"]
//		}
//	}
//	profiles: reader: github: only: [
//		{methods: ["GET", "HEAD"], paths: ["/repos/acme/*"]},
//	]
//	callers: build_vms: {tailscale: tags: ["tag:build"], profile: "reader"}

#Config: {
	// By name. At least one. CHECKED: names use letters, digits, "_", "-" and ".";
	// snake_case needs no quotes in CUE.
	providers?: [string]: #Provider

	// By name, then by provider name: which providers a profile can use. Without
	// any profile every machine can use every provider. With profiles, whatever is
	// not granted is denied.
	//
	// CHECKED: a provider named here exists. Two providers in one profile do not
	// share a placeholder on overlapping hosts, or a stub; limits do not help. Give
	// them different placeholders, or put them in different profiles. (Without
	// profiles this applies to all providers together.)
	//
	// Profiles can be built from others with &. That can add providers and limits
	// but never remove or loosen a limit. Lists do not append: they have to be
	// equal, or merge entry by entry.
	profiles?: [string]: [string]: #Grant

	// By name: the machines, each with one profile. CHECKED: needs profiles.
	callers?: [string]: #Caller

	// The profile of machines that are not in callers. Without it they get no
	// token. CHECKED: it exists.
	default_profile?: string

	// Directories searched for commands before PATH. Absolute, or from "~/".
	path?: [...string]

	// "debug", "info" (default), "warn" or "error". CHECKED.
	log_level?: string

	// Where iron-proxy connects: "unix:///path" or "host:port". Default: a socket
	// only this user can open. Changes to this and the fields below need a restart.
	listen?: string
	// Octal, default "0600". CHECKED: no access for other users.
	socket_mode?: string
	// Files, for a "host:port" listener.
	tls_cert?:  string
	tls_key?:   string
	client_ca?: string
}

// One account: its token, the placeholder for it, and where it may be sent.
#Provider: {
	// What the sandbox sends instead of the token. Not a secret. CHECKED:
	// printable ASCII without spaces or ":".
	placeholder!: string

	// The only hosts the token can be sent to: "api.github.com", or "*.example.com"
	// for a domain and all its subdomains. CHECKED: no ports, no broader wildcards,
	// not empty. iron-proxy must route these hosts to ets-iron too.
	hosts!: [...string]

	source!: #Source

	// Headers to look for the placeholder in. Default ["Authorization"]. In any
	// other header the placeholder must be the whole value. A credential that is
	// not a placeholder is refused in these and always in Authorization.
	headers?: [...string]

	// How Authorization may carry it: "bearer" (default), "token" (gh), "basic"
	// (git). CHECKED: only with Authorization among the headers.
	schemes?: [...string]

	// Durations such as "90s", "2m" or "8h". CHECKED: at least "1s", and
	// max_token_age is longer than refresh_interval.
	//
	// How often the source is read. Default "2m".
	refresh_interval?: string
	// How long the last good token is used while the source fails. Default "8h".
	max_token_age?: string

	// Forward requests with a real credential instead of refusing them. Default
	// false. It weakens the protection.
	allow_foreign_credentials?: bool

	// Token endpoints answered with the placeholder instead of being forwarded, as
	// Google's SDKs need: {host: "oauth2.googleapis.com", path: "/token"}.
	stubs?: [...{host!: string, path!: string}]
}

// Where a token comes from: exactly one of command, file and env. Never write a
// token itself in this file.
#Source: {
	matchN(1, [{command!: _, ...}, {file!: _, ...}, {env!: _, ...}])

	// A file with the token. Absolute, or from "~/".
	file?: string

	// An environment variable of the ets-iron process, not of your shell.
	env?: string

	// A program and its arguments that print the token. Not run in a shell.
	command?: [...string]
	// Only with command: variables to hide from it, so that it reads its stored
	// login; variables to set; and when to give up (default "30s").
	unset_env?: [...string]
	set_env?: [string]: string
	timeout?: string

	// Only with command or file, when they give JSON: dotted paths such as
	// "credential.access_token". The expiry there is an RFC 3339 time with a zone, or
	// a Unix time in seconds.
	json?: {token!: string, expiry?: string}
}

// {} allows every request to the provider's hosts. With only, a request must match
// one of the entries: both its methods and its paths, where given.
//
// CHECKED: only is not empty, and each entry has methods, paths or both.
#Grant: only?: [...{
	// CHECKED: GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS, in upper case.
	methods?: [...string]

	// Patterns for the path, without the query. "*" matches within one segment; as
	// the whole last segment, everything below and the parent. "/repos/acme/*"
	// matches "/repos/acme/web/pulls/1"; "/repos/acme/*/pulls" only
	// "/repos/acme/web/pulls". CHECKED: starts with "/", no "**" or "?".
	//
	// GraphQL is always POST /graphql, so paths cannot tell reads from writes there.
	// git fetches with GET .../info/refs and POST .../git-upload-pack, and pushes
	// with POST .../git-receive-pack.
	paths?: [...string]
}]

// Machines that share a profile, recognised by exactly one of tailscale and
// addresses. To recognise some by tag and some by address, write two callers with
// the same profile.
#Caller: {
	matchN(1, [{tailscale!: _, ...}, {addresses!: _, ...}])

	// Machines in this host's tailnet with any of these tags, such as "tag:sandbox".
	// New machines need no change here. CHECKED: not empty, and no tag belongs to two
	// callers. A machine whose tags match callers with different profiles is refused.
	tailscale?: {tags!: [...string]}

	// Machines with any of these addresses: "100.64.0.11" or "100.64.0.0/24". An
	// address comes before a tag, which allows for exceptions. CHECKED: not empty, and
	// no address belongs to two callers.
	addresses?: [...string]

	// CHECKED: it exists.
	profile!: string
}
