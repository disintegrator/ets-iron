// The shape of the config file. It says which fields exist and what type they
// have; allowed values, references and conflicts are checked in Go, where the
// messages can be short.

#Config: {
	listen?:      string
	socket_mode?: string
	log_level?:   string
	path?: [...string]
	tls_cert?:  string
	tls_key?:   string
	client_ca?: string

	providers?: [string]: #Provider
	profiles?: [string]: [string]: #Grant
	callers?: [string]: #Caller
	default_profile?: string
}

#Provider: {
	placeholder!: string
	hosts!: [...string]
	source!: #Source
	headers?: [...string]
	schemes?: [...string]
	refresh_interval?:          string
	max_token_age?:             string
	allow_foreign_credentials?: bool
	stubs?: [...{host!: string, path!: string}]
}

// Exactly one of command, file and env.
#Source: {
	file?: string
	env?:  string
	command?: [...string]
	unset_env?: [...string]
	set_env?: [string]: string
	timeout?: string

	json?: {token!: string, expiry?: string}
}

#Grant: only?: [...{
	methods?: [...string]
	paths?: [...string]
}]

#Caller: {
	addresses!: [...string]
	profile!: string
}
