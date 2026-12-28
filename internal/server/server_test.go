package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	transformv1 "github.com/disintegrator/ets-iron/gen/transform/v1"
	"github.com/disintegrator/ets-iron/internal/access"
	"github.com/disintegrator/ets-iron/internal/hostmatch"
	"github.com/disintegrator/ets-iron/internal/rewrite"
)

const (
	ghPlaceholder = "__secret_github_token"
	ghToken       = "gho_realrealreal"
	gcPlaceholder = "__secret_gcloud_token"
	gcToken       = "ya29.realrealreal"
)

type fakeTokens struct {
	mu       sync.Mutex
	token    string
	err      error
	rejected []string
	calls    int
}

func (f *fakeTokens) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.token, f.err
}

func (f *fakeTokens) tokenCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeTokens) Cached() (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.token, f.token != ""
}

func (f *fakeTokens) ReportRejected(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rejected = append(f.rejected, token)
}

func (f *fakeTokens) reported() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.rejected...)
}

func patterns(t *testing.T, hosts ...string) []hostmatch.Pattern {
	t.Helper()
	out := make([]hostmatch.Pattern, len(hosts))
	for i, h := range hosts {
		p, err := hostmatch.Parse(h)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = p
	}
	return out
}

func rewriter(t *testing.T, placeholder string, schemes ...rewrite.Scheme) *rewrite.Rewriter {
	t.Helper()
	rw, err := rewrite.New(placeholder, []string{rewrite.Authorization}, schemes, false)
	if err != nil {
		t.Fatal(err)
	}
	return rw
}

// start serves the two providers of the contract example: github with
// exact hosts and every scheme, gcloud with a wildcard, bearer only and a
// stubbed token endpoint.
func start(t *testing.T, gh, gc TokenSource) transformv1.TransformServiceClient {
	t.Helper()
	providers := []*Provider{
		{
			Name:     "github",
			Hosts:    patterns(t, "api.github.com", "github.com", "uploads.github.com"),
			Rewriter: rewriter(t, ghPlaceholder, rewrite.Bearer, rewrite.Token, rewrite.Basic),
			Tokens:   gh,
			FixHint:  "Run `gh auth login`.",
		},
		{
			Name:     "gcloud",
			Hosts:    patterns(t, "*.googleapis.com"),
			Stubs:    []Stub{{Host: patterns(t, "oauth2.googleapis.com")[0], Path: "/token"}},
			Rewriter: rewriter(t, gcPlaceholder, rewrite.Bearer),
			Tokens:   gc,
			FixHint:  "Run `gcloud auth login`.",
		},
	}
	return serve(t, &Policy{Providers: providers, Access: &access.Policy{}})
}

func serve(t *testing.T, policy *Policy) transformv1.TransformServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(srv, New(policy, 3600, slog.New(slog.NewTextHandler(io.Discard, nil))))
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return transformv1.NewTransformServiceClient(conn)
}

func healthy(t *testing.T) transformv1.TransformServiceClient {
	return start(t, &fakeTokens{token: ghToken}, &fakeTokens{token: gcToken})
}

func headers(kv ...string) map[string]*transformv1.HeaderValues {
	out := map[string]*transformv1.HeaderValues{}
	for i := 0; i < len(kv); i += 2 {
		if out[kv[i]] == nil {
			out[kv[i]] = &transformv1.HeaderValues{}
		}
		out[kv[i]].Values = append(out[kv[i]].Values, kv[i+1])
	}
	return out
}

// request builds what iron-proxy sends for a request it intercepted over TLS:
// the context carries the TLS server name, which iron-proxy has checked
// against the Host header.
func request(method, url, host string, h map[string]*transformv1.HeaderValues) *transformv1.TransformRequestRequest {
	return &transformv1.TransformRequestRequest{
		Context: &transformv1.TransformContext{Sni: host},
		Request: &transformv1.HttpRequest{Method: method, Url: url, Host: host, Headers: h},
	}
}

func get(host string, h map[string]*transformv1.HeaderValues) *transformv1.TransformRequestRequest {
	return request("GET", "https://"+host+"/user", host, h)
}

func call(t *testing.T, client transformv1.TransformServiceClient, req *transformv1.TransformRequestRequest) *transformv1.TransformRequestResponse {
	t.Helper()
	resp, err := client.TransformRequest(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func authOf(resp *transformv1.TransformRequestResponse, key string) []string {
	return resp.GetModifiedRequest().GetHeaders()[key].GetValues()
}

func TestTransformRequestInjects(t *testing.T) {
	client := healthy(t)

	resp := call(t, client, get("api.github.com", headers(
		"Authorization", "token "+ghPlaceholder,
		"Accept", "application/json",
		"Accept", "text/plain",
		"User-Agent", "gh",
	)))
	if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE {
		t.Fatalf("action = %v", resp.GetAction())
	}
	if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeInjected || a[AnnotationProvider] != "github" {
		t.Errorf("annotations = %v", a)
	}

	mod := resp.GetModifiedRequest()
	if mod == nil {
		t.Fatal("no modified request")
	}
	// Only headers may be set, so iron-proxy keeps method, URL, host and body.
	if mod.GetMethod() != "" || mod.GetUrl() != "" || mod.GetHost() != "" || mod.Body != nil {
		t.Errorf("modified request sets more than headers: %v", mod)
	}
	h := mod.GetHeaders()
	if len(h) != 3 {
		t.Fatalf("got %d headers, want all 3: %v", len(h), h)
	}
	if got := h["Authorization"].GetValues(); len(got) != 1 || got[0] != "token "+ghToken {
		t.Errorf("Authorization = %v", got)
	}
	if got := h["Accept"].GetValues(); len(got) != 2 || got[0] != "application/json" || got[1] != "text/plain" {
		t.Errorf("Accept = %v", got)
	}
}

func TestTransformRequestInjectsGitBasicAuth(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	resp := call(t, healthy(t), get("github.com:443", headers("authorization", "Basic "+enc("x-access-token:"+ghPlaceholder))))
	if got := authOf(resp, "authorization"); len(got) != 1 || got[0] != "Basic "+enc("x-access-token:"+ghToken) {
		t.Errorf("authorization = %v", got)
	}
}

func TestProviderSelectedByHost(t *testing.T) {
	client := healthy(t)
	tests := []struct {
		host, auth, provider, want string
	}{
		{"api.github.com", "Bearer " + ghPlaceholder, "github", "Bearer " + ghToken},
		{"uploads.github.com", "Bearer " + ghPlaceholder, "github", "Bearer " + ghToken},
		{"storage.googleapis.com", "Bearer " + gcPlaceholder, "gcloud", "Bearer " + gcToken},
		{"bigquery.googleapis.com:443", "Bearer " + gcPlaceholder, "gcloud", "Bearer " + gcToken},
		{"a.b.c.googleapis.com", "Bearer " + gcPlaceholder, "gcloud", "Bearer " + gcToken},
		{"GOOGLEAPIS.COM", "Bearer " + gcPlaceholder, "gcloud", "Bearer " + gcToken}, // the apex, as in iron-proxy
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			resp := call(t, client, get(tt.host, headers("Authorization", tt.auth)))
			if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeInjected || a[AnnotationProvider] != tt.provider {
				t.Fatalf("annotations = %v", a)
			}
			if got := authOf(resp, "Authorization"); len(got) != 1 || got[0] != tt.want {
				t.Errorf("Authorization = %v, want %s", got, tt.want)
			}
		})
	}
}

// One provider's placeholder sent to another provider's host is a foreign
// credential there: it is never swapped for the wrong token.
func TestPlaceholderOfAnotherProviderIsForeign(t *testing.T) {
	client := healthy(t)
	for _, tt := range []struct{ host, auth string }{
		{"storage.googleapis.com", "Bearer " + ghPlaceholder},
		{"api.github.com", "Bearer " + gcPlaceholder},
	} {
		resp := call(t, client, get(tt.host, headers("Authorization", tt.auth)))
		if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT || resp.GetResponse().GetStatusCode() != 403 {
			t.Errorf("%s with %s: %v", tt.host, tt.auth, resp)
		}
		if strings.Contains(resp.String(), ghToken) || strings.Contains(resp.String(), gcToken) {
			t.Errorf("response leaks a token: %v", resp)
		}
	}
}

func TestTransformRequestPassthrough(t *testing.T) {
	// A failing token source must not affect requests without the placeholder.
	client := start(t, &fakeTokens{err: errors.New("unhealthy")}, &fakeTokens{err: errors.New("unhealthy")})

	for name, tt := range map[string]struct {
		req      *transformv1.TransformRequestRequest
		provider string
	}{
		"no auth":                      {get("api.github.com", headers("Accept", "*/*")), "github"},
		"no headers":                   {get("storage.googleapis.com", nil), "gcloud"},
		"other host with placeholder":  {get("example.com", headers("Authorization", "token "+ghPlaceholder)), ""},
		"lookalike host":               {get("api.github.com.evil.example", headers("Authorization", "token "+ghPlaceholder)), ""},
		"googleapis lookalike":         {get("notgoogleapis.com", headers("Authorization", "Bearer "+gcPlaceholder)), ""},
		"non-ASCII host":               {get("api.g\u0130thub.com", headers("Authorization", "token "+ghPlaceholder)), ""},
		"empty":                        {&transformv1.TransformRequestRequest{}, ""},
		"foreign credential elsewhere": {get("example.com", headers("Authorization", "token ghp_abc")), ""},
	} {
		t.Run(name, func(t *testing.T) {
			resp := call(t, client, tt.req)
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE {
				t.Errorf("action = %v", resp.GetAction())
			}
			if resp.GetModifiedRequest() != nil || resp.GetResponse() != nil {
				t.Errorf("unexpected modification: %v", resp)
			}
			if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomePassthrough || a[AnnotationProvider] != tt.provider {
				t.Errorf("annotations = %v", a)
			}
		})
	}
}

func TestTransformRequestRejectsForeignCredential(t *testing.T) {
	client := healthy(t)
	for _, tt := range []struct{ host, auth, provider string }{
		{"api.github.com", "token ghp_smuggled", "github"},
		{"storage.googleapis.com", "Bearer ya29.smuggled", "gcloud"},
		// gcloud accepts bearer only, so its placeholder in basic is foreign.
		{"storage.googleapis.com", "Basic " + base64.StdEncoding.EncodeToString([]byte("x:"+gcPlaceholder)), "gcloud"},
	} {
		resp := call(t, client, get(tt.host, headers("Authorization", tt.auth)))
		if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT {
			t.Fatalf("%s: action = %v", tt.host, resp.GetAction())
		}
		if resp.GetResponse().GetStatusCode() != 403 {
			t.Errorf("status = %d", resp.GetResponse().GetStatusCode())
		}
		if resp.GetModifiedRequest() != nil {
			t.Error("rejected request must not carry a modified request")
		}
		if a := resp.GetAnnotations(); a[AnnotationOutcome] != "rejected:foreign-credential" || a[AnnotationProvider] != tt.provider {
			t.Errorf("annotations = %v", a)
		}
		body := string(resp.GetResponse().GetBody())
		if strings.Contains(resp.String(), "smuggled") || strings.Contains(resp.String(), ghToken) || strings.Contains(resp.String(), gcToken) {
			t.Errorf("response leaks a credential: %v", resp)
		}
		var parsed struct {
			Message string `json:"message"`
			Error   struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
				Status  string `json:"status"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil || parsed.Message == "" || parsed.Error.Code != 403 ||
			parsed.Error.Message != parsed.Message || parsed.Error.Status != "PERMISSION_DENIED" {
			t.Errorf("body = %s (%v)", body, err)
		}
	}
}

func TestTransformRequestUnavailable(t *testing.T) {
	// gcloud is logged out; github keeps working.
	client := start(t, &fakeTokens{token: ghToken},
		&fakeTokens{err: errors.New("no token fetched yet; last fetch failed: gcloud: You do not currently have an active account selected. ya29.leaked")})

	resp := call(t, client, get("storage.googleapis.com", headers("Authorization", "Bearer "+gcPlaceholder)))
	if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT || resp.GetResponse().GetStatusCode() != 503 {
		t.Fatalf("response = %v", resp)
	}
	a := resp.GetAnnotations()
	if a[AnnotationOutcome] != "rejected:token-unavailable" || a[AnnotationProvider] != "gcloud" {
		t.Errorf("annotations = %v", a)
	}
	if !strings.Contains(a[AnnotationError], "active account") || strings.Contains(a[AnnotationError], "ya29.leaked") {
		t.Errorf("error annotation = %q", a[AnnotationError])
	}
	body := string(resp.GetResponse().GetBody())
	if !strings.Contains(body, `\"gcloud\"`) || !strings.Contains(body, "gcloud auth login") || strings.Contains(body, "active account") {
		t.Errorf("body = %s; it names the provider and the fix, not the host's error", body)
	}

	resp = call(t, client, get("api.github.com", headers("Authorization", "Bearer "+ghPlaceholder)))
	if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeInjected {
		t.Errorf("github with gcloud logged out: %v", a)
	}
}

func TestTransformRequestRefusesPlaintext(t *testing.T) {
	gh := &fakeTokens{token: ghToken}
	client := start(t, gh, &fakeTokens{token: gcToken})

	plain := func(sni string) *transformv1.TransformRequestRequest {
		r := get("api.github.com", headers("Authorization", "token "+ghPlaceholder))
		r.Request.Url = "http://api.github.com/user"
		r.Context = &transformv1.TransformContext{Sni: sni}
		return r
	}
	noContext := plain("")
	noContext.Context = nil
	for name, req := range map[string]*transformv1.TransformRequestRequest{
		"no context":             noContext,
		"empty server name":      plain(""),
		"server name of another": plain("example.com"),
		"server name of a peer":  plain("github.com"),
	} {
		t.Run(name, func(t *testing.T) {
			resp := call(t, client, req)
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT || resp.GetResponse().GetStatusCode() != 403 {
				t.Fatalf("response = %v", resp)
			}
			if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeRejected+ReasonPlaintext || a[AnnotationProvider] != "github" {
				t.Errorf("annotations = %v", a)
			}
			if resp.GetModifiedRequest() != nil || strings.Contains(resp.String(), ghToken) {
				t.Errorf("response carries the token: %v", resp)
			}
			if body := string(resp.GetResponse().GetBody()); !strings.Contains(body, "plain HTTP") || !strings.Contains(body, "https://") {
				t.Errorf("body = %s", body)
			}
		})
	}
	if n := gh.tokenCalls(); n != 0 {
		t.Errorf("token fetched %d times for plain-HTTP requests; it must not be touched", n)
	}

	// The server name is compared like a host: case, port and a trailing dot
	// do not matter.
	resp := call(t, client, plain("API.GitHub.com."))
	if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeInjected {
		t.Errorf("TLS request with an equivalent server name: %v", a)
	}

	// Only the placeholder is refused: other requests are judged as usual.
	for name, tt := range map[string]struct {
		auth, outcome string
	}{
		"no credential":      {"", OutcomePassthrough},
		"foreign credential": {"token ghp_smuggled", OutcomeRejected + ReasonForeignCredential},
	} {
		r := plain("")
		r.Request.Headers = nil
		if tt.auth != "" {
			r.Request.Headers = headers("Authorization", tt.auth)
		}
		if a := call(t, client, r).GetAnnotations(); a[AnnotationOutcome] != tt.outcome {
			t.Errorf("%s over plain HTTP: %v", name, a)
		}
	}

	// A stub hands out only the placeholder, so it answers plain HTTP too.
	stub := tokenRequest("oauth2.googleapis.com", "/token", "", nil)
	stub.Context = nil
	if a := call(t, client, stub).GetAnnotations(); a[AnnotationOutcome] != OutcomeStubbed {
		t.Errorf("stub over plain HTTP: %v", a)
	}
}

func tokenRequest(host, path, body string, h map[string]*transformv1.HeaderValues) *transformv1.TransformRequestRequest {
	r := request("POST", "https://"+host+path, host, h)
	r.Request.Body = []byte(body)
	return r
}

func TestStub(t *testing.T) {
	// The stub works whatever the state of the provider's token.
	client := start(t, &fakeTokens{token: ghToken}, &fakeTokens{err: errors.New("logged out")})

	for name, req := range map[string]*transformv1.TransformRequestRequest{
		"refresh token grant": tokenRequest("oauth2.googleapis.com", "/token", "grant_type=refresh_token&refresh_token=1%2F%2Fsandbox&client_id=x", nil),
		"no body sent":        tokenRequest("oauth2.googleapis.com", "/token", "", nil),
		"host with port":      tokenRequest("OAuth2.GoogleAPIs.com:443", "/token", "", nil),
		"path-only URL":       {Request: &transformv1.HttpRequest{Method: "POST", Url: "/token", Host: "oauth2.googleapis.com"}},
		"query string":        tokenRequest("oauth2.googleapis.com", "/token?alt=json", "", nil),
		// The stub runs before the swap, even when the request also carries
		// the placeholder, or a foreign credential.
		"with the placeholder": tokenRequest("oauth2.googleapis.com", "/token", "", headers("Authorization", "Bearer "+gcPlaceholder)),
		"with a foreign token": tokenRequest("oauth2.googleapis.com", "/token", "", headers("Authorization", "Bearer ya29.real")),
		"service account grant without target_audience": tokenRequest("oauth2.googleapis.com", "/token",
			"grant_type="+jwtBearerGrant+"&assertion="+jwt(`{"scope":"https://www.googleapis.com/auth/cloud-platform"}`), nil),
	} {
		t.Run(name, func(t *testing.T) {
			resp := call(t, client, req)
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT {
				t.Fatalf("action = %v; a stub answers with REJECT and its own response", resp.GetAction())
			}
			r := resp.GetResponse()
			if r.GetStatusCode() != 200 {
				t.Errorf("status = %d", r.GetStatusCode())
			}
			if ct := r.GetHeaders()["Content-Type"].GetValues(); len(ct) != 1 || !strings.HasPrefix(ct[0], "application/json") {
				t.Errorf("Content-Type = %v", ct)
			}
			want := `{"access_token":"` + gcPlaceholder + `","expires_in":3600,"token_type":"Bearer"}`
			if string(r.GetBody()) != want {
				t.Errorf("body = %s\nwant   %s", r.GetBody(), want)
			}
			if a := resp.GetAnnotations(); a[AnnotationOutcome] != OutcomeStubbed || a[AnnotationProvider] != "gcloud" {
				t.Errorf("annotations = %v", a)
			}
			if resp.GetModifiedRequest() != nil {
				t.Error("a stubbed request must not be forwarded")
			}
		})
	}
}

func TestNotStubbed(t *testing.T) {
	client := healthy(t)
	for name, tt := range map[string]struct {
		req     *transformv1.TransformRequestRequest
		outcome string
	}{
		// Other paths on the token host are handled like any googleapis.com host.
		"other path":     {tokenRequest("oauth2.googleapis.com", "/tokeninfo", "", nil), OutcomePassthrough},
		"sub-path":       {tokenRequest("oauth2.googleapis.com", "/token/x", "", nil), OutcomePassthrough},
		"other host":     {tokenRequest("sts.googleapis.com", "/token", "", nil), OutcomePassthrough},
		"other API host": {tokenRequest("storage.googleapis.com", "/token", "", headers("Authorization", "Bearer "+gcPlaceholder)), OutcomeInjected},
		// An ID token request is left alone, as iron-proxy's gcp_auth does:
		// the client needs a real ID token, not the placeholder.
		"ID token request": {tokenRequest("oauth2.googleapis.com", "/token",
			"grant_type="+strings.ReplaceAll(jwtBearerGrant, ":", "%3A")+"&assertion="+jwt(`{"target_audience":"https://run.app"}`), nil), OutcomePassthrough},
	} {
		t.Run(name, func(t *testing.T) {
			resp := call(t, client, tt.req)
			if a := resp.GetAnnotations(); a[AnnotationOutcome] != tt.outcome {
				t.Errorf("annotations = %v, want outcome %s", a, tt.outcome)
			}
		})
	}
}

func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(claims)) + ".c2ln"
}

func TestIsIDTokenRequest(t *testing.T) {
	for body, want := range map[string]bool{
		"":                         false,
		"grant_type=refresh_token": false,
		"grant_type=" + jwtBearerGrant + "&assertion=" + jwt(`{"target_audience":"aud"}`): true,
		"grant_type=" + jwtBearerGrant + "&assertion=" + jwt(`{"scope":"x"}`):             false,
		"grant_type=" + jwtBearerGrant + "&assertion=not.a.jwt!":                          false,
		"grant_type=" + jwtBearerGrant + "&assertion=onlyonepart":                         false,
		"%zz": false,
	} {
		if got := isIDTokenRequest([]byte(body)); got != want {
			t.Errorf("isIDTokenRequest(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestTransformResponse(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		status   int32
		auth     string
		wantGH   bool
		wantGCld bool
	}{
		{"401 with github's cached token", "api.github.com", 401, "token " + ghToken, true, false},
		{"401 with gcloud's cached token", "storage.googleapis.com", 401, "Bearer " + gcToken, false, true},
		{"401 without credentials", "github.com", 401, "", false, false},
		{"401 with the placeholder", "api.github.com", 401, "token " + ghPlaceholder, false, false},
		{"200", "api.github.com", 200, "token " + ghToken, false, false},
		{"401 from another host", "example.com", 401, "token " + ghToken, false, false},
		{"401 with github's token on a google host", "storage.googleapis.com", 401, "Bearer " + ghToken, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh, gc := &fakeTokens{token: ghToken}, &fakeTokens{token: gcToken}
			client := start(t, gh, gc)

			var h map[string]*transformv1.HeaderValues
			if tt.auth != "" {
				h = headers("Authorization", tt.auth)
			}
			resp, err := client.TransformResponse(context.Background(), &transformv1.TransformResponseRequest{
				Request:  get(tt.host, h).GetRequest(),
				Response: &transformv1.HttpResponse{StatusCode: tt.status},
			})
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE || resp.GetModifiedResponse() != nil {
				t.Errorf("response must pass through untouched: %v", resp)
			}
			if got := len(gh.reported()) == 1; got != tt.wantGH {
				t.Errorf("github reported = %v, want %v", gh.reported(), tt.wantGH)
			}
			if got := len(gc.reported()) == 1; got != tt.wantGCld {
				t.Errorf("gcloud reported = %v, want %v", gc.reported(), tt.wantGCld)
			}
		})
	}
}

// profiles serves two GitHub accounts behind one placeholder, gcloud, and an
// API whose key goes in x-api-key.
func profiles(t *testing.T) transformv1.TransformServiceClient {
	t.Helper()
	key, err := rewrite.New("__secret_key", []string{"x-api-key"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	gh := func(name, token string) *Provider {
		return &Provider{Name: name, Hosts: patterns(t, "api.github.com"), Rewriter: rewriter(t, ghPlaceholder, rewrite.Token), Tokens: &fakeTokens{token: token}}
	}
	return serve(t, &Policy{
		Providers: []*Provider{
			gh("work", "T-work"), gh("personal", "T-personal"),
			{
				Name: "gcloud", Hosts: patterns(t, "*.googleapis.com"), Rewriter: rewriter(t, gcPlaceholder, rewrite.Bearer), Tokens: &fakeTokens{token: gcToken},
				Stubs: []Stub{{Host: patterns(t, "oauth2.googleapis.com")[0], Path: "/token"}},
			},
			{Name: "key", Hosts: patterns(t, "maps.googleapis.com"), Rewriter: key, Tokens: &fakeTokens{token: "T-key"}},
		},
		Access: &access.Policy{
			Profiles: []access.Profile{
				{Name: "work", Grants: []access.Grant{
					{Provider: "work", Only: []access.Limit{{Methods: []string{"GET"}, Paths: []string{"/repos/acme/*"}}}},
					{Provider: "gcloud"}, {Provider: "key"},
				}},
				{Name: "personal", Grants: []access.Grant{{Provider: "personal"}}},
			},
			Callers: []access.Caller{
				{Name: "vm1", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}, Profile: "work"},
				{Name: "vm2", Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}, Profile: "personal"},
			},
		},
	})
}

func TestProfiles(t *testing.T) {
	client := profiles(t)
	const vm1, vm2, stranger = "100.64.0.1:1", "100.64.0.2:1", "100.64.0.3:1"
	gh := headers("Authorization", "token "+ghPlaceholder)
	gc := headers("Authorization", "Bearer "+gcPlaceholder)
	override := headers("Authorization", "token "+ghPlaceholder, "X-Http-Method-Override", "DELETE")
	both := headers("Authorization", "Bearer "+gcPlaceholder, "X-Api-Key", "__secret_key")
	const notGranted = OutcomeRejected + ReasonNotGranted

	for _, tt := range []struct {
		name, remote, method, url string
		headers                   map[string]*transformv1.HeaderValues
		outcome, provider, auth   string
	}{
		{"one placeholder, the work account", vm1, "GET", "https://api.github.com/repos/acme/x", gh, OutcomeInjected, "work", "token T-work"},
		{"one placeholder, the personal account", vm2, "GET", "https://api.github.com/repos/acme/x", gh, OutcomeInjected, "personal", "token T-personal"},
		{"no limits", vm2, "DELETE", "https://api.github.com/repos/me/x", gh, OutcomeInjected, "personal", "token T-personal"},
		{"path outside the grant", vm1, "GET", "https://api.github.com/repos/other/x", gh, notGranted, "work", ""},
		{"method outside the grant", vm1, "DELETE", "https://api.github.com/repos/acme/x", gh, notGranted, "work", ""},
		{"method override", vm1, "GET", "https://api.github.com/repos/acme/x", override, notGranted, "work", ""},
		{"unlisted caller", stranger, "GET", "https://api.github.com/repos/acme/x", gh, notGranted, "work", ""},
		{"no address", "", "GET", "https://api.github.com/repos/acme/x", gh, notGranted, "work", ""},
		{"provider outside the profile", vm2, "GET", "https://storage.googleapis.com/b", gc, notGranted, "gcloud", ""},
		{"limits are about the token only", vm1, "DELETE", "https://api.github.com/repos/other/x", nil, OutcomePassthrough, "work", ""},
		{"unlisted caller without a credential", stranger, "GET", "https://api.github.com/x", nil, OutcomePassthrough, "work", ""},
		{"a real credential from an unlisted caller", stranger, "GET", "https://api.github.com/x", headers("Authorization", "token ghp_real"), "rejected:foreign-credential", "work", ""},
		{"opening a tunnel", vm1, "CONNECT", "//api.github.com:443", nil, OutcomePassthrough, "", ""},
		{"stub", vm1, "POST", "https://oauth2.googleapis.com/token", nil, OutcomeStubbed, "gcloud", ""},
		{"stub outside the profile", vm2, "POST", "https://oauth2.googleapis.com/token", nil, notGranted, "gcloud", ""},
		{"two providers in one request", vm1, "GET", "https://maps.googleapis.com/x", both, OutcomeInjected, "", "Bearer " + gcToken},
		{"a real key beside a placeholder", vm1, "GET", "https://maps.googleapis.com/x", headers("Authorization", "Bearer "+gcPlaceholder, "X-Api-Key", "real"), "rejected:foreign-credential", "key", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := strings.Split(strings.TrimPrefix(strings.TrimPrefix(tt.url, "https:"), "//"), "/")[0]
			req := request(tt.method, tt.url, host, tt.headers)
			req.Request.RemoteAddr = tt.remote
			resp := call(t, client, req)
			a := resp.GetAnnotations()
			if a[AnnotationOutcome] != tt.outcome || (tt.provider != "" && a[AnnotationProvider] != tt.provider) {
				t.Fatalf("annotations = %v", a)
			}
			if got := strings.Join(authOf(resp, "Authorization"), ","); got != tt.auth {
				t.Errorf("Authorization = %q, want %q", got, tt.auth)
			}
			if tt.outcome == notGranted && resp.GetResponse().GetStatusCode() != 403 {
				t.Errorf("status = %d", resp.GetResponse().GetStatusCode())
			}
			if tt.name == "path outside the grant" && !strings.Contains(string(resp.GetResponse().GetBody()), "GET api.github.com/repos/other/x") {
				t.Errorf("body = %s; it says which request was refused", resp.GetResponse().GetBody())
			}
			if tt.remote == vm1 && (a[AnnotationCaller] != "vm1" || a[AnnotationProfile] != "work") {
				t.Errorf("annotations = %v, want the caller and profile", a)
			}
			if tt.name == "two providers in one request" && strings.Join(authOf(resp, "X-Api-Key"), ",") != "T-key" {
				t.Errorf("X-Api-Key = %v", authOf(resp, "X-Api-Key"))
			}
		})
	}
}

func TestProfileMetadata(t *testing.T) {
	client := profiles(t)
	for profile, want := range map[string]string{"personal": OutcomeInjected, "nope": OutcomeRejected + ReasonNotGranted} {
		ctx := metadata.AppendToOutgoingContext(context.Background(), ProfileMetadata, profile)
		resp, err := client.TransformRequest(ctx, get("api.github.com", headers("Authorization", "token "+ghPlaceholder)))
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.GetAnnotations()[AnnotationOutcome]; got != want {
			t.Errorf("%s: %s, want %s", profile, got, want)
		}
	}
}

// With several providers on a host, a 401 refreshes the one whose token the
// request carried.
func TestTransformResponseSeveralProviders(t *testing.T) {
	work, personal := &fakeTokens{token: "T-work"}, &fakeTokens{token: "T-personal"}
	client := serve(t, &Policy{Access: &access.Policy{}, Providers: []*Provider{
		{Name: "work", Hosts: patterns(t, "api.github.com"), Rewriter: rewriter(t, "a", rewrite.Token), Tokens: work},
		{Name: "personal", Hosts: patterns(t, "api.github.com"), Rewriter: rewriter(t, "b", rewrite.Token), Tokens: personal},
	}})
	if _, err := client.TransformResponse(context.Background(), &transformv1.TransformResponseRequest{
		Request:  get("api.github.com", headers("Authorization", "token T-personal")).GetRequest(),
		Response: &transformv1.HttpResponse{StatusCode: 401},
	}); err != nil {
		t.Fatal(err)
	}
	if len(work.reported()) != 0 || len(personal.reported()) != 1 {
		t.Errorf("reported: work %v, personal %v", work.reported(), personal.reported())
	}
}

func TestCallersByTag(t *testing.T) {
	tags := func(a netip.Addr) ([]string, error) {
		switch a.String() {
		case "100.64.0.1":
			return []string{"tag:vm"}, nil
		case "100.64.0.2":
			return []string{"tag:vm", "tag:ci"}, nil
		case "100.64.0.3":
			return nil, errors.New("tailscale is not connected")
		}
		return nil, nil
	}
	client := serve(t, &Policy{
		Providers: []*Provider{{Name: "github", Hosts: patterns(t, "api.github.com"), Rewriter: rewriter(t, ghPlaceholder, rewrite.Token), Tokens: &fakeTokens{token: ghToken}}},
		Tags:      tags,
		Access: &access.Policy{
			Profiles: []access.Profile{{Name: "work", Grants: []access.Grant{{Provider: "github"}}}, {Name: "none"}},
			Callers:  []access.Caller{{Name: "vms", Tags: []string{"tag:vm"}, Profile: "work"}, {Name: "ci", Tags: []string{"tag:ci"}, Profile: "none"}},
		},
	})
	for _, tt := range []struct {
		remote, auth, outcome string
		status                int32
	}{
		{"100.64.0.1:1", "token " + ghPlaceholder, OutcomeInjected, 0},
		{"100.64.0.2:1", "token " + ghPlaceholder, OutcomeRejected + ReasonNotGranted, 403},
		{"100.64.0.3:1", "token " + ghPlaceholder, OutcomeRejected + ReasonCallerUnknown, 503},
		{"100.64.0.4:1", "token " + ghPlaceholder, OutcomeRejected + ReasonNotGranted, 403},
		// Not knowing the caller does not matter without a credential.
		{"100.64.0.3:1", "", OutcomePassthrough, 0},
	} {
		var h map[string]*transformv1.HeaderValues
		if tt.auth != "" {
			h = headers("Authorization", tt.auth)
		}
		req := get("api.github.com", h)
		req.Request.RemoteAddr = tt.remote
		resp := call(t, client, req)
		if a := resp.GetAnnotations(); a[AnnotationOutcome] != tt.outcome || resp.GetResponse().GetStatusCode() != tt.status {
			t.Errorf("%s: %v, status %d", tt.remote, a, resp.GetResponse().GetStatusCode())
		}
	}
}
