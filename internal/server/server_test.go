package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	transformv1 "github.com/disintegrator/gh-ets-iron/gen/transform/v1"
	"github.com/disintegrator/gh-ets-iron/internal/rewrite"
)

const (
	placeholder = "iron-github-placeholder"
	realToken   = "gho_realrealreal"
)

type fakeTokens struct {
	mu       sync.Mutex
	token    string
	err      error
	rejected []string
}

func (f *fakeTokens) Token() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.token, f.err
}

func (f *fakeTokens) ReportRejected(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rejected = append(f.rejected, token)
}

func start(t *testing.T, tokens TokenSource) transformv1.TransformServiceClient {
	t.Helper()
	rw, err := rewrite.New(placeholder, []string{"api.github.com", "github.com"}, false)
	if err != nil {
		t.Fatal(err)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	transformv1.RegisterTransformServiceServer(srv, New(rw, tokens, slog.New(slog.NewTextHandler(io.Discard, nil))))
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

func request(host string, h map[string]*transformv1.HeaderValues) *transformv1.TransformRequestRequest {
	return &transformv1.TransformRequestRequest{
		Request: &transformv1.HttpRequest{
			Method:  "GET",
			Url:     "https://" + host + "/user",
			Host:    host,
			Headers: h,
		},
	}
}

func TestTransformRequestInjects(t *testing.T) {
	client := start(t, &fakeTokens{token: realToken})

	resp, err := client.TransformRequest(context.Background(), request("api.github.com", headers(
		"Authorization", "token "+placeholder,
		"Accept", "application/json",
		"Accept", "text/plain",
		"User-Agent", "gh",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE {
		t.Fatalf("action = %v", resp.GetAction())
	}
	if got := resp.GetAnnotations()[AnnotationKey]; got != "injected" {
		t.Errorf("annotation = %q", got)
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
	if got := h["Authorization"].GetValues(); len(got) != 1 || got[0] != "token "+realToken {
		t.Errorf("Authorization = %v", got)
	}
	if got := h["Accept"].GetValues(); len(got) != 2 || got[0] != "application/json" || got[1] != "text/plain" {
		t.Errorf("Accept = %v", got)
	}
	if got := h["User-Agent"].GetValues(); len(got) != 1 || got[0] != "gh" {
		t.Errorf("User-Agent = %v", got)
	}
}

func TestTransformRequestInjectsGitBasicAuth(t *testing.T) {
	client := start(t, &fakeTokens{token: realToken})
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	resp, err := client.TransformRequest(context.Background(), request("github.com:443", headers(
		"authorization", "Basic "+enc("x-access-token:"+placeholder),
	)))
	if err != nil {
		t.Fatal(err)
	}
	got := resp.GetModifiedRequest().GetHeaders()["authorization"].GetValues()
	if len(got) != 1 || got[0] != "Basic "+enc("x-access-token:"+realToken) {
		t.Errorf("authorization = %v", got)
	}
}

func TestTransformRequestPassthrough(t *testing.T) {
	// A failing token source must not affect requests without the placeholder.
	client := start(t, &fakeTokens{err: errors.New("unhealthy")})

	for name, req := range map[string]*transformv1.TransformRequestRequest{
		"no auth":      request("api.github.com", headers("Accept", "*/*")),
		"no headers":   request("api.github.com", nil),
		"other host":   request("example.com", headers("Authorization", "token "+placeholder)),
		"empty":        {},
		"foreign host": request("example.com", headers("Authorization", "token ghp_abc")),
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := client.TransformRequest(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE {
				t.Errorf("action = %v", resp.GetAction())
			}
			if resp.GetModifiedRequest() != nil || resp.GetResponse() != nil {
				t.Errorf("unexpected modification: %v", resp)
			}
			if got := resp.GetAnnotations()[AnnotationKey]; got != "passthrough" {
				t.Errorf("annotation = %q", got)
			}
		})
	}
}

func TestTransformRequestRejectsForeignCredential(t *testing.T) {
	client := start(t, &fakeTokens{token: realToken})

	resp, err := client.TransformRequest(context.Background(), request("api.github.com", headers(
		"Authorization", "token ghp_smuggled",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT {
		t.Fatalf("action = %v", resp.GetAction())
	}
	if resp.GetResponse().GetStatusCode() != 403 {
		t.Errorf("status = %d", resp.GetResponse().GetStatusCode())
	}
	if resp.GetModifiedRequest() != nil {
		t.Error("rejected request must not carry a modified request")
	}
	if got := resp.GetAnnotations()[AnnotationKey]; got != "rejected:foreign-credential" {
		t.Errorf("annotation = %q", got)
	}
	if strings.Contains(resp.String(), "ghp_smuggled") || strings.Contains(resp.String(), realToken) {
		t.Errorf("response leaks a credential: %v", resp)
	}
}

func TestTransformRequestUnhealthyTokenSource(t *testing.T) {
	client := start(t, &fakeTokens{err: errors.New("token last confirmed 9h ago")})

	resp, err := client.TransformRequest(context.Background(), request("api.github.com", headers(
		"Authorization", "token "+placeholder,
	)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_REJECT {
		t.Fatalf("action = %v", resp.GetAction())
	}
	if resp.GetResponse().GetStatusCode() != 503 {
		t.Errorf("status = %d", resp.GetResponse().GetStatusCode())
	}
	if got := resp.GetAnnotations()[AnnotationKey]; got != "rejected:token-unavailable" {
		t.Errorf("annotation = %q", got)
	}
}

func TestTransformResponse(t *testing.T) {
	tests := []struct {
		name         string
		host         string
		status       int32
		auth         string
		wantReported bool
	}{
		{"401 with the cached token triggers a refresh", "api.github.com", 401, "token " + realToken, true},
		{"401 without credentials does not", "github.com", 401, "", false},
		{"401 with the placeholder does not", "api.github.com", 401, "token " + placeholder, false},
		{"200 does not", "api.github.com", 200, "token " + realToken, false},
		{"401 from another host does not", "example.com", 401, "token " + realToken, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokens := &fakeTokens{token: realToken}
			client := start(t, tokens)

			var h map[string]*transformv1.HeaderValues
			if tt.auth != "" {
				h = headers("Authorization", tt.auth)
			}
			resp, err := client.TransformResponse(context.Background(), &transformv1.TransformResponseRequest{
				Request:  request(tt.host, h).GetRequest(),
				Response: &transformv1.HttpResponse{StatusCode: tt.status},
			})
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetAction() != transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE || resp.GetModifiedResponse() != nil {
				t.Errorf("response must pass through untouched: %v", resp)
			}
			tokens.mu.Lock()
			defer tokens.mu.Unlock()
			if got := len(tokens.rejected) == 1; got != tt.wantReported {
				t.Errorf("reported = %v, want %v", tokens.rejected, tt.wantReported)
			}
		})
	}
}
