package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	transformv1 "github.com/disintegrator/gh-ets-iron/gen/transform/v1"
	"github.com/disintegrator/gh-ets-iron/internal/listen"
	"github.com/disintegrator/gh-ets-iron/internal/rewrite"
	"github.com/disintegrator/gh-ets-iron/internal/server"
)

// runStatus sends the service the same kind of request iron-proxy would and
// reports what it did with it. The token in the reply is never printed.
func runStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("gh ets-iron status", flag.ContinueOnError)
	addr := fs.String("listen", listen.DefaultAddress(), "address the service listens on")
	placeholder := fs.String("placeholder", defaultPlaceholder, "placeholder token the service is configured with")
	host := fs.String("host", "api.github.com", "request host to probe with")
	tlsCA := fs.String("tls-ca", "", "CA to verify the server with (enables TLS)")
	tlsCert := fs.String("tls-cert", "", "client certificate for mTLS")
	tlsKey := fs.String("tls-key", "", "client key for mTLS")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target, err := listen.DialTarget(*addr)
	if err != nil {
		return err
	}
	creds := insecure.NewCredentials()
	if *tlsCA != "" || *tlsCert != "" || *tlsKey != "" {
		tlsCfg, err := listen.ClientTLS(*tlsCA, *tlsCert, *tlsKey)
		if err != nil {
			return err
		}
		creds = credentials.NewTLS(tlsCfg)
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	probe := "token " + *placeholder
	resp, err := transformv1.NewTransformServiceClient(conn).TransformRequest(ctx, &transformv1.TransformRequestRequest{
		Request: &transformv1.HttpRequest{
			Method:  "GET",
			Url:     "https://" + *host + "/user",
			Host:    *host,
			Headers: map[string]*transformv1.HeaderValues{"Authorization": {Values: []string{probe}}},
		},
	})
	if err != nil {
		return fmt.Errorf("service at %s is not reachable: %w", *addr, err)
	}

	outcome := resp.GetAnnotations()[server.AnnotationKey]
	replaced := !rewrite.Uses(headersOf(resp.GetModifiedRequest()), *placeholder) && len(resp.GetModifiedRequest().GetHeaders()) > 0
	switch {
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE && outcome == "injected" && replaced:
		fmt.Printf("ok: service at %s swaps the placeholder for a token on %s\n", *addr, *host)
		return nil
	case outcome == "passthrough":
		return fmt.Errorf("service at %s left the request untouched: check that --placeholder and --host match its configuration", *addr)
	case resp.GetAction() == transformv1.TransformAction_TRANSFORM_ACTION_REJECT:
		return fmt.Errorf("service at %s rejected the probe with HTTP %d (%s)", *addr, resp.GetResponse().GetStatusCode(), outcome)
	default:
		return errors.New("unexpected reply from the service")
	}
}

func headersOf(req *transformv1.HttpRequest) map[string][]string {
	out := map[string][]string{}
	for k, v := range req.GetHeaders() {
		out[k] = v.GetValues()
	}
	return out
}
