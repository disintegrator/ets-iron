// Package server implements iron-proxy's transform.v1.TransformService.
package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	transformv1 "github.com/disintegrator/gh-ets-iron/gen/transform/v1"
	"github.com/disintegrator/gh-ets-iron/internal/rewrite"
	"github.com/disintegrator/gh-ets-iron/internal/token"
)

// AnnotationKey is the annotation recorded in iron-proxy's audit log.
const AnnotationKey = "github_token"

// TokenSource provides the real token without blocking.
type TokenSource interface {
	Token() (string, error)
	ReportRejected(token string)
}

// Server swaps the placeholder for the real token on matching requests.
type Server struct {
	transformv1.UnimplementedTransformServiceServer

	rewriter *rewrite.Rewriter
	tokens   TokenSource
	log      *slog.Logger
}

// New builds a Server.
func New(rewriter *rewrite.Rewriter, tokens TokenSource, log *slog.Logger) *Server {
	return &Server{rewriter: rewriter, tokens: tokens, log: log}
}

// TransformRequest implements transform.v1.TransformService.
func (s *Server) TransformRequest(_ context.Context, in *transformv1.TransformRequestRequest) (*transformv1.TransformRequestResponse, error) {
	req := in.GetRequest()
	res := s.rewriter.Rewrite(req.GetHost(), fromProto(req.GetHeaders()), s.tokens.Token)

	switch res.Outcome {
	case rewrite.Injected:
		s.log.Debug("injected token", "method", req.GetMethod(), "host", req.GetHost())
		return &transformv1.TransformRequestResponse{
			Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
			// Only headers are set: iron-proxy leaves the method, URL, host
			// and body alone when they are empty here.
			ModifiedRequest: &transformv1.HttpRequest{Headers: toProto(res.Headers)},
			Annotations:     map[string]string{AnnotationKey: "injected"},
		}, nil

	case rewrite.Rejected:
		s.log.Warn("rejected request", "reason", res.Reason, "method", req.GetMethod(), "host", req.GetHost(), "remote", req.GetRemoteAddr())
		return reject(http.StatusForbidden, res.Reason,
			"Requests to GitHub through this proxy must authenticate with the placeholder token, not a real credential."), nil

	case rewrite.Unavailable:
		s.log.Error("no github token available", "error", token.Redact(res.Err.Error()), "host", req.GetHost())
		return reject(http.StatusServiceUnavailable, res.Reason,
			"The GitHub token service has no valid token. Run `gh auth login` on the host."), nil

	default:
		return &transformv1.TransformRequestResponse{
			Action:      transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
			Annotations: map[string]string{AnnotationKey: "passthrough"},
		}, nil
	}
}

// TransformResponse implements transform.v1.TransformService. Responses are
// never modified; a 401 for a request carrying the cached token only
// prompts an early refresh.
func (s *Server) TransformResponse(_ context.Context, in *transformv1.TransformResponseRequest) (*transformv1.TransformResponseResponse, error) {
	if in.GetResponse().GetStatusCode() == http.StatusUnauthorized && s.rewriter.HostAllowed(in.GetRequest().GetHost()) {
		if tok, err := s.tokens.Token(); err == nil && rewrite.Uses(fromProto(in.GetRequest().GetHeaders()), tok) {
			s.tokens.ReportRejected(tok)
		}
	}
	return &transformv1.TransformResponseResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_CONTINUE,
	}, nil
}

func reject(status int, reason, message string) *transformv1.TransformRequestResponse {
	// Shaped like a GitHub API error so gh and other clients print the message.
	body, _ := json.Marshal(map[string]string{"message": message, "reason": reason})
	return &transformv1.TransformRequestResponse{
		Action: transformv1.TransformAction_TRANSFORM_ACTION_REJECT,
		Response: &transformv1.HttpResponse{
			StatusCode: int32(status),
			Headers: map[string]*transformv1.HeaderValues{
				"Content-Type": {Values: []string{"application/json; charset=utf-8"}},
			},
			Body: body,
		},
		Annotations: map[string]string{AnnotationKey: "rejected:" + reason},
	}
}

func fromProto(h map[string]*transformv1.HeaderValues) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		out[k] = v.GetValues()
	}
	return out
}

func toProto(h map[string][]string) map[string]*transformv1.HeaderValues {
	out := make(map[string]*transformv1.HeaderValues, len(h))
	for k, v := range h {
		out[k] = &transformv1.HeaderValues{Values: v}
	}
	return out
}
