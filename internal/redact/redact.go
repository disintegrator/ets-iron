// Package redact keeps credentials out of log lines and error messages.
//
// The first line of defence is structural: a provider command's stdout is
// never logged or put in an error, and the token cache never formats its
// value. What does get logged, mostly a failing command's stderr, passes
// through Text, which removes the secrets the caller knows about (the cached
// token, whatever the command printed) and anything shaped like a common
// credential.
package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// Marker replaces every redacted value.
const Marker = "[redacted]"

// minSecretLen is the shortest known secret that is redacted by value; a
// shorter one would mostly blank out ordinary words.
const minSecretLen = 8

var patterns = []*regexp.Regexp{
	// GitHub tokens: gho_, ghp_, ghs_, ghu_, ghr_ and fine-grained PATs.
	regexp.MustCompile(`\b(gh[a-z]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+)`),
	// Google OAuth access tokens and refresh tokens.
	regexp.MustCompile(`\bya29\.[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`\b1//[A-Za-z0-9._~+/=-]{10,}`),
	// JWTs (ID tokens, service account assertions, many access tokens).
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`),
	// A long credential after an Authorization scheme, as in verbose HTTP
	// logs. Short words are left alone so "Bearer authentication" survives.
	regexp.MustCompile(`(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{16,}`),
}

// Text removes each known secret and anything that looks like a credential
// from s.
func Text(s string, secrets ...string) string {
	for _, secret := range secrets {
		if len(secret) >= minSecretLen {
			s = strings.ReplaceAll(s, secret, Marker)
		}
	}
	for i, re := range patterns {
		if i == len(patterns)-1 {
			s = re.ReplaceAllString(s, "${1}${2}"+Marker)
			continue
		}
		s = re.ReplaceAllString(s, Marker)
	}
	return s
}

// Truncate shortens s to at most n bytes, on a rune boundary, marking the
// cut. Redact before truncating, or a secret cut in half could slip past.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
