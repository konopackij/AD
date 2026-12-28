package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
)

func (s *server) csrfToken(nonce string) string {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte("zenit-id-csrf:" + nonce))
	return nonce + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
func (s *server) validCSRF(value string) bool {
	p := strings.Split(value, ".")
	if len(p) != 2 || len(p[0]) < 32 {
		return false
	}
	want := s.csrfToken(p[0])
	return hmac.Equal([]byte(value), []byte(want))
}

var requestConcurrency = struct {
	active chan struct{}
}{active: make(chan struct{}, 256)}



func concurrencyLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case requestConcurrency.active <- struct{}{}:
			defer func() { <-requestConcurrency.active }()
		default:
			write(w, http.StatusServiceUnavailable, nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}
