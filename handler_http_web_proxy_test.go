package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebProxyHTTP3Upstream(t *testing.T) {
	addr := netTestHTTP3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s", r.Proto, r.URL.RequestURI())
	}))
	h := HTTPWebProxyHandler{Pass: "http3://" + addr.String()}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer h.transport3.Close()
	h.transport3.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(context.WithValue(ctx, HTTPRequestInfoContextKey, &HTTPRequestInfo{}), "GET", "/hello?q=1", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "HTTP/3.0 /hello?q=1" {
		t.Fatalf("proxy response: %d %q", w.Code, w.Body.String())
	}
}
