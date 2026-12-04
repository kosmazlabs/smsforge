package fencing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPAuthorityReadsStrictTLSJSON(t *testing.T) {
	snapshot := validSnapshot()
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("Accept") != "application/json" {
			t.Errorf("unexpected request")
		}
		writer.Header().Set("Content-Type", "application/json; charset=utf-8")
		if err := json.NewEncoder(writer).Encode(snapshot); err != nil {
			t.Fatal(err)
		}
	}))
	defer server.Close()
	authority, err := NewHTTPAuthority(server.URL+"/v1/epoch", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := authority.Current(context.Background())
	if err != nil || got != snapshot {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestHTTPAuthorityRejectsUnsafeEndpoint(t *testing.T) {
	for _, endpoint := range []string{
		"", "http://authority.example/v1/epoch", "https://authority.example/",
		"https://user:pass@authority.example/v1/epoch", "https://authority.example/v1/epoch?q=1",
		"https://authority.example/v1/epoch#fragment",
	} {
		if _, err := NewHTTPAuthority(endpoint, nil); !errors.Is(err, ErrInvalidAuthorityEndpoint) {
			t.Fatalf("endpoint accepted: %q err=%v", endpoint, err)
		}
	}
}

func TestHTTPAuthorityRejectsRedirectUnknownFieldTrailingAndOversize(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		header  string
		payload string
	}{
		{"redirect", http.StatusTemporaryRedirect, "application/json", `{}`},
		{"content type", http.StatusOK, "text/plain", `{}`},
		{"unknown", http.StatusOK, "application/json", `{"unknown":true}`},
		{"trailing", http.StatusOK, "application/json", `{}` + "\n{}"},
		{"oversize", http.StatusOK, "application/json", `{"padding":"` + strings.Repeat("x", maximumResponseBytes) + `"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.Header().Set("Content-Type", test.header)
				if test.status == http.StatusTemporaryRedirect {
					writer.Header().Set("Location", "/elsewhere")
				}
				writer.WriteHeader(test.status)
				_, _ = fmt.Fprint(writer, test.payload)
			}))
			defer server.Close()
			authority, err := NewHTTPAuthority(server.URL+"/v1/epoch", server.Client())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := authority.Current(context.Background()); !errors.Is(err, ErrAuthorityProtocol) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
