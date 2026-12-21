package jwkhttp

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const taggedSet = `{"keys":[{"kid":"one","kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`

func TestConditionalRefresh(t *testing.T) {
	steps := []struct {
		want, tag string
		status    int
		body      string
	}{
		{"", `"a"`, http.StatusOK, taggedSet},
		{`"a"`, `"b"`, http.StatusOK, `{"keys":[]}`},
		{`"a"`, `"b"`, http.StatusNotModified, ""},
		{`"a"`, `"a"`, http.StatusNotModified, ""},
		{"", `"a"`, http.StatusNotModified, ""},
		{"", `W/"b"`, http.StatusOK, taggedSet},
		{`W/"b"`, `W/"b"`, http.StatusNotModified, ""},
	}
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(calls.Add(1)) - 1
		if i >= len(steps) {
			t.Error("unexpected request")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		step := steps[i]
		if got := r.Header.Get("If-None-Match"); got != step.want {
			t.Errorf("request %d validator=%q, want %q", i, got, step.want)
		}
		w.Header().Set("ETag", step.tag)
		w.WriteHeader(step.status)
		if step.body != "" {
			io.WriteString(w, step.body)
		}
	}))
	defer srv.Close()
	c := &clock{t: time.Unix(1700000000, 0)}
	k := &Keys{URL: srv.URL, Client: srv.Client(), now: c.now, MaxStale: -1}
	for i := range steps {
		if i == 4 {
			k.Invalidate()
		}
		keys, err := k.Keys(t.Context(), "one")
		switch i {
		case 1, 2:
			if !errors.Is(err, ErrStale) || len(keys) != 0 || k.Status().LastSuccess.Equal(c.t) {
				t.Fatalf("step %d: %v, %+v", i, err, k.Status())
			}
		case 4:
			if !errors.Is(err, ErrFetch) || len(keys) != 0 || !k.Status().LastSuccess.IsZero() {
				t.Fatalf("invalidated: %v, %+v", err, k.Status())
			}
		default:
			if err != nil || len(keys) != 1 || keys[0].ID != "one" || !k.Status().LastSuccess.Equal(c.t) || k.Status().LastError != nil {
				t.Fatalf("step %d: %v, %+v", i, err, k.Status())
			}
		}
		c.advance(DefaultTTL)
	}
	if int(calls.Load()) != len(steps) {
		t.Fatalf("fetches = %d", calls.Load())
	}
}

func TestValidatorStaysWithResource(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 2 {
			if r.Header.Get("If-None-Match") != `"a"` {
				t.Error("missing validator")
			}
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if r.Header.Get("If-None-Match") != "" {
			t.Error("validator crossed redirect")
		}
		w.Header().Set("ETag", `"a"`)
		io.WriteString(w, taggedSet)
	}))
	defer srv.Close()
	c := &clock{t: time.Unix(1700000000, 0)}
	k := &Keys{URL: srv.URL, Client: srv.Client(), now: c.now}
	for range 3 {
		if _, err := k.Keys(t.Context(), "one"); err != nil {
			t.Fatal(err)
		}
		c.advance(DefaultTTL)
	}
	if calls.Load() != 4 {
		t.Fatal(calls.Load())
	}
}

func TestEntityTag(t *testing.T) {
	for _, tag := range []string{`""`, `"abc"`, `W/"x,y"`} {
		if got := entityTag(http.Header{"Etag": {tag}}); got != tag {
			t.Errorf("lost tag %q", tag)
		}
	}
	for _, tags := range [][]string{nil, {"*"}, {`"a","b"`}, {`"a"`, `"b"`}, {`"a b"`}, {"\"a\nb\""}, {`W/abc`}} {
		if got := entityTag(http.Header{"Etag": tags}); got != "" {
			t.Errorf("accepted %q", got)
		}
	}
}
