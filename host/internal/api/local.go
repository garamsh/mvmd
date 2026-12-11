package api

import (
	"bytes"
	"io"
	"net/http"

	"github.com/garamsh/mvmd/lib/hostapi"
)

// Local returns a client of the host API that reaches its operations in process, with no listener,
// TLS or role: how the single-host Machine API calls hostd's microVM, snapshot and guest code (naru ADR
// 0146 item 1).
func (s *Server) Local() *hostapi.Client {
	return hostapi.NewClient("http://hostd", &http.Client{Transport: inProcess{s.recovering(s.routes())}})
}

// inProcess is an http.RoundTripper that answers a request with a handler in the same process.
type inProcess struct{ h http.Handler }

func (p inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body == nil {
		r.Body = http.NoBody
	}
	w := &answer{header: http.Header{}}
	p.h.ServeHTTP(w, r)
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return &http.Response{
		StatusCode: w.status, Status: http.StatusText(w.status), Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: w.header, Body: io.NopCloser(&w.body), ContentLength: int64(w.body.Len()), Request: r,
	}, nil
}

// answer is the http.ResponseWriter of an in-process request: its status, header and body.
type answer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *answer) Header() http.Header { return a.header }

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *answer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}
