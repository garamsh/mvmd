package gateway

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/garamsh/mvmd/lib/egressapi"
)

// maxTable bounds the body of a table the control API reads.
const maxTable = 16 << 20

// ControlHandler serves the control API (lib/egressapi): PUT of the whole table and GET of the
// gateway's health. It is the one place that maps the gateway's errors to statuses.
func (g *Gateway) ControlHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT "+egressapi.TablePath, func(w http.ResponseWriter, r *http.Request) {
		var t egressapi.Table
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxTable))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&t); err != nil {
			answerError(w, http.StatusBadRequest, "the table could not be read: "+err.Error())
			return
		}
		switch err := g.SetTable(t); {
		case errors.Is(err, ErrInvalid):
			answerError(w, http.StatusBadRequest, err.Error())
		case err != nil:
			answerError(w, http.StatusServiceUnavailable, err.Error())
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("GET "+egressapi.HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, g.Health())
	})
	return mux
}

func answerError(w http.ResponseWriter, status int, msg string) {
	answer(w, status, egressapi.ErrorAnswer{Message: msg})
}

func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
