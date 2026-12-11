package machines

import (
	"errors"
	"maps"
	"net/http"
	"slices"

	"github.com/garamsh/mvmd/lib/machineapi"
)

// secret is a caller's secret: its value, which no answer holds, and the hosts the egress gateway
// may put it in a request to (ADR 0081 item 6).
type secret struct {
	Caller string   `json:"caller"`
	Name   string   `json:"name"`
	Value  string   `json:"value"`
	Hosts  []string `json:"hosts"`
}

func (sc *secret) read() machineapi.Secret {
	return machineapi.Secret{Name: sc.Name, Hosts: slices.Clone(sc.Hosts), Value: machineapi.Redacted}
}

// unquoted answers a body the decoder refused without the decoder's words, which can quote the
// value the body held.
func unquoted(err error) error {
	var r *refusal
	if errors.As(err, &r) && r.status == http.StatusBadRequest {
		return refuse(http.StatusBadRequest, machineapi.CodeInvalid, "the body is not the operation's JSON")
	}
	return err
}

func (s *Server) putSecret(caller, name string, r machineapi.SecretRequest) (machineapi.Secret, bool, error) {
	if err := machineapi.CheckName(name); err != nil {
		return machineapi.Secret{}, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "name: %v", err)
	}
	if err := r.Check(); err != nil {
		return machineapi.Secret{}, false, refuse(http.StatusUnprocessableEntity, machineapi.CodeInvalid, "%v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(caller, name)
	held := s.rec.Secrets[k] != nil
	sc := &secret{Caller: caller, Name: name, Value: r.Value, Hosts: slices.Clone(r.Hosts)}
	s.rec.Secrets[k] = sc
	if err := s.save(); err != nil {
		return machineapi.Secret{}, false, err
	}
	return sc.read(), !held, nil
}

func (s *Server) secret(caller, name string) (machineapi.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc := s.rec.Secrets[key(caller, name)]
	if sc == nil {
		return machineapi.Secret{}, refuse(http.StatusNotFound, machineapi.CodeNotFound, "no secret %s", name)
	}
	return sc.read(), nil
}

func (s *Server) secrets(caller string) machineapi.SecretList {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := machineapi.SecretList{Secrets: []machineapi.Secret{}}
	for _, k := range slices.Sorted(maps.Keys(s.rec.Secrets)) {
		if sc := s.rec.Secrets[k]; sc.Caller == caller {
			out.Secrets = append(out.Secrets, sc.read())
		}
	}
	return out
}

// deleteSecret removes the caller's secret. A Machine that binds it keeps the binding, and the
// gateway refuses a request that needs it (ADR 0081 item 9).
func (s *Server) deleteSecret(caller, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(caller, name)
	if s.rec.Secrets[k] == nil {
		return refuse(http.StatusNotFound, machineapi.CodeNotFound, "no secret %s", name)
	}
	delete(s.rec.Secrets, k)
	return s.save()
}
