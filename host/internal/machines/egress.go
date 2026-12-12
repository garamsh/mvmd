package machines

import (
	"context"
	"maps"
	"reflect"
	"slices"

	"github.com/garamsh/mvmd/lib/egressapi"
	"github.com/garamsh/mvmd/lib/hostapi"
)

// Egress is hostd's egress component, which gives the host's egress gateway its table (ADR 0081
// item 10).
type Egress interface {
	// SetSecrets replaces the secrets the gateway may put in, whole.
	SetSecrets(ctx context.Context, secrets []egressapi.Secret) error
}

// gateway is the host API's gateway of the Machine: its id, its gateway hosts and its bindings,
// each secret named with the Machine's caller, the only caller whose secrets it binds.
func gateway(m *machine) *hostapi.Gateway {
	g := &hostapi.Gateway{ID: m.ID, Hosts: slices.Clone(m.Spec.GatewayHosts)}
	for _, b := range m.Spec.SecretBindings {
		g.Bindings = append(g.Bindings, hostapi.GatewayBinding{Placeholder: b.Placeholder, Caller: m.Caller, Secret: b.Secret})
	}
	return g
}

// giveSecrets gives the gateway the secrets some Machine of the records binds, and only those, when
// they differ from the last it took. A secret deleted leaves the set, so the gateway no longer holds
// its value and refuses the requests of the Machines that bind it (ADR 0081 item 9).
func (s *Server) giveSecrets(ctx context.Context) error {
	if s.o.Egress == nil {
		return nil
	}
	s.mu.Lock()
	bound := map[string]*secret{}
	for _, m := range s.rec.Machines {
		for _, b := range m.Spec.SecretBindings {
			k := key(m.Caller, b.Secret)
			if sc := s.rec.Secrets[k]; sc != nil {
				bound[k] = sc
			}
		}
	}
	set := make([]egressapi.Secret, 0, len(bound))
	for _, k := range slices.Sorted(maps.Keys(bound)) {
		set = append(set, egressSecret(bound[k]))
	}
	given := s.givenSecrets
	s.mu.Unlock()
	if given != nil && reflect.DeepEqual(set, given) {
		return nil
	}
	if err := s.o.Egress.SetSecrets(ctx, set); err != nil {
		return err
	}
	s.mu.Lock()
	s.givenSecrets = set
	s.mu.Unlock()
	return nil
}

// unboundSecret is why the Machine's microVM cannot be made for want of a secret it binds, one its
// caller no longer holds, or "" when it holds them all.
func (s *Server) unboundSecret(m *machine) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range m.Spec.SecretBindings {
		if s.rec.Secrets[key(m.Caller, b.Secret)] == nil {
			return "waiting for the secret " + b.Secret + " it binds, which was deleted, to be put again"
		}
	}
	return ""
}

// egressSecret is the secret as the gateway takes it: every field the caller put, its value and an
// OAuth client's secret among them.
func egressSecret(sc *secret) egressapi.Secret {
	out := egressapi.Secret{
		SecretRef: egressapi.SecretRef{Caller: sc.Caller, Name: sc.Name},
		Hosts:     slices.Clone(sc.Hosts), Value: egressapi.Value(sc.Value),
		Body: sc.Body, Query: sc.Query, Provider: sc.Provider,
	}
	if a := sc.GitHubApp; a != nil {
		out.GitHubApp = &egressapi.GitHubApp{AppID: a.AppID, InstallationID: a.InstallationID, API: a.API}
	}
	if o := sc.OAuthRefresh; o != nil {
		out.OAuth = &egressapi.OAuthRefresh{
			TokenURL: o.TokenURL, ClientID: o.ClientID, ClientAuth: o.ClientAuth,
			ClientSecret: egressapi.Value(o.ClientSecret), Scope: o.Scope,
		}
	}
	return out
}
