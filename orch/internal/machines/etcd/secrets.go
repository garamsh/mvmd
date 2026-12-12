package etcd

import (
	"context"
	"encoding/json"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/garamsh/mvmd/orch/internal/machines"
)

// SecretPrefix is where each caller's secrets are kept, by caller and name, with their values
// (ADR 0081 item 6).
const SecretPrefix = "/naru/orch/secrets/"

func secretKey(caller, name string) string { return SecretPrefix + caller + "/" + name }

func (s *Store) Secret(ctx context.Context, caller, name string) (machines.Secret, error) {
	resp, err := s.kv.Get(ctx, secretKey(caller, name))
	if err != nil {
		return machines.Secret{}, err
	}
	if len(resp.Kvs) == 0 {
		return machines.Secret{}, machines.ErrNotFound
	}
	var sc machines.Secret
	return sc, json.Unmarshal(resp.Kvs[0].Value, &sc)
}

func (s *Store) Secrets(ctx context.Context, caller string) ([]machines.Secret, error) {
	resp, err := s.kv.Get(ctx, SecretPrefix+caller+"/", clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	return decode[machines.Secret](resp)
}

func (s *Store) GatewaySecrets(ctx context.Context) ([]machines.Secret, int64, error) {
	resp, err := s.kv.Get(ctx, SecretPrefix, clientv3.WithPrefix())
	if err != nil {
		return nil, 0, err
	}
	all, err := decode[machines.Secret](resp)
	return all, resp.Header.Revision, err
}

func (s *Store) PutSecret(ctx context.Context, sc machines.Secret) (bool, error) {
	key, value := secretKey(sc.Caller, sc.Name), encode(sc)
	resp, err := s.kv.Txn(ctx).
		If(clientv3.Compare(clientv3.CreateRevision(key), "=", 0)).
		Then(clientv3.OpPut(key, value)).
		Else(clientv3.OpPut(key, value)).
		Commit()
	if err != nil {
		return false, err
	}
	return resp.Succeeded, nil
}

func (s *Store) DeleteSecret(ctx context.Context, caller, name string) error {
	resp, err := s.kv.Delete(ctx, secretKey(caller, name))
	if err != nil {
		return err
	}
	if resp.Deleted == 0 {
		return machines.ErrNotFound
	}
	return nil
}
