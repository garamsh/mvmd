package machines

import (
	"context"
	"fmt"

	"github.com/garamsh/naru/lib/hostapi"
	"github.com/garamsh/naru/lib/machineapi"
)

// guest returns the host and microVM of the caller's Machine when it runs. The member that took
// the call reaches the host itself: a guest call is no state, and does not pass through the leader.
// It also returns the Machine's spec, which an exec takes its environment from.
func (s *service) guest(ctx context.Context, caller, name string) (host, microVM string, spec machineapi.Spec, err error) {
	r, _, err := s.store.Machine(ctx, caller, name)
	if err != nil {
		return "", "", machineapi.Spec{}, notFound(err, "Machine", name)
	}
	if r.Status.Phase != machineapi.PhaseRunning || r.Binding == nil {
		return "", "", machineapi.Spec{}, fmt.Errorf("%w: %s is %s", ErrNotRunning, name, r.Status.Phase)
	}
	if s.guests == nil {
		return "", "", machineapi.Spec{}, fmt.Errorf("%w: this member reaches no host", ErrHostUnavailable)
	}
	return r.Binding.Host, r.Binding.MicroVM(r.ID), r.Spec, nil
}

func (s *service) Exec(ctx context.Context, caller, name string, req machineapi.ExecRequest) (machineapi.ExecResult, error) {
	if err := req.Check(); err != nil {
		return machineapi.ExecResult{}, err
	}
	host, vm, spec, err := s.guest(ctx, caller, name)
	if err != nil {
		return machineapi.ExecResult{}, err
	}
	// mvmd's guest runs a command with exactly the environment it is sent, so the Machine's own
	// is sent with each exec: an exec inherits it and takes none of its own.
	out, err := s.guests.Exec(ctx, host, vm, hostapi.ExecRequest{Command: req.Command, TimeoutSeconds: req.TimeoutSeconds, Env: spec.Env})
	if err != nil {
		return machineapi.ExecResult{}, err
	}
	return machineapi.ExecResult{ExitCode: out.ExitCode, Signal: out.Signal, TimedOut: out.TimedOut, Stdout: out.Stdout, Stderr: out.Stderr}, nil
}

func (s *service) ReadFile(ctx context.Context, caller, name, path string) ([]byte, error) {
	if err := machineapi.CheckPath(path); err != nil {
		return nil, err
	}
	host, vm, _, err := s.guest(ctx, caller, name)
	if err != nil {
		return nil, err
	}
	return s.guests.ReadFile(ctx, host, vm, path)
}

func (s *service) WriteFile(ctx context.Context, caller, name, path string, content []byte) error {
	if err := machineapi.CheckPath(path); err != nil {
		return err
	}
	if len(content) > machineapi.MaxGuestBytes {
		return ErrTooLarge
	}
	host, vm, _, err := s.guest(ctx, caller, name)
	if err != nil {
		return err
	}
	return s.guests.WriteFile(ctx, host, vm, path, content)
}
