//go:build !linux

package audit

import (
	"context"
	"errors"
)

type nativeBackend struct{}

func (nativeBackend) LockManaged(context.Context) (func() error, error) { return nil, unavailable() }

func unavailable() error                                             { return errors.New("audit multicast requires Linux") }
func (nativeBackend) Probe(context.Context, bool) (State, error)     { return State{}, unavailable() }
func (nativeBackend) Snapshot(context.Context) (State, error)        { return State{}, unavailable() }
func (nativeBackend) Open(context.Context) (Transport, error)        { return nil, unavailable() }
func (nativeBackend) ChangeRule(context.Context, bool, []byte) error { return unavailable() }
func (nativeBackend) Witness(context.Context, string) error          { return unavailable() }
