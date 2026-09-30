//go:build !linux || !amd64

package kernel

import (
	"context"
	"errors"
)

type nativeBackend struct{}

func (nativeBackend) Probe(context.Context) error {
	return errors.New("native adapter currently supports Linux x86_64 only")
}
func (nativeBackend) Open(context.Context) (Transport, error) {
	return nil, (nativeBackend{}).Probe(context.Background())
}
func (nativeBackend) Clock() (ClockSample, error) {
	return ClockSample{}, (nativeBackend{}).Probe(context.Background())
}
