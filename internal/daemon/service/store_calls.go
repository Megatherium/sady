package service

import (
	"context"
	"time"

	"github.com/sloth/sady/internal/engine"
)

// Bound the whole inventory operation, including all inspections in a list.
// Adapters must honor cancellation; Podman's subprocesses use CommandContext.
func (s *Service) listManaged(ctx context.Context, storeID string) ([]engine.State, error) {
	ctx, cancel := context.WithTimeout(ctx, s.storeTimeout)
	defer cancel()
	states, err := s.inventories[storeID].ListManaged(ctx)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, s.storeUnavailable(storeID, err)
	}
	return states, nil
}

func (s *Service) inspectID(ctx context.Context, storeID, id string) (engine.State, error) {
	ctx, cancel := context.WithTimeout(ctx, s.storeTimeout)
	defer cancel()
	state, err := s.inventories[storeID].InspectID(ctx, id)
	if ctx.Err() != nil {
		err = ctx.Err()
		return engine.State{}, s.storeUnavailable(storeID, err)
	}
	return state, err
}

// An event stream has a finite lease, including its connection and idle time.
// Expiry rotates the subscription; absence of lifecycle events alone does not
// prove the store is unavailable. Independent inventory checks establish that.
func (s *Service) storeEvents(ctx context.Context, storeID string) error {
	ctx, cancel := context.WithTimeout(ctx, s.storeTimeout)
	defer cancel()
	err := s.inventories[storeID].Events(ctx, time.Now().Add(-time.Minute), func(event engine.Event) error {
		return s.observeEvent(ctx, storeID, event)
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (s *Service) storeUnavailable(storeID string, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, target := range s.targets {
		if target.Key.StoreID != storeID || target.Phase == "finalized" {
			continue
		}
		prior := target
		target.Phase, target.Reason = "uncertain", "store unavailable: "+err.Error()
		if target != prior {
			if persistErr := s.persist("target", target); persistErr != nil {
				return persistErr
			}
			s.targets[key] = target
		}
	}
	return err
}
