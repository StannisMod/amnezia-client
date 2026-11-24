//go:build windows

package main

import (
	"context"
	"errors"

	"github.com/StannisMod/amnezia-client/native/routing/desktop"
	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
)

func profileSession(raw []byte, ownerPID int) (engine.SessionConfig, error) {
	if ownerPID != 0 {
		return engine.SessionConfig{}, errors.New("native tunnel routing is unsupported on this platform")
	}
	return desktop.ProfileSession(raw)
}

func startSession(ctx context.Context, raw []byte, manageDNS bool, ownerPID int) (*desktop.Session, func() (tunnel.Stats, error), error) {
	if ownerPID != 0 {
		return nil, nil, errors.New("native tunnel routing is unsupported on this platform")
	}
	session, err := desktop.Start(ctx, raw, manageDNS)
	if err != nil {
		return nil, nil, err
	}
	return session, session.Stats, nil
}
