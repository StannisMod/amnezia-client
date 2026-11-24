//go:build linux && !android

package main

import (
	"context"
	"github.com/StannisMod/amnezia-client/native/routing/desktop"
	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
)

func profileSession(raw []byte, ownerPID int) (engine.SessionConfig, error) {
	if ownerPID != 0 {
		return desktop.ProfileNativeTunnel(raw)
	}
	return desktop.ProfileSession(raw)
}

func startSession(ctx context.Context, raw []byte, manageDNS bool, ownerPID int) (*desktop.Session, func() (tunnel.Stats, error), error) {
	if ownerPID == 0 {
		session, err := desktop.Start(ctx, raw, manageDNS)
		if err != nil {
			return nil, nil, err
		}
		return session, session.Stats, nil
	}
	owner, err := desktop.SnapshotServiceOwnedTUN(ownerPID)
	if err != nil {
		return nil, nil, err
	}
	session, err := desktop.StartNativeTunnel(ctx, raw, manageDNS, owner)
	if err != nil {
		return nil, nil, err
	}
	return session, session.Stats, nil
}
