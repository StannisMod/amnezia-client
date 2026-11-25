//go:build linux && !android

package main

import (
	"context"
	"encoding/json"
	"github.com/StannisMod/amnezia-client/native/routing/desktop"
	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
)

func profileSession(raw []byte, ownerPID int) (engine.SessionConfig, error) {
	if ownerPID != 0 {
		var profile struct {
			Protocol string `json:"protocol"`
		}
		if json.Unmarshal(raw, &profile) == nil && profile.Protocol == "local-socks" {
			return desktop.ProfileLocalSOCKS(raw)
		}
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
	var config engine.SessionConfig
	if json.Unmarshal(raw, &config) == nil && config.VPN != nil &&
		config.VPN.Type == "local-socks" && config.VPN.LocalSOCKS != nil {
		owner, err := desktop.SnapshotServiceOwnedProxy(ownerPID, config.VPN.LocalSOCKS.Port)
		if err != nil {
			return nil, nil, err
		}
		session, err := desktop.StartLocalSOCKS(ctx, raw, manageDNS, owner)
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
