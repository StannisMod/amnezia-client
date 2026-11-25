package engine

import "errors"

// LocalSOCKSConfig is a service-owned authenticated proxy session, not a raw
// remote outbound. Hosts must bind its lifetime to the process owning the
// loopback listener before opening capture.
type LocalSOCKSConfig struct {
	Port     uint16 `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (c LocalSOCKSConfig) Validate() error {
	if c.Port == 0 || len(c.Username) == 0 || len(c.Username) > 255 ||
		len(c.Password) == 0 || len(c.Password) > 255 {
		return errors.New("invalid authenticated local SOCKS session")
	}
	return nil
}
