package main

import (
	"fmt"

	"github.com/garamsh/mvmd/lib/wire"
)

// checkForbidden refuses forbidden prefixes on a host that writes no firewall of its own: without
// --management-prefix hostd writes no table inet naru, and a Machine created before the setting,
// or through a path that does not ask the host API, would reach them.
func checkForbidden(forbidden wire.ForbiddenPrefixes, management string) error {
	if len(forbidden) > 0 && management == "" {
		return fmt.Errorf("--forbidden-prefix needs --management-prefix: the host's firewall that drops a Machine's packets to %s is the table inet naru, which hostd writes only with it", forbidden.String())
	}
	return nil
}
