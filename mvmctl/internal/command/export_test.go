package command

import "time"

// SetServingWait makes rotate-host wait d for the host API to present the new certificate, and
// returns the function that puts the wait back.
func SetServingWait(d time.Duration) (restore func()) {
	was := servingWait
	servingWait = d
	return func() { servingWait = was }
}
