// Command naru-init is the host's PID 1: the init core in lib/init/run. hostd stays a service it
// supervises (docs/architecture/naru/adr/0039).
package main

import "github.com/garamsh/mvmd/lib/init/run"

func main() {
	run.Main()
}
