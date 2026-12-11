// Command mvm-pkgcheck checks the packages packaging/build.sh wrote for a release (ADR 0080) and
// prints one line for each it checked.
//
// Usage: mvm-pkgcheck <dir> <tag>
package main

import (
	"fmt"
	"os"

	"github.com/garamsh/mvmd/tooling/packages/internal/check"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: mvm-pkgcheck <dir> <tag>")
		os.Exit(2)
	}
	lines, err := check.Dir(os.Args[1], os.Args[2])
	for _, l := range lines {
		fmt.Println("packages:", l)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "packages:", err)
		os.Exit(1)
	}
	fmt.Printf("packages: %d package(s) checked, every .deb, .rpm and Arch package of %s in %s\n", len(lines), os.Args[2], os.Args[1])
}
