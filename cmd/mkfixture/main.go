// mkfixture builds the fake home used by tests: mkfixture DIR [linux|darwin]
// It also writes DIR/planted-secrets.txt (raw FAKE values) so scripts can assert none leak.
package main

import (
	"fmt"
	"os"
	"sort"

	"snuglai-scan/internal/fixture"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: mkfixture DIR [linux|darwin]")
		os.Exit(1)
	}
	goos := "linux"
	if len(os.Args) > 2 {
		goos = os.Args[2]
	}
	p, err := fixture.Build(os.Args[1], goos)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var names []string
	for k := range p.Secrets {
		names = append(names, k)
	}
	sort.Strings(names)
	f, _ := os.Create(os.Args[1] + "/planted-secrets.txt")
	defer f.Close()
	for _, k := range names {
		fmt.Fprintln(f, p.Secrets[k])
	}
	mf, _ := os.Create(os.Args[1] + "/planted-macs.txt")
	defer mf.Close()
	for _, m := range p.MACs {
		fmt.Fprintln(mf, m)
	}
	fmt.Printf("fixture built: --home %s --sysroot %s\n", p.Home, p.SysRoot)
}
