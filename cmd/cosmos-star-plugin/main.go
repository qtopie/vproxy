package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/qtopie/cosmos-plugin-sdk/pluginsdk"
	vlink "github.com/qtopie/vproxy/internal"
)

func main() {
	setupFlag := flag.Bool("setup", false, "grant Linux transparent proxy capabilities and cgroup permissions (requires root)")
	flag.Parse()

	if *setupFlag {
		if err := vlink.RunLinuxPrivilegeSetup(); err != nil {
			fmt.Fprintf(os.Stderr, "cosmos-star-plugin setup failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("cosmos-star-plugin: privileges setup completed.")
		return
	}

	pluginsdk.Serve(vlink.NewVProxyPlugin())
}
