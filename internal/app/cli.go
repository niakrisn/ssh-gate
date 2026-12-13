package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"ssh-gate/internal/config"
	"ssh-gate/internal/identity"
)

const exitConfig = 78

// Main accepts arguments without the executable name.
func Main(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 1 && args[0] == "internal-offline" {
		if out != os.Stdout || !privatePipe(os.Stdin) || !privatePipe(os.Stdout) {
			fmt.Fprintln(errOut, "offline helper requires private pipes")
			return 1
		}
		if err := identity.Offline(ctx, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(errOut, err)
			return 1
		}
		return 0
	}
	flags := flag.NewFlagSet("ssh-gate", flag.ContinueOnError)
	flags.SetOutput(errOut)
	path := flags.String("config", "/etc/ssh-gate/config.yaml", "configuration file")
	check := flags.Bool("t", false, "check configuration and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *check && flags.NArg() != 0 {
		fmt.Fprintln(errOut, "invalid command or options")
		return 2
	}
	if flags.NArg() != 0 {
		switch flags.Arg(0) {
		case "status", "sessions", "upstreams", "pki":
		default:
			fmt.Fprintln(errOut, "unknown command")
			return 2
		}
	}

	plan, err := config.Load(*path)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return exitConfig
	}
	if !*check {
		if flags.NArg() != 0 {
			err = identity.Run(ctx, plan, flags.Args(), out)
		} else {
			err = Run(ctx, plan)
		}
		if err != nil {
			// Run already logged its final status. Never retry a synchronous
			// write to a blocked service stderr after journal shutdown.
			if flags.NArg() != 0 || errOut != os.Stderr {
				fmt.Fprintln(errOut, err)
			}
			return 1
		}
		return 0
	}
	if err := config.CheckMaterials(plan); err != nil {
		if !errors.Is(err, config.ErrOptionalMaterial) {
			fmt.Fprintln(errOut, err)
			return exitConfig
		}
		fmt.Fprintln(errOut, "warning:", err)
	}
	fmt.Fprintln(out, "configuration OK")
	return 0
}

// The Linux helper receives two anonymous pipes from identity.callOffline.
// Never read a terminal, user-supplied path or named FIFO as the request.
func privatePipe(f *os.File) bool {
	link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	return err == nil && strings.HasPrefix(link, "pipe:[")
}
