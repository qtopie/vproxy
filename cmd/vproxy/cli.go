package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	vlink "github.com/qtopie/vproxy/internal"
	"github.com/spf13/cobra"
)

type cliOptions struct {
	configPath  string
	verbose     bool
	httpAddr    string
	localSocks  int
	localTrans  int
	useTun      bool
	showVersion bool
}

type cliDeps struct {
	version func()
	connect func(host, port, proxyAddr string) error
	status  func(opts *cliOptions) error
	clean   func(opts *cliOptions) error
	stop    func(opts *cliOptions) error
	initCmd func(opts *cliOptions) error
	start   func(opts *cliOptions) error
	wrapper func(opts *cliOptions, args []string) error
}

var builtInSubcommands = map[string]bool{
	"version":        true,
	"connect":        true,
	"status":         true,
	"clean":          true,
	"stop":           true,
	"init":           true,
	"start":          true,
	"help":           true,
	"completion":     true,
	"__complete":     true,
	"__completeNoDesc": true,
}

var legacySingleDashFlags = map[string]string{
	"-config":  "--config",
	"-http":    "--http",
	"-socks":   "--socks",
	"-trans":   "--trans",
	"-tun":     "--tun",
	"-version": "--version",
}

var valueFlags = map[string]bool{
	"-c":       true,
	"--config": true,
	"--http":   true,
	"--socks":  true,
	"--trans":  true,
}

var boolFlags = map[string]bool{
	"-v":        true,
	"--verbose": true,
	"--tun":     true,
	"-V":        true,
	"--version": true,
	"-h":        true,
	"--help":    true,
}

// normalizeLegacyArgs converts legacy single-dash multi-letter flags (e.g. -tun, -http)
// to GNU double-dash flags before Cobra/pflag parsing, stopping at `--` or any external
// wrapper command so wrapped command arguments are never altered.
func normalizeLegacyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	expectValue := false

	for i, arg := range args {
		if expectValue {
			out = append(out, arg)
			expectValue = false
			continue
		}

		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}

		if strings.HasPrefix(arg, "-") {
			norm := arg
			name, val, hasEq := strings.Cut(arg, "=")
			if mapped, ok := legacySingleDashFlags[name]; ok {
				if hasEq {
					norm = mapped + "=" + val
				} else {
					norm = mapped
				}
			}
			out = append(out, norm)

			flagName, _, hasEqNorm := strings.Cut(norm, "=")
			if !hasEqNorm && valueFlags[flagName] {
				expectValue = true
			}
			continue
		}

		out = append(out, arg)
		if !builtInSubcommands[arg] {
			out = append(out, args[i+1:]...)
			break
		}
	}

	return out
}

// splitWrapperArgs separates vproxy flags from an external wrapper command invocation.
// It expects args to have already been normalized by normalizeLegacyArgs.
func splitWrapperArgs(args []string) (vproxyArgs []string, wrapperArgs []string, isWrapper bool) {
	expectValue := false

	for i, arg := range args {
		if expectValue {
			expectValue = false
			continue
		}

		if arg == "--" {
			if i+1 < len(args) {
				return args[:i], args[i+1:], true
			}
			return args[:i], nil, false
		}

		if strings.HasPrefix(arg, "-") {
			flagName, _, hasEq := strings.Cut(arg, "=")
			if valueFlags[flagName] {
				if !hasEq {
					expectValue = true
				}
				continue
			}
			if boolFlags[flagName] {
				continue
			}
			// Unknown flag before any command: let Cobra report the error.
			return args, nil, false
		}

		if builtInSubcommands[arg] {
			return args, nil, false
		}
		return args[:i], args[i:], true
	}

	return args, nil, false
}

func parseServerHTTPPort(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 8118, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 {
		return 0, fmt.Errorf("invalid --http port %q: must be an integer between 0 and 65535", raw)
	}
	return port, nil
}

func newRootCmd(opts *cliOptions, deps cliDeps) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "vproxy [options] <command> [args...]",
		Short: "Transparent & local proxy router with command wrapper",
		Long: `vproxy is a transparent and local proxy daemon with rule-based routing,
L7 HTTP/HTTPS rewriting, and a transparent command wrapper (<cmd> [args...]).`,
		SilenceUsage: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			if opts.verbose {
				vlink.SetVerbose(true)
			}
			if opts.useTun {
				_ = os.Setenv("VP_USE_TUN", "1")
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.showVersion {
				if deps.version != nil {
					deps.version()
				}
				return nil
			}
			return cmd.Help()
		},
	}

	pf := rootCmd.PersistentFlags()
	pf.StringVarP(&opts.configPath, "config", "c", "vproxy.json", "path to config file")
	pf.BoolVarP(&opts.verbose, "verbose", "v", false, "verbose mode")
	pf.StringVar(&opts.httpAddr, "http", "8118", "local HTTP proxy port (or host:port / URL for connect)")
	pf.IntVar(&opts.localSocks, "socks", 0, "local SOCKS5 proxy port (default: 0, disabled)")
	pf.IntVar(&opts.localTrans, "trans", 10080, "local transparent proxy port")
	pf.BoolVar(&opts.useTun, "tun", false, "enable TUN mode (Linux only)")

	rootCmd.Flags().BoolVarP(&opts.showVersion, "version", "V", false, "display version information and exit")

	rootCmd.AddCommand(
		&cobra.Command{
			Use:   "version",
			Short: "Display version information",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.version != nil {
					deps.version()
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "connect <host> <port>",
			Short: "Bridge stdin/stdout over HTTP CONNECT (for SSH ProxyCommand)",
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				host := strings.TrimSpace(args[0])
				port := strings.TrimSpace(args[1])
				if host == "" || port == "" {
					return fmt.Errorf("host and port must not be empty")
				}
				httpChanged := cmd.Flag("http").Changed
				proxyAddr := resolveConnectProxyAddrFromFlag(opts.httpAddr, httpChanged, os.Getenv("VPROXY_HTTP_ADDR"))
				if deps.connect != nil {
					return deps.connect(host, port, proxyAddr)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "status",
			Short: "Display current server status",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.status != nil {
					return deps.status(opts)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "clean",
			Short: "Clean up environment and stop daemon (requires elevation)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.clean != nil {
					return deps.clean(opts)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "stop",
			Short: "Stop the background daemon",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.stop != nil {
					return deps.stop(opts)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "init",
			Short: "Perform privileged setup and start background daemon",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.initCmd != nil {
					return deps.initCmd(opts)
				}
				return nil
			},
		},
		&cobra.Command{
			Use:   "start",
			Short: "Run vproxy server in foreground (includes Web UI)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				if deps.start != nil {
					return deps.start(opts)
				}
				return nil
			},
		},
	)

	return rootCmd
}

func executeCLI(rawArgs []string, deps cliDeps, stdout, stderr io.Writer) error {
	normArgs := normalizeLegacyArgs(rawArgs)
	vproxyArgs, wrapperArgs, isWrapper := splitWrapperArgs(normArgs)

	opts := &cliOptions{}
	rootCmd := newRootCmd(opts, deps)
	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)

	if isWrapper {
		if err := rootCmd.ParseFlags(vproxyArgs); err != nil {
			return err
		}
		if help, _ := rootCmd.Flags().GetBool("help"); help {
			return rootCmd.Help()
		}
		if opts.showVersion {
			if deps.version != nil {
				deps.version()
			}
			return nil
		}
		if opts.verbose {
			vlink.SetVerbose(true)
		}
		if opts.useTun {
			_ = os.Setenv("VP_USE_TUN", "1")
		}
		if deps.wrapper != nil {
			return deps.wrapper(opts, wrapperArgs)
		}
		return nil
	}

	rootCmd.SetArgs(normArgs)
	return rootCmd.Execute()
}
