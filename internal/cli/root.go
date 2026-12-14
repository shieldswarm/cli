package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shieldswarm/cli/internal/api"
	"github.com/spf13/cobra"
)

const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

// UsageError marks invalid flags or arguments so main exits with ExitUsage (2).
type UsageError struct {
	Err error
}

func (e UsageError) Error() string { return e.Err.Error() }
func (e UsageError) Unwrap() error { return e.Err }

func usageErrorf(format string, args ...any) error {
	return UsageError{Err: fmt.Errorf(format, args...)}
}

// Deps bundles injectable streams, environment lookup, and API client factory.
type Deps struct {
	In           io.Reader
	Out          io.Writer
	ErrOut       io.Writer
	Getenv       func(string) string
	NewAPIClient func(controlPlaneURL string) (*api.Client, error)
}

// DefaultDeps returns production CLI dependencies wired to stdio and os.Getenv.
func DefaultDeps() Deps {
	return Deps{
		In:           os.Stdin,
		Out:          os.Stdout,
		ErrOut:       os.Stderr,
		Getenv:       os.Getenv,
		NewAPIClient: func(controlPlaneURL string) (*api.Client, error) { return api.NewClient(controlPlaneURL) },
	}
}

type globalOptions struct {
	apiURL      string
	workspace   string
	apiKeyStdin bool
	output      string
	timeout     time.Duration
}

type app struct {
	deps Deps
	opts globalOptions
}

// NewRootCmd constructs the root shieldswarm Cobra command tree.
func NewRootCmd(deps Deps) *cobra.Command {
	if deps.In == nil {
		deps.In = os.Stdin
	}
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.ErrOut == nil {
		deps.ErrOut = os.Stderr
	}
	if deps.Getenv == nil {
		deps.Getenv = os.Getenv
	}
	if deps.NewAPIClient == nil {
		deps.NewAPIClient = func(controlPlaneURL string) (*api.Client, error) { return api.NewClient(controlPlaneURL) }
	}

	a := &app{deps: deps}
	defaultAPIURL := strings.TrimSpace(deps.Getenv("SHIELDSWARM_API_URL"))
	if defaultAPIURL == "" {
		defaultAPIURL = api.DefaultControlPlaneURL
	}

	root := &cobra.Command{
		Use:           "shieldswarm",
		Short:         "ShieldSwarm CLI for CI/CD and workspace automation",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			switch a.opts.output {
			case "text", "json":
			default:
				return usageErrorf("invalid --output %q: expected \"text\" or \"json\"", a.opts.output)
			}
			if a.opts.timeout <= 0 {
				return usageErrorf("invalid --timeout %s: must be positive", a.opts.timeout)
			}
			return nil
		},
	}
	root.SetIn(deps.In)
	root.SetOut(deps.Out)
	root.SetErr(deps.ErrOut)

	flags := root.PersistentFlags()
	flags.StringVar(&a.opts.apiURL, "api-url", defaultAPIURL, "ShieldSwarm Control Plane URL (env: SHIELDSWARM_API_URL)")
	flags.StringVar(&a.opts.workspace, "workspace", strings.TrimSpace(deps.Getenv("SHIELDSWARM_WORKSPACE")), "Workspace UUID or workspaces/<uuid> (env: SHIELDSWARM_WORKSPACE)")
	flags.BoolVar(&a.opts.apiKeyStdin, "api-key-stdin", false, "Read the ShieldSwarm API key from stdin instead of SHIELDSWARM_API_KEY")
	flags.StringVarP(&a.opts.output, "output", "o", "text", "Output format: text or json")
	flags.DurationVar(&a.opts.timeout, "timeout", 60*time.Second, "Timeout for the command")

	root.AddCommand(
		a.newVersionCmd(),
		a.newAuthCmd(),
		a.newSBOMCmd(),
	)
	return root
}

// Run executes the CLI with args and returns the process exit code.
func Run(ctx context.Context, args []string, deps Deps) int {
	cmd := NewRootCmd(deps)
	cmd.SetArgs(args)
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(deps.ErrOut, "Error: %s\n", err)
		var usageErr UsageError
		if errors.As(err, &usageErr) {
			return ExitUsage
		}
		return ExitError
	}
	return ExitOK
}

func (a *app) resolveAPIKey(stdinReserved bool) (string, error) {
	if a.opts.apiKeyStdin {
		if stdinReserved {
			return "", usageErrorf("cannot use --api-key-stdin when reading SBOM from stdin (-); set SHIELDSWARM_API_KEY instead")
		}
		raw, err := io.ReadAll(io.LimitReader(a.deps.In, 4096))
		if err != nil {
			return "", fmt.Errorf("read API key from stdin: %w", err)
		}
		key := strings.TrimSpace(string(raw))
		if key == "" {
			return "", usageErrorf("API key from stdin is empty")
		}
		return key, nil
	}
	key := strings.TrimSpace(a.deps.Getenv("SHIELDSWARM_API_KEY"))
	if key == "" {
		return "", usageErrorf("API key is required (set SHIELDSWARM_API_KEY or pass --api-key-stdin)")
	}
	return key, nil
}

func (a *app) exchange(ctx context.Context, stdinReserved bool) (*api.Client, string, api.Bootstrap, error) {
	workspace, err := api.NormalizeWorkspace(a.opts.workspace)
	if err != nil {
		return nil, "", api.Bootstrap{}, UsageError{Err: err}
	}
	apiKey, err := a.resolveAPIKey(stdinReserved)
	if err != nil {
		return nil, "", api.Bootstrap{}, err
	}
	client, err := a.deps.NewAPIClient(a.opts.apiURL)
	if err != nil {
		return nil, "", api.Bootstrap{}, UsageError{Err: err}
	}
	bootstrap, err := client.ExchangeAPIKey(ctx, workspace, apiKey)
	if err != nil {
		return nil, "", api.Bootstrap{}, err
	}
	return client, workspace, bootstrap, nil
}

func (a *app) writeJSON(v any) error {
	enc := json.NewEncoder(a.deps.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
