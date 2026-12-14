package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

func (a *app) newAuthCmd() *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Inspect and verify ShieldSwarm authentication",
	}
	authCmd.AddCommand(a.newAuthStatusCmd())
	return authCmd
}

func (a *app) newAuthStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Verify credentials and show resolved Data Zone and capabilities",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), a.opts.timeout)
			defer cancel()

			_, workspace, bootstrap, err := a.exchange(ctx, false)
			if err != nil {
				return err
			}

			// Never include access_token in output.
			summary := struct {
				Workspace       string   `json:"workspace"`
				APIOrigin       string   `json:"api_origin"`
				ContractVersion string   `json:"contract_version"`
				ExpiresAt       string   `json:"expires_at"`
				Capabilities    []string `json:"capabilities"`
			}{
				Workspace:       workspace,
				APIOrigin:       bootstrap.APIOrigin,
				ContractVersion: bootstrap.ContractVersion,
				ExpiresAt:       bootstrap.ExpiresAt,
				Capabilities:    bootstrap.Capabilities,
			}

			if a.opts.output == "json" {
				return a.writeJSON(summary)
			}
			fmt.Fprintf(a.deps.Out, "Authenticated\n")
			fmt.Fprintf(a.deps.Out, "  Workspace:    %s\n", summary.Workspace)
			fmt.Fprintf(a.deps.Out, "  Data Zone:    %s\n", summary.APIOrigin)
			fmt.Fprintf(a.deps.Out, "  Expires at:   %s\n", summary.ExpiresAt)
			if len(summary.Capabilities) > 0 {
				fmt.Fprintf(a.deps.Out, "  Capabilities: %s\n", strings.Join(summary.Capabilities, ", "))
			} else {
				fmt.Fprintf(a.deps.Out, "  Capabilities: (none)\n")
			}
			return nil
		},
	}
}
