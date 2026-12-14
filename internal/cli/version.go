package cli

import (
	"fmt"

	"github.com/shieldswarm/cli/internal/version"
	"github.com/spf13/cobra"
)

func (a *app) newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print CLI version and build metadata",
		RunE: func(_ *cobra.Command, _ []string) error {
			if a.opts.output == "json" {
				return a.writeJSON(struct {
					Version string `json:"version"`
					Commit  string `json:"commit"`
					Date    string `json:"date"`
				}{
					Version: version.Version,
					Commit:  version.Commit,
					Date:    version.Date,
				})
			}
			fmt.Fprintln(a.deps.Out, version.String())
			return nil
		},
	}
}
