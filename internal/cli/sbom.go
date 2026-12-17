package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/shieldswarm/cli/internal/api"
	"github.com/shieldswarm/cli/internal/ci"
	"github.com/shieldswarm/cli/internal/sbom"
	"github.com/spf13/cobra"
)

func (a *app) newSBOMCmd() *cobra.Command {
	sbomCmd := &cobra.Command{
		Use:   "sbom",
		Short: "Upload and inspect software bills of materials (SBOMs)",
	}
	sbomCmd.AddCommand(
		a.newSBOMUploadCmd(),
		a.newSBOMListCmd(),
	)
	return sbomCmd
}

func (a *app) newSBOMUploadCmd() *cobra.Command {
	var (
		filePath    string
		subjectKind string
		subjectKey  string
		gitSHA      string
		endpoints   []string
		requestID   string
	)

	cmd := &cobra.Command{
		Use:   "upload",
		Short: "Upload a CycloneDX or SPDX JSON SBOM to ShieldSwarm",
		Long: strings.TrimSpace(`
Upload a CycloneDX JSON (1.4-1.7) or SPDX JSON (2.2-2.3) SBOM to your
workspace's ShieldSwarm Data Zone.

Uncompressed JSON files are automatically gzip-compressed before upload to stay
within the 3,000,000-byte wire limit. In GitHub Actions and GitLab CI, --subject
and --git-sha are automatically inferred from CI environment variables when not
specified.
`),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(filePath) == "" {
				return usageErrorf("SBOM file path is required (pass --file sbom.cdx.json or --file - for stdin)")
			}

			detected := ci.Detect(a.deps.Getenv)
			kind := strings.TrimSpace(subjectKind)
			if kind == "" {
				kind = "repository"
			}
			key := strings.TrimSpace(subjectKey)
			if key == "" && kind == "repository" && detected.SubjectKey != "" {
				key = detected.SubjectKey
			}
			normKind, normKey, err := sbom.NormalizeSubject(kind, key)
			if err != nil {
				return UsageError{Err: err}
			}

			shaInput := strings.TrimSpace(gitSHA)
			if shaInput == "" && detected.GitSHA != "" {
				shaInput = detected.GitSHA
			}
			normSHA, err := sbom.NormalizeGitSHA(shaInput)
			if err != nil {
				return UsageError{Err: err}
			}

			normEndpoints, err := sbom.NormalizeEndpoints(endpoints)
			if err != nil {
				return UsageError{Err: err}
			}

			normReqID, err := sbom.NormalizeRequestID(requestID)
			if err != nil {
				return UsageError{Err: err}
			}

			prepared, err := sbom.ReadAndPrepare(filePath, a.deps.In)
			if err != nil {
				return UsageError{Err: err}
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), a.opts.timeout)
			defer cancel()

			client, _, bootstrap, err := a.exchange(ctx, filePath == "-")
			if err != nil {
				return err
			}
			if !slices.Contains(bootstrap.Capabilities, "sboms.write") {
				return fmt.Errorf("credential lacks the sboms.write capability for this workspace (granted: %s)", strings.Join(bootstrap.Capabilities, ", "))
			}

			result, err := client.UploadSBOM(ctx, bootstrap, api.UploadSBOMRequest{
				RequestID: normReqID,
				Subject:   api.SBOMSubject{Kind: normKind, Key: normKey},
				GitSHA:    normSHA,
				Document:  prepared.Data,
				Hostnames: normEndpoints,
			})
			if err != nil {
				return err
			}

			if a.opts.output == "json" {
				return a.writeJSON(struct {
					RequestID string               `json:"request_id"`
					WireBytes int                  `json:"wire_bytes"`
					Upload    api.UploadSBOMResult `json:"upload"`
				}{
					RequestID: normReqID,
					WireBytes: prepared.WireSize,
					Upload:    result,
				})
			}

			doc := result.SBOM
			fmt.Fprintf(a.deps.Out, "Uploaded SBOM %s\n", doc.ID)
			fmt.Fprintf(a.deps.Out, "  Subject:       %s (%s)\n", doc.Subject.Key, doc.Subject.Kind)
			if doc.GitSHA != "" {
				fmt.Fprintf(a.deps.Out, "  Git SHA:       %s\n", doc.GitSHA)
			}
			fmt.Fprintf(a.deps.Out, "  Format:        %s %s\n", doc.Format, doc.SpecVersion)
			fmt.Fprintf(a.deps.Out, "  Components:    %d (%d unidentified)\n", doc.Components, doc.UnidentifiedComponents)
			fmt.Fprintf(a.deps.Out, "  Open findings: %d\n", result.OpenFindings)
			fmt.Fprintf(a.deps.Out, "  Endpoints:     %s\n", strings.Join(doc.Hostnames, ", "))
			fmt.Fprintf(a.deps.Out, "  Current:       %t\n", doc.Current)
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVarP(&filePath, "file", "f", "", "Path to CycloneDX or SPDX JSON SBOM file (use - for stdin)")
	flags.StringVar(&subjectKind, "subject-kind", "repository", "Subject kind: repository or image")
	flags.StringVar(&subjectKey, "subject", "", "Subject key without tag or digest, e.g. github.com/acme/api (auto-detected in CI)")
	flags.StringVar(&gitSHA, "git-sha", "", "40- or 64-character hex commit SHA (auto-detected in CI)")
	flags.StringSliceVarP(&endpoints, "endpoint", "e", nil, "Public hostname served by this software, e.g. api.example.com, with no scheme or path (repeatable or comma-separated, 1-20)")
	flags.StringVar(&requestID, "request-id", "", "Optional UUID idempotency key (auto-generated if omitted)")
	return cmd
}

func (a *app) newSBOMListCmd() *cobra.Command {
	var (
		subjectKind string
		subjectKey  string
		pageSize    int32
		pageToken   string
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List uploaded SBOMs in a workspace",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var subject *api.SBOMSubject
			if strings.TrimSpace(subjectKey) != "" {
				normKind, normKey, err := sbom.NormalizeSubject(subjectKind, subjectKey)
				if err != nil {
					return UsageError{Err: err}
				}
				subject = &api.SBOMSubject{Kind: normKind, Key: normKey}
			}
			if pageSize < 0 || pageSize > 100 {
				return usageErrorf("invalid --page-size %d: must be between 0 and 100", pageSize)
			}

			ctx, cancel := context.WithTimeout(cmd.Context(), a.opts.timeout)
			defer cancel()

			client, _, bootstrap, err := a.exchange(ctx, false)
			if err != nil {
				return err
			}
			if !slices.Contains(bootstrap.Capabilities, "sboms.read") && !slices.Contains(bootstrap.Capabilities, "assets.read") {
				return fmt.Errorf("credential lacks sboms.read or assets.read capability for this workspace")
			}

			page, err := client.ListSBOMs(ctx, bootstrap, api.ListSBOMsRequest{
				Subject:   subject,
				PageSize:  pageSize,
				PageToken: pageToken,
			})
			if err != nil {
				return err
			}

			if a.opts.output == "json" {
				return a.writeJSON(page)
			}
			if len(page.Items) == 0 {
				fmt.Fprintln(a.deps.Out, "No SBOMs found.")
				return nil
			}
			tw := tabwriter.NewWriter(a.deps.Out, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSUBJECT\tFORMAT\tCOMPONENTS\tCURRENT\tENDPOINTS")
			for _, item := range page.Items {
				fmt.Fprintf(tw, "%s\t%s\t%s %s\t%d\t%t\t%s\n",
					item.ID,
					item.Subject.Key,
					item.Format,
					item.SpecVersion,
					item.Components,
					item.Current,
					strings.Join(item.Hostnames, ","),
				)
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			if page.NextPageToken != "" {
				fmt.Fprintf(a.deps.Out, "\nNext page token: %s\n", page.NextPageToken)
			}
			return nil
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&subjectKind, "subject-kind", "repository", "Subject kind filter (used with --subject): repository or image")
	flags.StringVar(&subjectKey, "subject", "", "Filter to a specific subject key, e.g. github.com/acme/api")
	flags.Int32Var(&pageSize, "page-size", 25, "Number of SBOMs to return (1-100)")
	flags.StringVar(&pageToken, "page-token", "", "Cursor token for the next page")
	return cmd
}
