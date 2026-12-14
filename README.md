# ShieldSwarm CLI

The official command-line interface for ShieldSwarm CI/CD and workspace automation.

## Authentication

Create a least-privilege **Service Account** in **Workspace settings › Service accounts** (for SBOM uploads, grant `SBOMs: Write`), generate an API key (`ssw_sa_…`), and expose it via environment variable:

```sh
export SHIELDSWARM_API_KEY="ssw_sa_..."
export SHIELDSWARM_WORKSPACE="<workspace-uuid>"
```

Verify credentials and see the resolved Data Zone and capabilities:

```sh
shieldswarm auth status
```

The CLI exchanges your API key at the ShieldSwarm Control Plane (`https://app.shieldswarm.com` by default, override with `--api-url` / `SHIELDSWARM_API_URL`) for a short-lived regional token and sends SBOM payloads directly to your workspace's Regional Data Zone.

## Commands

### `shieldswarm sbom upload`

Uploads a CycloneDX JSON (1.4–1.7) or SPDX JSON (2.2–2.3) SBOM. Uncompressed JSON is automatically gzip-compressed before upload to stay within the 3,000,000-byte wire limit.

```sh
shieldswarm sbom upload \
  --file sbom.cdx.json \
  --subject github.com/acme/api \
  --hostname api.acme.com
```

In **GitHub Actions** and **GitLab CI**, `--subject` and `--git-sha` are automatically inferred from CI environment variables (`GITHUB_REPOSITORY`, `GITHUB_SHA`, `CI_PROJECT_PATH`, `CI_COMMIT_SHA`) when `--subject-kind` is `repository` (default).

You can also stream from stdin using `--file -`:

```sh
syft dir:. -o cyclonedx-json | shieldswarm sbom upload \
  --file - \
  --subject github.com/acme/api \
  --hostname api.acme.com
```

### `shieldswarm sbom list`

Lists uploaded SBOMs in a workspace (optionally filtered by `--subject`):

```sh
shieldswarm sbom list --subject github.com/acme/api
shieldswarm sbom list --output json
```

### `shieldswarm auth status`

Verifies your API key and displays the workspace, regional Data Zone origin, token expiry, and granted capabilities (never prints secrets or access tokens).

## CI Examples

### GitHub Actions

```yaml
- name: Generate SBOM
  uses: anchore/sbom-action@v0
  with:
    format: cyclonedx-json
    output-file: sbom.cdx.json

- name: Upload SBOM to ShieldSwarm
  env:
    SHIELDSWARM_API_KEY: ${{ secrets.SHIELDSWARM_API_KEY }}
    SHIELDSWARM_WORKSPACE: ${{ vars.SHIELDSWARM_WORKSPACE }}
  run: |
    shieldswarm sbom upload \
      --file sbom.cdx.json \
      --hostname api.example.com
```

### GitLab CI

```yaml
upload_sbom:
  stage: test
  image:
    name: ghcr.io/shieldswarm/cli:latest
    entrypoint: [""]
  variables:
    SHIELDSWARM_WORKSPACE: "<workspace-uuid>"
  script:
    - shieldswarm sbom upload --file sbom.cdx.json --hostname api.example.com
```

*(Configure `SHIELDSWARM_API_KEY` as a masked CI/CD variable in GitLab.)*

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime or API error |
| `2` | Invalid flags, arguments, or input file |

## Releases & Verification

Tagged releases (`v*`) publish:
- Static binaries (`linux`, `darwin`, `windows` for `amd64` and `arm64`) plus `checksums.txt` on GitHub Releases.
- Multi-arch distroless container images (`linux/amd64`, `linux/arm64`) at `ghcr.io/shieldswarm/cli`.
- GitHub Artifact Attestations (SLSA build provenance) for both release archives and container digests, verifiable with `gh attestation verify`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
