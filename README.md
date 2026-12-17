# ShieldSwarm CLI

The official command-line interface for ShieldSwarm CI/CD and workspace automation.

## Installation

### Install Script (macOS & Linux)

Downloads the release archive for your OS/architecture and verifies its SHA-256 checksum against `checksums.txt`:

```sh
curl -fsSL https://raw.githubusercontent.com/shieldswarm/cli/main/install.sh | sh
```

Pin a version or choose an install directory:

```sh
curl -fsSL https://raw.githubusercontent.com/shieldswarm/cli/main/install.sh | sh -s -- -v v0.1.0 -b /usr/local/bin
```

### Prebuilt Binaries

Download the archive for your OS and architecture (`linux`, `darwin`, `windows` for `amd64` and `arm64`) from [GitHub Releases](https://github.com/shieldswarm/cli/releases), extract the `shieldswarm` binary, and move it into a directory on your `PATH` (for example `/usr/local/bin`):

```sh
# Example for macOS (Apple Silicon) — replace VERSION, OS, and ARCH as needed
VERSION="0.1.0"
curl -fsSL "https://github.com/shieldswarm/cli/releases/download/v${VERSION}/shieldswarm_${VERSION}_darwin_arm64.tar.gz" | tar -xz shieldswarm
sudo mv shieldswarm /usr/local/bin/
```

See [Releases & Verification](#releases--verification) to verify checksums and SLSA build provenance attestations.

### Container Image

Multi-arch distroless images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry:

```sh
docker pull ghcr.io/shieldswarm/cli:latest
docker run --rm ghcr.io/shieldswarm/cli:latest version
```

### From Source (Go 1.27.5+)

```sh
go install github.com/shieldswarm/cli/cmd/shieldswarm@latest
```

Verify the installation:

```sh
shieldswarm version
```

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
  --endpoint api.acme.com \
  --endpoint auth.acme.com
```

Each `--endpoint` is a public hostname, such as `api.acme.com`, with no scheme or path. Repeat the flag or separate hostnames with commas (1–20 per upload).

In **GitHub Actions** and **GitLab CI**, `--subject` and `--git-sha` are automatically inferred from CI environment variables (`GITHUB_REPOSITORY`, `GITHUB_SHA`, `CI_PROJECT_PATH`, `CI_COMMIT_SHA`) when `--subject-kind` is `repository` (default).

You can also stream from stdin using `--file -`:

```sh
syft dir:. -o cyclonedx-json | shieldswarm sbom upload \
  --file - \
  --subject github.com/acme/api \
  --endpoint api.acme.com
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
  uses: shieldswarm/sbom-action@v1
  with:
    api-key: ${{ secrets.SHIELDSWARM_API_KEY }}
    workspace: ${{ vars.SHIELDSWARM_WORKSPACE }}
    file: sbom.cdx.json
    endpoints: api.example.com
```

For a container image SBOM, set `subject-kind: image` and the image `subject`:

```yaml
- name: Upload container image SBOM
  uses: shieldswarm/sbom-action@v1
  with:
    api-key: ${{ secrets.SHIELDSWARM_API_KEY }}
    workspace: ${{ vars.SHIELDSWARM_WORKSPACE }}
    file: image.cdx.json
    subject-kind: image
    subject: ghcr.io/acme/api
    endpoints: api.example.com
```

[`shieldswarm/sbom-action`](https://github.com/shieldswarm/sbom-action) downloads a pinned CLI release, verifies its checksum, and runs the upload. See its README for all inputs and outputs.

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
    - shieldswarm sbom upload --file sbom.cdx.json --endpoint api.example.com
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
