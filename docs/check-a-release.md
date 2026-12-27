# Check a release

Before you use the gateway, you can check three things yourself: that this repository built the files, what is inside, and that the source code gives exactly these files.

You need the [GitHub CLI](https://cli.github.com), version 2.67 or newer, and `gh auth login`. Older versions do not fail if a signature is missing.

## Did this repository build it?

GitHub's workflow signs each file when it builds a release. There is no key that somebody could steal: the signature says which workflow, tag and commit a file comes from.

```bash
repo=kpdagrt22/mcp-oauth21-security-gateway
workflow=$repo/.github/workflows/release.yml

# The container image
gh attestation verify oci://ghcr.io/$repo:0.5.0 --repo $repo --signer-workflow $workflow

# The Helm chart
gh attestation verify oci://ghcr.io/kpdagrt22/charts/mcp-oauth21-security-gateway:0.5.0 \
  --repo $repo --signer-workflow $workflow

# An archive
gh release download v0.5.0 --repo $repo --pattern '*linux_amd64.tar.gz'
gh attestation verify mcp-gateway_0.5.0_linux_amd64.tar.gz --repo $repo --signer-workflow $workflow
```

If a file is not from there, or if somebody changed it, the command prints an error and its exit status is `1`.

A tag such as `0.5.0` can move to another image. So put the digest that you checked into your deployment, for example `ghcr.io/kpdagrt22/mcp-oauth21-security-gateway@sha256:…`. The Helm chart does this for you.

## What is inside?

From 0.5.0 on, each release has a signed list of its components (SBOM, in the format SPDX), one for the image and one for the archives. To see the one of the image:

```bash
gh attestation verify oci://ghcr.io/$repo:0.5.0 --repo $repo --signer-workflow $workflow \
  --predicate-type https://spdx.dev/Document/v2.3 --format json \
  --jq '.[0].verificationResult.statement.predicate.packages[] | .name + " " + .versionInfo'
```

The release page has the same lists as files, for your scanner: `mcp-gateway_0.5.0_image.spdx.json` and `mcp-gateway_0.5.0.spdx.json`.

## Does the source code give the same file?

A signature does not say that nobody tampered with the build itself. For that, build the file again on your computer. The result has to be the same, byte for byte. You need Git and Go:

```bash
git clone https://github.com/$repo.git
mcp-oauth21-security-gateway/scripts/rebuild-release.sh v0.5.0 mcp-gateway_0.5.0_linux_amd64.tar.gz
```

```text
b3e00475a14dbd3b96cadcd5b561c715f35bec9b07d85f056b950e3fc07f3dfb  mcp-gateway
b3e00475a14dbd3b96cadcd5b561c715f35bec9b07d85f056b950e3fc07f3dfb  mcp-gateway_0.5.0_linux_amd64/mcp-gateway
The released binary is exactly what the source code of v0.5.0 gives.
```

This works for the archives for Linux and macOS, on any operating system. The binary in the container image is built separately and is not the same file.

## How the project protects itself

- **Each change is searched** for security problems in the code ([CodeQL](../.github/workflows/codeql.yml)), known vulnerabilities in Go modules and secrets ([CI](../.github/workflows/ci.yml)). CodeQL also searches the whole code once a week.
- **OpenSSF Scorecard** rates the repository each week. [The result is public](https://scorecard.dev/viewer/?uri=github.com/kpdagrt22/mcp-oauth21-security-gateway).
- **Dependencies are fixed** to a hash, also the actions in the workflows and the images that the gateway is built with. [Dependabot](../.github/dependabot.yml) suggests new versions once a month, and security fixes at once.
- **You found a problem?** Please report it [privately](../SECURITY.md).
