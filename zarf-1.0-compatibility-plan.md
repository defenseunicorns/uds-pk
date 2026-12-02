# Zarf 1.0 compatibility plan

Update `uds-pk` to UDS CLI v0.42.0 and Zarf v1.0.1. Release commands support both v1alpha1 and v1beta1 packages. Package scanning continues to support v1alpha1. Pipelines where scanning is optional can explicitly skip v1beta1 packages.

## Dependency updates

- Pin `github.com/defenseunicorns/uds-cli` to v0.42.0 and `github.com/zarf-dev/zarf` to v1.0.1 in `go.mod`. Raise the Go minimum to 1.26.11 and regenerate `go.sum`. UDS CLI v0.42.0 already embeds Zarf v1.0.1, including `zarf dev`. [UDS CLI dependency versions](https://github.com/defenseunicorns/uds-cli/blob/v0.42.0/go.mod)
- Update the UDS CLI pins in `.github/actions/install-uds-cli/action.yaml` and `.github/workflows/lint.yaml`. Apply a targeted Staticcheck `SA1019` suppression for the intentional v1alpha1 Go imports. [Zarf v1alpha1 deprecation](https://github.com/zarf-dev/zarf/blob/v1.0.1/src/api/v1alpha1/package.go)

## Release support

- Keep existing release lookup locations and prefer `zarf.yaml` in those locations. This preserves the working-directory lookup used by `release check` and GitHub/GitLab release commands, including existing `--package` callers. `release update-yaml` continues to use the selected package directory.
- Fall back to `zarf.gen.yaml` in the same location. When a package has `zarf.tpl.yaml` and needs rendering, point the user to `zarf dev template`. Document how to pass the output of `uds-pk release show --version-only` to the template's version input. [Zarf package migration guide](https://docs.zarf.dev/best-practices/v1alpha1-to-v1beta1/)
- For a generated definition, `release update-yaml` checks that `metadata.version` matches the selected release version before writing any files. It updates the configured Helm charts and uses the generated package name to find matching bundle references. Apply those updates through the existing rollback path. Zarf owns the template and generated YAML. Static alpha and beta definitions continue through the existing version update path.

## Scan behavior

- Check `apiVersion` before decoding into the alpha schema. Treat an omitted version as v1alpha1. The existing scan flag `--zarf-yaml-path` selects an explicit definition. The default lookup tries `zarf.yaml`, then `zarf.gen.yaml`.
- For v1beta1, `scan images`, `scan last-released`, and `scan compare` exit nonzero with an error that names `zarf.dev/v1beta1`, before calling Grype or the registry. Beta uses image objects and `selector.flavor`, and its published SBOMs are individual OCI layers. Alpha scans continue to use image strings, `only.flavor`, and `sboms.tar`. [Zarf schema migration guide](https://docs.zarf.dev/best-practices/v1alpha1-to-v1beta1/) · [Zarf OCI SBOM layers](https://github.com/zarf-dev/zarf/blob/v1.0.1/src/pkg/zoci/pull.go)
- Document the optional CI skip in the README. Check the effective package definition's `apiVersion` and report the scan as skipped when it is `zarf.dev/v1beta1`. Required scans receive the explicit failure if invoked against beta.

## Verification and impact

- Extend existing tests for implicit and explicit alpha definitions, static beta releases, a generated beta release with both bundle formats, version mismatch before writes, and existing `--package` lookup. Cover all three beta scan errors and verify that alpha source and released scans still run.
- Run the existing Go tests, lint, and release builds with the target pins. The user's existing test entry point is `uds run test`. The targeted tests passed on the current pins. The upgraded build and tests still need verification.
- Expect a small PR. Most changes are the version pins, generated-definition fallback, scan guard, and regression tests. The Go requirement affects source builds and CI. Downstream pipelines pick up removed Zarf commands and flags when they upgrade their own UDS CLI. Operators sharing a cluster should coordinate that upgrade because older clients cannot read the package state written by Zarf 1.0. [Zarf 1.0 upgrade notes](https://docs.zarf.dev/v1.0/)
