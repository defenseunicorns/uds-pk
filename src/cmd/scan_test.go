// Copyright 2025-2026 Defense Unicorns
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Defense-Unicorns-Commercial

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseZarfYamlForScan(t *testing.T) {
	cases := map[string]string{
		"v1alpha1": `metadata: {name: example}
components:
  - name: upstream
    only: {flavor: upstream}
    images: [example.test/example:1.2.3]
  - name: shared
    images: [example.test/shared:1.2.3]
`,
		"v1beta1": `apiVersion: zarf.dev/v1beta1
kind: ZarfPackageConfig
metadata: {name: example}
components:
  - name: upstream
    selector: {flavor: upstream}
    images: [{name: 'example.test/example:1.2.3'}]
  - name: shared
    images: [{name: 'example.test/shared:1.2.3'}]
`,
	}
	for version, definition := range cases {
		t.Run(version, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "zarf.yaml")
			require.NoError(t, os.WriteFile(file, []byte(definition), 0600))
			pkg, err := parseZarfYaml(&CommonScanOptions{ZarfYamlLocation: file})
			require.NoError(t, err)
			require.Equal(t, scanPackage{
				name:           "example",
				imagesByFlavor: map[string][]string{"upstream": {"example.test/example:1.2.3"}},
			}, pkg)
		})
	}
}

func TestParseZarfV1Beta1CollectsImagesFromBothArchitectures(t *testing.T) {
	const arm64 = "example.test/example:1.2.3@sha256:49fe35621b5260b4c9a965d30a69c4408be9faef92c1daa865c56ce8f90fde10"
	const amd64 = "example.test/example:1.2.3@sha256:e5e4a6542d3d679d65f69418d9f3a251ab6798aacce4a8fb98576f73e13fb101"
	const shared = "example.test/sidecar:1.2.3"
	const definition = "apiVersion: zarf.dev/v1beta1\n" + `kind: ZarfPackageConfig
metadata: {name: example}
components:
  - name: example
    selector: {architecture: amd64, flavor: upstream}
    images: [{name: '` + amd64 + `'}, {name: '` + shared + `'}]
  - name: example
    selector: {architecture: arm64, flavor: upstream}
    images: [{name: '` + arm64 + `'}, {name: '` + shared + `'}]
`
	file := filepath.Join(t.TempDir(), "zarf.yaml")
	require.NoError(t, os.WriteFile(file, []byte(definition), 0600))
	pkg, err := parseZarfYaml(&CommonScanOptions{ZarfYamlLocation: file})
	require.NoError(t, err)
	require.Equal(t, []string{amd64, shared, arm64}, pkg.imagesByFlavor["upstream"])
}
