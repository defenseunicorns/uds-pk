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
