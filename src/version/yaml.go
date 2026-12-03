// Copyright 2024-2026 Defense Unicorns
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Defense-Unicorns-Commercial

package version

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	uds "github.com/defenseunicorns/uds-cli/pkg/legacy/types"
	"github.com/defenseunicorns/uds-pk/src/types"
	"github.com/defenseunicorns/uds-pk/src/utils"
	goyaml "github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	yamlParser "github.com/goccy/go-yaml/parser"
	"github.com/zarf-dev/zarf/src/api/v1alpha1"
	"github.com/zarf-dev/zarf/src/api/v1beta1"
)

type chartMetadata struct {
	Version    *string `yaml:"version"`
	AppVersion *string `yaml:"appVersion"`
}

type fileUpdate struct {
	path    string
	label   string
	version string
	content []byte
	mode    os.FileMode
}

func UpdateYamls(flavor types.Flavor, path, releaseDir string, charts []types.Chart, allowMissingBundle bool) error {
	zarfUpdate, packageName, err := prepareZarfYamlUpdate(flavor, releaseDir, path)
	if err != nil {
		return err
	}

	chartUpdates, err := prepareChartUpdates(flavor, releaseDir, charts)
	if err != nil {
		return err
	}

	bundleUpdates, err := prepareBundleUpdates(flavor, releaseDir, packageName, allowMissingBundle)
	if err != nil {
		return err
	}

	updates := make([]fileUpdate, 0, len(chartUpdates)+len(bundleUpdates)+1)
	if zarfUpdate != nil {
		updates = append(updates, *zarfUpdate)
	}
	updates = append(updates, bundleUpdates...)
	updates = append(updates, chartUpdates...)

	err = writeUpdatesWithRollback(updates)
	if err != nil {
		return err
	}

	for _, update := range updates {
		fmt.Printf("Updated %s with version %s\n", update.label, update.version)
	}

	return nil
}

func prepareChartUpdates(flavor types.Flavor, releaseDir string, charts []types.Chart) ([]fileUpdate, error) {
	updates := make([]fileUpdate, 0, len(charts))
	for _, chart := range charts {
		version := chart.Version
		if chart.VersionFromFlavor {
			version = flavor.Version
		}
		chartPath := filepath.Join(releaseDir, chart.Path, "Chart.yaml")
		data, mode, err := readFileWithMode(chartPath)
		if err != nil {
			return nil, fmt.Errorf("read chart %s: %w", chartPath, err)
		}

		var metadata chartMetadata
		err = goyaml.Unmarshal(data, &metadata)
		if err != nil {
			return nil, fmt.Errorf("parse chart %s: %w", chartPath, err)
		}
		if metadata.Version == nil {
			content := string(data)
			if !strings.HasSuffix(content, "\n") {
				content += "\n"
			}
			data = []byte(content + "version: " + version + "\n")
		}

		file, err := yamlParser.ParseBytes(data, yamlParser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse chart %s: %w", chartPath, err)
		}
		err = replaceChartValue(file, "$.version", version)
		if err != nil {
			return nil, fmt.Errorf("update chart %s: %w", chartPath, err)
		}
		var out string
		if chart.UpdateAppVersion && metadata.AppVersion == nil {
			out = file.String()
			if !strings.HasSuffix(out, "\n") {
				out += "\n"
			}
			out += "appVersion: " + flavor.Version + "\n"
		} else {
			if chart.UpdateAppVersion {
				err = replaceChartValue(file, "$.appVersion", flavor.Version)
				if err != nil {
					return nil, fmt.Errorf("update chart %s: %w", chartPath, err)
				}
			}
			out = file.String()
		}

		updates = append(updates, fileUpdate{path: chartPath, label: chartPath, version: version, content: []byte(out), mode: mode})
	}

	return updates, nil
}

func replaceChartValue(file *ast.File, path, value string) error {
	chartPath, err := goyaml.PathString(path)
	if err != nil {
		return err
	}
	return chartPath.ReplaceWithReader(file, strings.NewReader(value))
}

func UpdateBundleYAML(bundle types.Bundle, releaseDir string) error {
	// TODO: Validate bundle paths like chart paths so absolute or parent-relative paths cannot escape releaseDir.
	var updates []fileUpdate
	for _, filename := range []string{"bundle.uds.hcl", "uds-bundle.yaml"} {
		bundlePath := filepath.Join(releaseDir, bundle.Path, filename)
		data, mode, err := readFileWithMode(bundlePath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read bundle %s: %w", bundlePath, err)
		}
		if filename == "bundle.uds.hcl" {
			data, err = replaceBundleMetadataVersion(data, bundlePath, bundle.Version)
		} else {
			var udsBundle uds.UDSBundle
			err = goyaml.Unmarshal(data, &udsBundle)
			if err == nil {
				udsBundle.Metadata.Version = bundle.Version
				data, err = goyaml.Marshal(udsBundle)
			}
		}
		if err != nil {
			return fmt.Errorf("update bundle %s: %w", bundlePath, err)
		}
		updates = append(updates, fileUpdate{path: bundlePath, label: filename, version: bundle.Version, content: data, mode: mode})
	}
	if len(updates) == 0 {
		return fmt.Errorf("read bundle: neither bundle.uds.hcl nor uds-bundle.yaml exists in %s", filepath.Join(releaseDir, bundle.Path))
	}
	if err := writeUpdatesWithRollback(updates); err != nil {
		return err
	}
	for _, update := range updates {
		fmt.Printf("Updated %s with version %s\n", update.label, update.version)
	}
	return nil
}

func prepareZarfYamlUpdate(flavor types.Flavor, releaseDir, path string) (*fileUpdate, string, error) {
	zarfPath, data, err := utils.ReadPackageDefinition(filepath.Join(releaseDir, path))
	if err != nil {
		return nil, "", err
	}
	pkg, err := utils.ParsePackage(data)
	if err != nil {
		return nil, "", fmt.Errorf("parse zarf %s: %w", zarfPath, err)
	}
	var packageName string
	var packageVersion *string
	switch pkg := pkg.(type) {
	case *v1alpha1.ZarfPackage:
		packageName = pkg.Metadata.Name
		packageVersion = &pkg.Metadata.Version
	case *v1beta1.Package:
		packageName = pkg.Metadata.Name
		packageVersion = &pkg.Metadata.Version
	default:
		return nil, "", fmt.Errorf("unsupported Zarf package type %T", pkg)
	}
	if filepath.Base(zarfPath) == "zarf.gen.yaml" {
		if *packageVersion != flavor.Version {
			return nil, "", fmt.Errorf("generated Zarf definition %s has metadata.version %q, expected %q (rerun zarf dev template with the selected release version)", zarfPath, *packageVersion, flavor.Version)
		}
		return nil, packageName, nil
	}

	info, err := os.Stat(zarfPath)
	if err != nil {
		return nil, "", fmt.Errorf("read zarf %s: %w", zarfPath, err)
	}
	*packageVersion = flavor.Version
	data, err = goyaml.Marshal(pkg)
	if err != nil {
		return nil, packageName, fmt.Errorf("marshal zarf %s: %w", zarfPath, err)
	}

	return &fileUpdate{
		path:    zarfPath,
		label:   "zarf.yaml",
		version: flavor.Version,
		content: data,
		mode:    info.Mode(),
	}, packageName, nil
}

func prepareLegacyBundleUpdate(flavor types.Flavor, releaseDir, packageName string, allowMissingBundle bool) (*fileUpdate, error) {
	var bundle uds.UDSBundle
	bundlePath := filepath.Join(releaseDir, "bundle", "uds-bundle.yaml")
	data, mode, err := readFileWithMode(bundlePath)
	if err != nil {
		if os.IsNotExist(err) && allowMissingBundle {
			return nil, nil
		}
		return nil, fmt.Errorf("read bundle %s: %w", bundlePath, err)
	}
	err = goyaml.Unmarshal(data, &bundle)
	if err != nil {
		return nil, fmt.Errorf("parse bundle %s: %w", bundlePath, err)
	}

	tag := utils.JoinNonEmpty("-", flavor.Version, flavor.Name)

	bundle.Metadata.Version = tag

	// Find the package that matches the package name and update its ref
	for i, bundledPackage := range bundle.Packages {
		if bundledPackage.Name == packageName {
			bundle.Packages[i].Ref = tag
		}
	}

	data, err = goyaml.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle %s: %w", bundlePath, err)
	}

	return &fileUpdate{
		path:    bundlePath,
		label:   "uds-bundle.yaml",
		version: tag,
		content: data,
		mode:    mode,
	}, nil
}

func prepareBundleUpdates(flavor types.Flavor, releaseDir, packageName string, allowMissingBundle bool) ([]fileUpdate, error) {
	var updates []fileUpdate
	found := false
	nextPath := filepath.Join(releaseDir, "bundle", "bundle.uds.hcl")
	if _, err := os.Stat(nextPath); err == nil {
		found = true
		update, err := prepareNextBundleUpdate(flavor, releaseDir, packageName, allowMissingBundle)
		if err != nil {
			return nil, err
		}
		if update != nil {
			updates = append(updates, *update)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read bundle %s: %w", nextPath, err)
	}
	legacyPath := filepath.Join(releaseDir, "bundle", "uds-bundle.yaml")
	if _, err := os.Stat(legacyPath); err == nil {
		found = true
		update, err := prepareLegacyBundleUpdate(flavor, releaseDir, packageName, allowMissingBundle)
		if err != nil {
			return nil, err
		}
		if update != nil {
			updates = append(updates, *update)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read bundle %s: %w", legacyPath, err)
	}

	if found || allowMissingBundle {
		return updates, nil
	}
	return nil, fmt.Errorf("read bundle: neither %s nor %s exists", legacyPath, nextPath)
}
