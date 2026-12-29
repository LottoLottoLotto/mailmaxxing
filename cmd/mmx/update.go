package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/LottoLottoLotto/mailmaxxing/pkg/protocol"
)

// version is set at build time with -ldflags "-X main.version=v0.2.0".
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(info.Main.Version, "v") {
		version = info.Main.Version
	}
}

const (
	mmxReleaseRepo        = "LottoLottoLotto/mailmaxxing"
	mmxReleaseAPIBase     = "https://api.github.com"
	mmxReleaseDownloadURL = "https://github.com"
)

func (c *cli) versionCmd(_ context.Context, args []string) error {
	f := c.flags()
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	if f.json {
		return c.printJSON(map[string]string{
			"version":  version,
			"protocol": protocol.Version,
			"os":       runtime.GOOS,
			"arch":     runtime.GOARCH,
		})
	}
	fmt.Fprintf(c.stdout, "mmx %s (%s, %s/%s)\n", version, protocol.Version, runtime.GOOS, runtime.GOARCH)
	return nil
}

func (c *cli) updateCmd(ctx context.Context, args []string) error {
	f := c.flags()
	dryRun := f.Bool("dry-run", false, "show what would be downloaded without replacing the binary")
	targetVer := f.String("version", "", "install a specific release tag (default: latest)")
	if err := c.parse(f, args, 0, 0); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate running mmx executable: %w", err)
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return fmt.Errorf("resolve mmx executable path: %w", err)
	}

	httpClient := &http.Client{Timeout: 60 * time.Second}
	tag := strings.TrimSpace(*targetVer)
	if tag == "" {
		tag, err = fetchLatestReleaseTag(ctx, httpClient, mmxReleaseAPIBase, mmxReleaseRepo)
		if err != nil {
			return err
		}
	}
	assetName, err := mmxAssetName(tag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	base := fmt.Sprintf("%s/%s/releases/download/%s", mmxReleaseDownloadURL, mmxReleaseRepo, tag)
	assetURL := base + "/" + assetName
	checksumURL := base + "/SHA256SUMS"

	if *dryRun {
		if f.json {
			return c.printJSON(map[string]any{
				"current_version": version,
				"target_version":  tag,
				"asset":           assetURL,
				"checksums":       checksumURL,
				"target":          exe,
			})
		}
		fmt.Fprintf(c.stdout, "Current:   %s\nTarget:    %s\nAsset:     %s\nChecksums: %s\nBinary:    %s\n",
			version, tag, assetURL, checksumURL, exe)
		return nil
	}

	if err := updateBinaryFromRelease(ctx, httpClient, assetURL, checksumURL, assetName, "mmx", exe); err != nil {
		return err
	}
	if f.json {
		return c.printJSON(map[string]any{
			"updated":          true,
			"previous_version": version,
			"version":          tag,
			"target":           exe,
			"asset":            assetName,
		})
	}
	fmt.Fprintf(c.stdout, "Updated mmx (%s -> %s) at %s\n", version, tag, exe)
	return nil
}

func mmxAssetName(tag, goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64":
		return fmt.Sprintf("mailmaxxing_%s_%s_%s.tar.gz", tag, goos, goarch), nil
	case "windows/amd64", "windows/arm64":
		return fmt.Sprintf("mailmaxxing_%s_%s_%s.zip", tag, goos, goarch), nil
	default:
		return "", fmt.Errorf("no mailmaxxing release asset published for %s/%s", goos, goarch)
	}
}

func fetchLatestReleaseTag(ctx context.Context, hc *http.Client, apiBase, repo string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/releases/latest", strings.TrimRight(apiBase, "/"), repo), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "mmx-update/"+version)
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch latest release: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub releases API returned HTTP %d", resp.StatusCode)
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return "", fmt.Errorf("decode latest release: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return "", errors.New("latest GitHub release has no tag_name")
	}
	return strings.TrimSpace(rel.TagName), nil
}

func updateBinaryFromRelease(ctx context.Context, hc *http.Client, assetURL, checksumURL, assetName, binaryBase, exePath string) error {
	if runtime.GOOS == "windows" {
		return fmt.Errorf("Windows cannot replace a running executable in place; download %s manually and replace %s", assetURL, exePath)
	}
	checksumData, err := downloadBytes(ctx, hc, checksumURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download checksums: %w", err)
	}
	archiveData, err := downloadBytes(ctx, hc, assetURL, 128<<20)
	if err != nil {
		return fmt.Errorf("download release archive: %w", err)
	}
	if err := verifySHA256(checksumData, assetName, archiveData); err != nil {
		return err
	}
	binData, err := extractBinary(assetName, archiveData, binaryBase)
	if err != nil {
		return err
	}
	return atomicReplaceExecutable(exePath, binData)
}

func downloadBytes(ctx context.Context, hc *http.Client, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "mmx-update/"+version)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response from %s exceeded %d bytes", url, maxBytes)
	}
	return data, nil
}

func verifySHA256(checksumFile []byte, assetName string, data []byte) error {
	var want string
	for _, line := range strings.Split(string(checksumFile), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if name == assetName {
			want = strings.ToLower(fields[0])
			break
		}
	}
	if want == "" {
		return fmt.Errorf("checksums file does not list %s", assetName)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if got != want {
		return fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", assetName, want, got)
	}
	return nil
}

func extractBinary(assetName string, archive []byte, binaryBase string) ([]byte, error) {
	switch {
	case strings.HasSuffix(assetName, ".tar.gz"):
		gz, err := gzip.NewReader(bytes.NewReader(archive))
		if err != nil {
			return nil, fmt.Errorf("open gzip archive: %w", err)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("read tar archive: %w", err)
			}
			if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == binaryBase {
				return io.ReadAll(io.LimitReader(tr, 128<<20))
			}
		}
		return nil, fmt.Errorf("archive %s does not contain %s", assetName, binaryBase)
	case strings.HasSuffix(assetName, ".zip"):
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("open zip archive: %w", err)
		}
		want := binaryBase + ".exe"
		for _, zf := range zr.File {
			if filepath.Base(zf.Name) == want || filepath.Base(zf.Name) == binaryBase {
				rc, err := zf.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 128<<20))
			}
		}
		return nil, fmt.Errorf("archive %s does not contain %s", assetName, binaryBase)
	default:
		return nil, fmt.Errorf("unsupported archive format %s", assetName)
	}
}

func atomicReplaceExecutable(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".update-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
