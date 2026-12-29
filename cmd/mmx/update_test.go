package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func buildTestTarGz(t *testing.T, innerPath string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     innerPath,
		Mode:     0o755,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpdateBinaryFromRelease(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix atomic replace test")
	}
	assetName := "mailmaxxing_v0.2.0_linux_amd64.tar.gz"
	newBin := []byte("#!/bin/sh\necho new-mmx-v0.2.0\n")
	archive := buildTestTarGz(t, "mailmaxxing_v0.2.0_linux_amd64/mmx", newBin)
	sum := sha256.Sum256(archive)
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			w.Write([]byte(checksums))
		case "/" + assetName:
			w.Write(archive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	target := filepath.Join(t.TempDir(), "mmx")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := updateBinaryFromRelease(context.Background(), srv.Client(), srv.URL+"/"+assetName, srv.URL+"/SHA256SUMS", assetName, "mmx", target); err != nil {
		t.Fatalf("updateBinaryFromRelease: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, newBin) {
		t.Fatalf("binary content = %q, want %q", got, newBin)
	}

	// Tampered checksum must be rejected.
	if err := verifySHA256([]byte("0000000000000000000000000000000000000000000000000000000000000000  "+assetName+"\n"), assetName, archive); err == nil {
		t.Fatalf("expected checksum mismatch error")
	}
}
