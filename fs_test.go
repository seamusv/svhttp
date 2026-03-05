package svhttp

import (
	"crypto/tls"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

func TestWalkCertificateFileReturnsWrappedWalkError(t *testing.T) {
	var certificates []tls.Certificate
	err := walkCertificateFile(emptyReadFileFS{}, "certs", nil, fs.ErrPermission, &certificates)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("expected fs.ErrPermission, got %v", err)
	}
	if !strings.Contains(err.Error(), "failed to walk path certs") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestWalkCertificateFileRejectsNilDirEntry(t *testing.T) {
	var certificates []tls.Certificate
	err := walkCertificateFile(emptyReadFileFS{}, "certs", nil, nil, &certificates)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if err.Error() != "failed to walk path certs: nil dir entry" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadFromFSReturnsWrappedWalkError(t *testing.T) {
	_, err := loadFromFS(failingOpenReadFileFS{})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("expected fs.ErrPermission, got %v", err)
	}
	if !strings.Contains(err.Error(), "failed to walk path .") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

type emptyReadFileFS struct{}

func (emptyReadFileFS) Open(name string) (fs.File, error) {
	return nil, fs.ErrNotExist
}

func (emptyReadFileFS) ReadFile(name string) ([]byte, error) {
	return nil, fs.ErrNotExist
}

type failingOpenReadFileFS struct{}

func (failingOpenReadFileFS) Open(name string) (fs.File, error) {
	return nil, fs.ErrPermission
}

func (failingOpenReadFileFS) ReadFile(name string) ([]byte, error) {
	return nil, fs.ErrNotExist
}
