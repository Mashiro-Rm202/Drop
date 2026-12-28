//go:build !unix

package main

import "os"

type dirLock struct{}

func acquireDirLock(dataDir string) (*dirLock, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	return &dirLock{}, nil
}

func (l *dirLock) Release() {}
