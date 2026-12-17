//go:build !windows

package tsnetprovider

import (
	"errors"
	"os"
)

func secureNewDir(string) error { return nil }

func checkPrivateDir(_ string, info os.FileInfo) error {
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("StateDir must exclude group/other permissions (0700)")
	}
	return nil
}
