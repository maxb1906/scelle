//go:build !windows

package seal

import "os"

func openReadOnly(p string) (*os.File, error) { return os.Open(p) }
