package seal

import "os"

// OpenReadOnly opens a file of the analysed machine without write access
// (full sharing and backup semantics on Windows).
func OpenReadOnly(p string) (*os.File, error) { return openReadOnly(p) }
