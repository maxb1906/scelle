//go:build !windows

package fileinfo

func verify(path string) SigInfo { return SigInfo{Status: SigUnknown, Detail: "not on Windows"} }
