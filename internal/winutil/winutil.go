// Package winutil wraps the few process-level Windows facilities Scellé needs
// (elevation, privileges, volumes, console). Non-Windows builds get stubs so
// that the pure logic stays testable on Linux.
package winutil

// Privileges enabled at startup (process token only, nothing persistent).
var WantedPrivileges = []string{"SeDebugPrivilege", "SeBackupPrivilege", "SeSecurityPrivilege"}
