//go:build windows

package fileinfo

import (
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust                  = windows.NewLazySystemDLL("wintrust.dll")
	procAcquireContext2       = wintrust.NewProc("CryptCATAdminAcquireContext2")
	procAcquireContext        = wintrust.NewProc("CryptCATAdminAcquireContext")
	procCalcHash2             = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCalcHash              = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle")
	procEnumCatalog           = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCatalogInfo           = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	procReleaseCatalog        = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procProvDataFromStateData = wintrust.NewProc("WTHelperProvDataFromStateData")
	procProvSignerFromChain   = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procProvCertFromChain     = wintrust.NewProc("WTHelperGetProvCertFromChain")
	driverActionVerify        = windows.GUID{Data1: 0xF750E6C3, Data2: 0x38EE, Data3: 0x11d1, Data4: [8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}
	catMu                     sync.Mutex
	catAdmin256, catAdmin1    uintptr
	catAdminInit              bool
)

// Flags that keep WinVerifyTrust offline: no revocation, cached URLs only.
const offlineFlags = windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE

type wintrustCatalogInfo struct {
	Size                 uint32
	CatalogVersion       uint32
	CatalogFilePath      *uint16
	MemberTag            *uint16
	MemberFilePath       *uint16
	MemberFile           windows.Handle
	CalculatedFileHash   *byte
	CalculatedFileHashSz uint32
	CatalogContext       uintptr
	CatAdmin             uintptr
}

type cryptProviderCert struct {
	Size uint32
	Cert *windows.CertContext
}

type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

func initCatAdmin() {
	if catAdminInit {
		return
	}
	catAdminInit = true
	if procAcquireContext2.Find() == nil {
		alg := windows.StringToUTF16Ptr("SHA256")
		procAcquireContext2.Call(uintptr(unsafe.Pointer(&catAdmin256)), uintptr(unsafe.Pointer(&driverActionVerify)),
			uintptr(unsafe.Pointer(alg)), 0, 0)
	}
	procAcquireContext.Call(uintptr(unsafe.Pointer(&catAdmin1)), uintptr(unsafe.Pointer(&driverActionVerify)), 0)
}

const (
	trustENoSignature    = 0x800B0100
	trustEBadDigest      = 0x80096010
	trustEExplicitDistr  = 0x800B0111
	certERevoked         = 0x800B010C
	certEUntrustedRoot   = 0x800B0109
	certEExpired         = 0x800B0101
	trustESubjectNotTrus = 0x800B0004
	certEChaining        = 0x800B010A
	trustEProviderUnk    = 0x800B0001
	trustESubjectForm    = 0x800B0003
)

func runTrust(data *windows.WinTrustData) (uint32, string) {
	data.StateAction = windows.WTD_STATEACTION_VERIFY
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	code := uint32(0)
	if err != nil {
		if e, ok := err.(windows.Errno); ok {
			code = uint32(e)
		} else {
			code = 0xFFFFFFFF
		}
	}
	signer := ""
	if code == 0 || code == certEExpired || code == certEUntrustedRoot || code == certEChaining {
		signer = signerName(data.StateData)
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return code, signer
}

func signerName(state windows.Handle) string {
	if state == 0 {
		return ""
	}
	prov, _, _ := procProvDataFromStateData.Call(uintptr(state))
	if prov == 0 {
		return ""
	}
	sgnr, _, _ := procProvSignerFromChain.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	cert, _, _ := procProvCertFromChain.Call(sgnr, 0)
	if cert == 0 {
		return ""
	}
	// CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert; (memory owned by wintrust, not Go)
	pc := (*cryptProviderCert)(*(*unsafe.Pointer)(unsafe.Pointer(&cert)))
	pCert := pc.Cert
	if pCert == nil {
		return ""
	}
	buf := make([]uint16, 512)
	n := windows.CertGetNameString(pCert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func classify(code uint32) (string, string) {
	switch code {
	case 0:
		return SigValid, ""
	case certEExpired:
		return SigValid, "certificat expiré (signature horodatée acceptée par Windows ?)"
	case trustENoSignature, trustESubjectForm, trustEProviderUnk:
		return SigUnsigned, ""
	case trustEBadDigest:
		return SigInvalid, "empreinte ne correspondant pas à la signature (fichier modifié)"
	case trustEExplicitDistr:
		return SigInvalid, "certificat explicitement non approuvé"
	case certERevoked:
		return SigInvalid, "certificat révoqué"
	case certEUntrustedRoot, certEChaining:
		return SigUnknown, "chaîne non vérifiable hors ligne ou racine non approuvée"
	}
	return SigUnknown, fmt.Sprintf("WinVerifyTrust 0x%08X", code)
}

func verify(path string) SigInfo {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return SigInfo{Status: SigUnknown, Detail: err.Error()}
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		ProvFlags:                       offlineFlags,
	}
	code, signer := runTrust(&data)
	if code == 0 || code != trustENoSignature && code != trustESubjectForm && code != trustEProviderUnk {
		st, detail := classify(code)
		return SigInfo{Status: st, Signer: signer, Detail: detail}
	}
	// No embedded signature: look for a catalog signature (most Windows binaries).
	if s, ok := verifyCatalog(path, p); ok {
		return s
	}
	return SigInfo{Status: SigUnsigned}
}

func verifyCatalog(path string, p *uint16) (SigInfo, bool) {
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return SigInfo{}, false
	}
	defer windows.CloseHandle(h)
	catMu.Lock()
	defer catMu.Unlock()
	initCatAdmin()
	for _, admin := range []uintptr{catAdmin256, catAdmin1} {
		if admin == 0 {
			continue
		}
		hash := make([]byte, 64)
		n := uint32(len(hash))
		var r uintptr
		if admin == catAdmin256 {
			r, _, _ = procCalcHash2.Call(admin, uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
		} else {
			r, _, _ = procCalcHash.Call(uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
		}
		if r == 0 || n == 0 {
			continue
		}
		hash = hash[:n]
		cat, _, _ := procEnumCatalog.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
		if cat == 0 {
			continue
		}
		ci := catalogInfo{Size: uint32(unsafe.Sizeof(catalogInfo{}))}
		ok, _, _ := procCatalogInfo.Call(cat, uintptr(unsafe.Pointer(&ci)), 0)
		if ok == 0 {
			procReleaseCatalog.Call(admin, cat, 0)
			continue
		}
		tag := strings.ToUpper(fmt.Sprintf("%x", hash))
		wci := wintrustCatalogInfo{
			Size: uint32(unsafe.Sizeof(wintrustCatalogInfo{})), CatalogFilePath: &ci.CatalogFile[0],
			MemberTag: windows.StringToUTF16Ptr(tag), MemberFilePath: p, MemberFile: h,
			CalculatedFileHash: &hash[0], CalculatedFileHashSz: n, CatAdmin: admin,
		}
		data := windows.WinTrustData{
			Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
			RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_CATALOG,
			FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&wci), ProvFlags: offlineFlags,
		}
		code, signer := runTrust(&data)
		procReleaseCatalog.Call(admin, cat, 0)
		st, detail := classify(code)
		return SigInfo{Status: st, Signer: signer, Catalog: true,
			Detail: strings.TrimSpace(detail + " catalogue " + windows.UTF16ToString(ci.CatalogFile[:]))}, true
	}
	return SigInfo{}, false
}
