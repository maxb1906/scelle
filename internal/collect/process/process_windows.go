//go:build windows

package process

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/maxb1906/scelle/internal/collect"
	"github.com/maxb1906/scelle/internal/collect/fileinfo"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/seal"
	"github.com/maxb1906/scelle/internal/timeline"
	"github.com/maxb1906/scelle/internal/win"
)

var (
	ntdll                        = windows.NewLazySystemDLL("ntdll.dll")
	procNtQuerySystemInformation = ntdll.NewProc("NtQuerySystemInformation")
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procQueryDosDevice           = kernel32.NewProc("QueryDosDeviceW")
)

// neverOpen lists processes whose handle is never requested (credential stores).
func neverOpen(name string) bool {
	switch strings.ToLower(name) {
	case "lsass.exe", "lsaiso.exe":
		return true
	}
	return false
}

type unicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type systemProcessIDInformation struct {
	ProcessID uintptr
	ImageName unicodeString
}

// imageNameNoHandle returns the NT image path of a PID without opening the
// process (SystemProcessIdInformation, class 88).
func imageNameNoHandle(pid uint32) string {
	buf := make([]uint16, 2048)
	info := systemProcessIDInformation{ProcessID: uintptr(pid),
		ImageName: unicodeString{MaximumLength: uint16(len(buf) * 2), Buffer: &buf[0]}}
	r, _, _ := procNtQuerySystemInformation.Call(88, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
	if r != 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:info.ImageName.Length/2])
}

var (
	devOnce sync.Once
	devMap  map[string]string // \Device\HarddiskVolume3 → C:
)

// dosPath converts \Device\HarddiskVolumeN\... to C:\...
func dosPath(nt string) string {
	devOnce.Do(func() {
		devMap = map[string]string{}
		for c := 'A'; c <= 'Z'; c++ {
			d := string(c) + ":"
			buf := make([]uint16, 1024)
			r, _, _ := procQueryDosDevice.Call(uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(d))), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if r != 0 {
				devMap[strings.ToLower(windows.UTF16ToString(buf))] = d
			}
		}
	})
	low := strings.ToLower(nt)
	for dev, d := range devMap {
		if strings.HasPrefix(low, dev+`\`) {
			return d + nt[len(dev):]
		}
	}
	return nt
}

func commandLine(h windows.Handle) string {
	size := uint32(8192)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		var ret uint32
		err := windows.NtQueryInformationProcess(h, 60 /*ProcessCommandLineInformation*/, unsafe.Pointer(&buf[0]), size, &ret)
		if err == nil {
			us := (*unicodeString)(unsafe.Pointer(&buf[0]))
			if us.Buffer == nil || us.Length == 0 {
				return ""
			}
			return windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2))
		}
		if ret > size {
			size = ret
			continue
		}
		size *= 4
	}
	return ""
}

func imagePath(h windows.Handle) string {
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func snapshot() ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []Proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out = append(out, Proc{PID: e.ProcessID, PPID: e.ParentProcessID, Name: windows.UTF16ToString(e.ExeFile[:]), Threads: e.Threads})
	}
	return out, nil
}

func inspect(p *Proc) {
	windows.ProcessIdToSessionId(p.PID, &p.Session)
	if p.PID == 0 || p.PID == 4 {
		p.Note = "processus noyau"
		return
	}
	if neverOpen(p.Name) {
		p.Path = dosPath(imageNameNoHandle(p.PID))
		p.Note = "LSASS exclu : aucun handle ouvert (chemin obtenu sans ouverture)"
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, p.PID)
	if err != nil {
		p.Path = dosPath(imageNameNoHandle(p.PID))
		p.Note = "ouverture refusée : " + err.Error()
		return
	}
	defer windows.CloseHandle(h)
	p.Path = imagePath(h)
	if p.Path == "" {
		p.Path = dosPath(imageNameNoHandle(p.PID))
	}
	p.CommandLine = commandLine(h)
	var c, x, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &x, &k, &u) == nil {
		p.Created = win.FiletimeToTime(uint64(c.HighDateTime)<<32 | uint64(c.LowDateTime))
	}
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) == nil {
		p.UserSID, p.User = win.TokenUser(tok)
		p.Integrity = win.TokenIntegrity(tok)
		tok.Close()
	}
}

func modules(pid uint32) ([]Module, error) {
	var snap windows.Handle
	var err error
	for i := 0; i < 5; i++ {
		snap, err = windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPMODULE|windows.TH32CS_SNAPMODULE32, pid)
		if err != windows.ERROR_BAD_LENGTH {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ModuleEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []Module
	for err = windows.Module32First(snap, &e); err == nil; err = windows.Module32Next(snap, &e) {
		out = append(out, Module{Path: windows.UTF16ToString(e.ExePath[:]), Base: fmt.Sprintf("0x%x", e.ModBaseAddr), Size: e.ModBaseSize})
	}
	return out, nil
}

// parallel runs f over items with a few workers, stopping when ctx is done.
func parallel(ctx context.Context, items []string, workers int, f func(string)) {
	ch := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range ch {
				f(it)
			}
		}()
	}
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		ch <- it
	}
	close(ch)
	wg.Wait()
}

func collectProcesses(ctx context.Context, out seal.Sink) error {
	o := collect.OptionsFrom(ctx)
	ps, err := snapshot()
	if err != nil {
		return err
	}
	for i := range ps {
		inspect(&ps[i])
	}
	LinkParents(ps)

	// Hash and verify process images (cached by path).
	var images []string
	seen := map[string]bool{}
	for _, p := range ps {
		if p.Path != "" && !seen[strings.ToLower(p.Path)] {
			seen[strings.ToLower(p.Path)] = true
			images = append(images, p.Path)
		}
	}
	parallel(ctx, images, 4, func(path string) { fileinfo.HashAndVerify(path) })

	var conns map[uint32][]string
	if v, ok := out.Shared().Get(collect.KeyConnections); ok {
		conns, _ = v.(map[uint32][]string)
	}
	var evs []timeline.Event
	for i := range ps {
		p := &ps[i]
		p.Network = conns[p.PID]
		if p.Path != "" && !strings.HasPrefix(p.Path, `\`) {
			inf := fileinfo.HashAndVerify(p.Path)
			p.SHA256, p.Signature = inf.SHA256, inf.Signature
			p.ImageDeleted = !inf.Exists && inf.Error != ""
		}
		res := heuristics.EvaluateProcess(heuristics.Process{
			Name: p.Name, Path: p.Path, CommandLine: p.CommandLine, ParentName: p.ParentName,
			ParentAlive: p.ParentAlive, Signature: p.Signature.Heuristic(), ImageDeleted: p.ImageDeleted,
			HasNetwork: len(p.Network) > 0,
		})
		p.Marking, p.Reasons = timeline.Max(res.Marking, timeline.Info), res.Reasons
		if p.Created.IsZero() {
			continue
		}
		desc := fmt.Sprintf("%s (PID %d)", p.Name, p.PID)
		if p.ParentAlive {
			desc += fmt.Sprintf(" ← %s (PID %d)", p.ParentName, p.PPID)
		} else if p.PPID != 0 {
			desc += fmt.Sprintf(" ← parent %d disparu", p.PPID)
		}
		if p.CommandLine != "" {
			desc += " : " + p.CommandLine
		}
		if len(p.Network) > 0 {
			desc += " [réseau : " + strings.Join(p.Network, ", ") + "]"
		}
		evs = append(evs, timeline.Event{Time: p.Created, Source: "processus", Type: "creation_processus",
			Description: desc, User: p.User, PID: p.PID, Path: p.Path, SHA256: p.SHA256, Marking: p.Marking,
			Reasons: p.Reasons, Reliability: timeline.ReliabilityCreation, Artifact: "processus/processus.json"})
	}

	// Modules (DLL). Fast profile: list only; full profile: hash and verify each unique DLL.
	mods := map[uint32][]Module{}
	var modErr []string
	for i := range ps {
		p := &ps[i]
		if ctx.Err() != nil {
			break
		}
		if p.PID == 0 || p.PID == 4 || neverOpen(p.Name) || p.Note != "" && strings.HasPrefix(p.Note, "ouverture refusée") {
			continue
		}
		m, err := modules(p.PID)
		if err != nil {
			modErr = append(modErr, fmt.Sprintf("%d %s: %v", p.PID, p.Name, err))
			continue
		}
		mods[p.PID] = m
		p.Modules = len(m)
	}
	if len(modErr) > 0 {
		out.Log("modules", seal.ResultInfo, fmt.Sprintf("%d processes without module list (protected or exited): %s", len(modErr), strings.Join(modErr, "; ")))
	}
	if o.Profile == collect.Full {
		var dlls []string
		for _, ms := range mods {
			for _, m := range ms {
				if k := strings.ToLower(m.Path); !seen[k] {
					seen[k] = true
					dlls = append(dlls, m.Path)
				}
			}
		}
		start := time.Now()
		parallel(ctx, dlls, 6, func(path string) { fileinfo.HashAndVerify(path) })
		out.Log("modules_hash", seal.ResultInfo, fmt.Sprintf("%d unique DLL hashed and verified in %s", len(dlls), time.Since(start).Round(time.Millisecond)))
		for pid, ms := range mods {
			for i := range ms {
				inf := fileinfo.Hash(ms[i].Path)
				ms[i].SHA256 = inf.SHA256
				if s := fileinfo.HashAndVerify(ms[i].Path).Signature; s != nil {
					ms[i].Signed = s.Status
					if r := heuristics.Path(ms[i].Path, s.Heuristic()); r.Marking == timeline.Suspicious {
						evs = append(evs, timeline.Event{Time: o.Start, Source: "processus", Type: "dll_chargee",
							Description: fmt.Sprintf("DLL chargée dans PID %d : %s", pid, ms[i].Path), PID: pid, Path: ms[i].Path,
							SHA256: inf.SHA256, Marking: r.Marking, Reasons: r.Reasons, Reliability: timeline.ReliabilityCollection,
							Artifact: "processus/modules.json"})
					}
				}
			}
		}
	}

	out.Timeline(evs...)
	if err := out.WriteJSON("processus/processus.json", ps); err != nil {
		return err
	}
	w, err := out.Create("processus/arbre.txt")
	if err == nil {
		fmt.Fprintf(w, "Arbre des processus — %s (UTC)\nUn PID marqué « parent disparu » a un parent terminé ou un PID recyclé.\n\n", o.Start.Format(time.RFC3339))
		w.Write([]byte(Tree(ps)))
		w.Close()
	}
	out.WriteJSON("processus/modules.json", mods)
	out.WriteJSON("processus/binaires.json", fileinfo.All())
	return ctx.Err()
}
