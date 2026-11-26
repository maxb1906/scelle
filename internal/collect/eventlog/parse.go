// Package eventlog queries Windows event logs (EvtQuery) for a set of
// relevant IDs within the collection window, exports the filtered raw .evtx
// (EvtExportLog) and parses the events to JSON and timeline rows.
package eventlog

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/maxb1906/scelle/internal/collect/persist"
	"github.com/maxb1906/scelle/internal/heuristics"
	"github.com/maxb1906/scelle/internal/timeline"
)

// Event is a parsed event record.
type Event struct {
	Channel  string            `json:"channel"`
	Provider string            `json:"provider"`
	EventID  uint32            `json:"event_id"`
	Level    int               `json:"level"`
	Time     time.Time         `json:"time"`
	RecordID uint64            `json:"record_id"`
	Computer string            `json:"computer"`
	UserSID  string            `json:"user_sid,omitempty"`
	PID      uint32            `json:"pid,omitempty"`
	Data     map[string]string `json:"data,omitempty"`
}

type rawData struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:",chardata"`
}

type rawAny struct {
	XMLName  xml.Name
	Value    string   `xml:",chardata"`
	Children []rawAny `xml:",any"`
}

type rawEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       string `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID string `xml:"EventRecordID"`
		Execution     struct {
			ProcessID string `xml:"ProcessID,attr"`
		} `xml:"Execution"`
		Channel  string `xml:"Channel"`
		Computer string `xml:"Computer"`
		Security struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []rawData `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Children []rawAny `xml:",any"`
	} `xml:"UserData"`
}

// ParseXML decodes one rendered event (EvtRenderEventXml).
func ParseXML(s string) (*Event, error) {
	var r rawEvent
	if err := xml.Unmarshal([]byte(s), &r); err != nil {
		return nil, err
	}
	id, _ := strconv.ParseUint(strings.TrimSpace(r.System.EventID), 10, 32)
	lvl, _ := strconv.Atoi(strings.TrimSpace(r.System.Level))
	rec, _ := strconv.ParseUint(strings.TrimSpace(r.System.EventRecordID), 10, 64)
	pid, _ := strconv.ParseUint(r.System.Execution.ProcessID, 10, 32)
	t, _ := time.Parse(time.RFC3339Nano, r.System.TimeCreated.SystemTime)
	e := &Event{Channel: r.System.Channel, Provider: r.System.Provider.Name, EventID: uint32(id), Level: lvl,
		Time: t.UTC(), RecordID: rec, Computer: r.System.Computer, UserSID: r.System.Security.UserID, PID: uint32(pid),
		Data: map[string]string{}}
	for i, d := range r.EventData.Data {
		k := d.Name
		if k == "" {
			k = fmt.Sprintf("param%d", i+1)
		}
		e.Data[k] = strings.TrimSpace(d.Value)
	}
	var walk func(n rawAny)
	walk = func(n rawAny) {
		if len(n.Children) == 0 {
			e.Data[n.XMLName.Local] = strings.TrimSpace(n.Value)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, c := range r.UserData.Children {
		walk(c)
	}
	return e, nil
}

var logonTypes = map[string]string{"2": "interactive", "3": "réseau", "4": "batch", "5": "service", "7": "déverrouillage",
	"8": "réseau en clair", "9": "nouvelles informations d'identification", "10": "bureau à distance", "11": "mise en cache"}

func user(e *Event, dom, name string) string {
	u := e.Data[name]
	if d := e.Data[dom]; d != "" && d != "-" && u != "" {
		return d + `\` + u
	}
	return u
}

func localIP(ip string) bool {
	switch ip {
	case "", "-", "::1", "127.0.0.1", "0.0.0.0", "::":
		return true
	}
	return false
}

// Timeline converts an event into a timeline row.
func Timeline(e *Event, artifact string) timeline.Event {
	ev := timeline.Event{Time: e.Time, Source: "evenements", Type: fmt.Sprintf("%s_%d", strings.ToLower(shortChannel(e.Channel)), e.EventID),
		Marking: timeline.Info, Reliability: timeline.ReliabilityEvent, Artifact: artifact}
	flag := func(m timeline.Marking, why string) {
		ev.Marking = timeline.Max(ev.Marking, m)
		ev.Reasons = append(ev.Reasons, why)
	}
	d := e.Data
	sysmon := strings.Contains(e.Channel, "Sysmon")
	switch {
	case sysmon && e.EventID == 1:
		ev.Description = fmt.Sprintf("Sysmon : processus %s ← %s : %s", d["Image"], d["ParentImage"], d["CommandLine"])
		ev.User, ev.Path = d["User"], d["Image"]
		if p, err := strconv.ParseUint(d["ProcessId"], 10, 32); err == nil {
			ev.PID = uint32(p)
		}
		r := heuristics.EvaluateProcess(heuristics.Process{Name: base(d["Image"]), Path: d["Image"], CommandLine: d["CommandLine"],
			ParentName: base(d["ParentImage"]), ParentAlive: true})
		for _, why := range r.Reasons {
			flag(r.Marking, why)
		}
		if h := d["Hashes"]; strings.Contains(h, "SHA256=") {
			ev.SHA256 = strings.ToLower(strings.SplitN(strings.SplitN(h, "SHA256=", 2)[1], ",", 2)[0])
		}
	case sysmon && e.EventID == 3:
		ev.Description = fmt.Sprintf("Sysmon : connexion %s → %s:%s (%s)", d["Image"], d["DestinationIp"], d["DestinationPort"], d["DestinationHostname"])
		ev.User, ev.Path = d["User"], d["Image"]
		if heuristics.InUserWritableDir(d["Image"]) {
			flag(timeline.ToCheck, "Connexion réseau depuis un dossier modifiable par l'utilisateur")
		}
	case sysmon && e.EventID == 11:
		ev.Description = fmt.Sprintf("Sysmon : fichier créé %s par %s", d["TargetFilename"], d["Image"])
		ev.Path = d["TargetFilename"]
		low := strings.ToLower(d["TargetFilename"])
		if strings.Contains(low, `\start menu\programs\startup\`) {
			flag(timeline.Suspicious, "Fichier créé dans un dossier Démarrage")
		}
	case sysmon && e.EventID == 13:
		ev.Description = fmt.Sprintf("Sysmon : registre %s = %s (%s)", d["TargetObject"], d["Details"], d["Image"])
		ev.Path = d["Image"]
		low := strings.ToLower(d["TargetObject"])
		if strings.Contains(low, `\currentversion\run`) || strings.Contains(low, `\services\`) && strings.HasSuffix(low, `\imagepath`) ||
			strings.Contains(low, `\image file execution options\`) || strings.Contains(low, `\winlogon\`) {
			flag(timeline.ToCheck, "Écriture dans une clé de persistance")
			r := heuristics.CommandLine(d["Details"])
			for _, why := range r.Reasons {
				flag(r.Marking, why)
			}
		}
	case e.EventID == 4624:
		lt := d["LogonType"]
		ev.Description = fmt.Sprintf("Ouverture de session %s (type %s) de %s depuis %s %s [processus %s]",
			logonTypes[lt], lt, user(e, "TargetDomainName", "TargetUserName"), d["IpAddress"], d["WorkstationName"], d["ProcessName"])
		ev.User = user(e, "TargetDomainName", "TargetUserName")
		if lt == "10" && !localIP(d["IpAddress"]) {
			flag(timeline.ToCheck, "Ouverture de session Bureau à distance depuis "+d["IpAddress"])
		}
		if lt == "9" {
			flag(timeline.ToCheck, "Ouverture de session type 9 (runas /netonly, souvent liée au pass-the-hash)")
		}
	case e.EventID == 4625:
		ev.Description = fmt.Sprintf("Échec d'ouverture de session (type %s) pour %s depuis %s %s — statut %s/%s",
			d["LogonType"], user(e, "TargetDomainName", "TargetUserName"), d["IpAddress"], d["WorkstationName"], d["Status"], d["SubStatus"])
		ev.User = user(e, "TargetDomainName", "TargetUserName")
	case e.EventID == 4672:
		ev.Description = "Privilèges spéciaux attribués à " + user(e, "SubjectDomainName", "SubjectUserName")
		ev.User = user(e, "SubjectDomainName", "SubjectUserName")
	case e.EventID == 4688:
		ev.Description = fmt.Sprintf("Création de processus %s ← %s : %s", d["NewProcessName"], d["ParentProcessName"], d["CommandLine"])
		ev.User, ev.Path = user(e, "SubjectDomainName", "SubjectUserName"), d["NewProcessName"]
		if p, err := strconv.ParseUint(strings.TrimPrefix(d["NewProcessId"], "0x"), 16, 32); err == nil {
			ev.PID = uint32(p)
		}
		r := heuristics.EvaluateProcess(heuristics.Process{Name: base(d["NewProcessName"]), Path: d["NewProcessName"],
			CommandLine: d["CommandLine"], ParentName: base(d["ParentProcessName"]), ParentAlive: d["ParentProcessName"] != ""})
		for _, why := range r.Reasons {
			flag(r.Marking, why)
		}
	case e.EventID == 4698:
		ev.Description = "Tâche planifiée créée : " + d["TaskName"] + " par " + user(e, "SubjectDomainName", "SubjectUserName")
		ev.User = user(e, "SubjectDomainName", "SubjectUserName")
		flag(timeline.ToCheck, "Création de tâche planifiée")
		if t, err := persist.ParseTask([]byte(d["TaskContent"]), time.UTC); err == nil {
			for _, a := range t.Exec {
				cmd := strings.TrimSpace(a.Command + " " + a.Arguments)
				ev.Description += " → " + cmd
				r := heuristics.CommandLine(cmd)
				r.Merge(heuristics.Path(a.Command, heuristics.SigUnknown))
				for _, why := range r.Reasons {
					flag(r.Marking, why)
				}
			}
		}
	case e.EventID == 7045 || e.EventID == 4697:
		img := d["ImagePath"]
		if img == "" {
			img = d["ServiceFileName"]
		}
		ev.Description = fmt.Sprintf("Service installé : %s → %s (démarrage %s, compte %s)", d["ServiceName"], img,
			first(d["StartType"], d["ServiceStartType"]), first(d["AccountName"], d["ServiceAccount"]))
		ev.Path = img
		flag(timeline.ToCheck, "Installation de service")
		if heuristics.InUserWritableDir(img) {
			flag(timeline.Suspicious, "Service installé depuis un dossier modifiable par l'utilisateur")
		}
		r := heuristics.CommandLine(img)
		r.Merge(heuristics.Path(img, heuristics.SigUnknown))
		for _, why := range r.Reasons {
			flag(r.Marking, why)
		}
	case e.EventID == 4720:
		ev.Description = "Compte créé : " + user(e, "TargetDomainName", "TargetUserName") + " par " + user(e, "SubjectDomainName", "SubjectUserName")
		ev.User = user(e, "SubjectDomainName", "SubjectUserName")
		flag(timeline.ToCheck, "Création de compte")
	case e.EventID == 4732:
		grp := user(e, "TargetDomainName", "TargetUserName")
		ev.Description = "Membre " + first(d["MemberName"], d["MemberSid"]) + " ajouté au groupe " + grp + " par " + user(e, "SubjectDomainName", "SubjectUserName")
		ev.User = user(e, "SubjectDomainName", "SubjectUserName")
		if d["TargetSid"] == "S-1-5-32-544" || strings.EqualFold(d["TargetUserName"], "Administrators") || strings.EqualFold(d["TargetUserName"], "Administrateurs") {
			flag(timeline.Suspicious, "Ajout au groupe Administrateurs")
		} else {
			flag(timeline.ToCheck, "Ajout à un groupe local")
		}
	case e.EventID == 1102 || (e.EventID == 104 && strings.EqualFold(e.Channel, "System")):
		ch := first(d["Channel"], "Security")
		ev.Description = "Journal " + ch + " effacé par " + first(user(e, "SubjectDomainName", "SubjectUserName"), d["SubjectUserName"])
		ev.User = d["SubjectUserName"]
		flag(timeline.Suspicious, "Effacement de journal d'événements")
	case e.EventID == 4104:
		txt := d["ScriptBlockText"]
		short := txt
		if len(short) > 400 {
			short = short[:400] + "…"
		}
		ev.Description = fmt.Sprintf("Bloc de script PowerShell (%s/%s) : %s", d["MessageNumber"], d["MessageTotal"], strings.Join(strings.Fields(short), " "))
		ev.Path = d["Path"]
		r := heuristics.CommandLine("powershell " + txt)
		for _, why := range r.Reasons {
			flag(r.Marking, why)
		}
		if e.Level == 3 {
			flag(timeline.Suspicious, "Bloc de script jugé suspect par PowerShell (niveau Avertissement)")
		}
	default:
		ev.Description = fmt.Sprintf("Événement %d (%s)", e.EventID, e.Provider)
	}
	return ev
}

func first(a ...string) string {
	for _, s := range a {
		if s != "" && s != "-" {
			return s
		}
	}
	return ""
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func shortChannel(c string) string {
	switch {
	case strings.Contains(c, "Sysmon"):
		return "sysmon"
	case strings.Contains(c, "PowerShell"):
		return "powershell"
	}
	return c
}

// BruteForce adds a summary row when many logon failures target the same account or source.
func BruteForce(evs []*Event, threshold int) []timeline.Event {
	type agg struct {
		n           int
		first, last time.Time
	}
	byKey := map[string]*agg{}
	for _, e := range evs {
		if e.EventID != 4625 {
			continue
		}
		k := user(e, "TargetDomainName", "TargetUserName") + " depuis " + first(e.Data["IpAddress"], e.Data["WorkstationName"], "?")
		a := byKey[k]
		if a == nil {
			a = &agg{first: e.Time, last: e.Time}
			byKey[k] = a
		}
		a.n++
		if e.Time.Before(a.first) {
			a.first = e.Time
		}
		if e.Time.After(a.last) {
			a.last = e.Time
		}
	}
	var out []timeline.Event
	for k, a := range byKey {
		if a.n >= threshold {
			out = append(out, timeline.Event{Time: a.last, Source: "evenements", Type: "security_4625_agrege",
				Description: fmt.Sprintf("%d échecs d'ouverture de session pour %s entre %s et %s", a.n, k,
					a.first.Format(time.RFC3339), a.last.Format(time.RFC3339)),
				Marking: timeline.Suspicious, Reasons: []string{"Échecs d'authentification répétés (force brute probable)"},
				Reliability: timeline.ReliabilityEvent, Artifact: "evenements/security.json"})
		}
	}
	return out
}
