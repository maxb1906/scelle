package persist

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
	"time"
	"unicode/utf16"
)

// Task is a parsed scheduled task definition.
type Task struct {
	URI         string    `json:"uri"`
	Author      string    `json:"author,omitempty"`
	Description string    `json:"description,omitempty"`
	Registered  time.Time `json:"registration_date,omitempty"`
	UserID      string    `json:"user_id,omitempty"`
	RunLevel    string    `json:"run_level,omitempty"`
	Hidden      bool      `json:"hidden"`
	Enabled     bool      `json:"enabled"`
	Triggers    []string  `json:"triggers,omitempty"`
	Exec        []Action  `json:"exec,omitempty"`
	ComHandlers []string  `json:"com_handlers,omitempty"`
}

// Action is an Exec action.
type Action struct {
	Command   string `json:"command"`
	Arguments string `json:"arguments,omitempty"`
	WorkDir   string `json:"working_directory,omitempty"`
}

type anyElem struct {
	XMLName xml.Name
}

type taskXML struct {
	Reg struct {
		Date        string `xml:"Date"`
		Author      string `xml:"Author"`
		Description string `xml:"Description"`
		URI         string `xml:"URI"`
	} `xml:"RegistrationInfo"`
	Triggers struct {
		Any []anyElem `xml:",any"`
	} `xml:"Triggers"`
	Principals struct {
		P []struct {
			UserID   string `xml:"UserId"`
			GroupID  string `xml:"GroupId"`
			RunLevel string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		Hidden  string `xml:"Hidden"`
		Enabled string `xml:"Enabled"`
	} `xml:"Settings"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
			WorkDir   string `xml:"WorkingDirectory"`
		} `xml:"Exec"`
		Com []struct {
			ClassID string `xml:"ClassId"`
		} `xml:"ComHandler"`
	} `xml:"Actions"`
}

// ToUTF8 converts UTF-16 (with BOM) task files.
func ToUTF8(b []byte) []byte {
	if len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || b[0] == 0xFE && b[1] == 0xFF) {
		big := b[0] == 0xFE
		b = b[2:]
		u := make([]uint16, len(b)/2)
		for i := range u {
			if big {
				u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
			} else {
				u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
			}
		}
		return []byte(string(utf16.Decode(u)))
	}
	return bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
}

// ParseTask parses a task XML. Dates without offset are interpreted in loc.
func ParseTask(b []byte, loc *time.Location) (*Task, error) {
	d := xml.NewDecoder(bytes.NewReader(ToUTF8(b)))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var x taskXML
	if err := d.Decode(&x); err != nil {
		return nil, err
	}
	t := &Task{URI: x.Reg.URI, Author: x.Reg.Author, Description: x.Reg.Description,
		Hidden: strings.EqualFold(x.Settings.Hidden, "true"), Enabled: !strings.EqualFold(x.Settings.Enabled, "false")}
	if s := strings.TrimSpace(x.Reg.Date); s != "" {
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.9999999", "2006-01-02T15:04:05"} {
			if tt, err := time.ParseInLocation(layout, s, loc); err == nil {
				t.Registered = tt.UTC()
				break
			}
		}
	}
	for _, tr := range x.Triggers.Any {
		t.Triggers = append(t.Triggers, tr.XMLName.Local)
	}
	if len(x.Principals.P) > 0 {
		t.UserID, t.RunLevel = x.Principals.P[0].UserID, x.Principals.P[0].RunLevel
		if t.UserID == "" {
			t.UserID = x.Principals.P[0].GroupID
		}
	}
	for _, e := range x.Actions.Exec {
		t.Exec = append(t.Exec, Action{Command: strings.TrimSpace(e.Command), Arguments: strings.TrimSpace(e.Arguments), WorkDir: e.WorkDir})
	}
	for _, c := range x.Actions.Com {
		t.ComHandlers = append(t.ComHandlers, c.ClassID)
	}
	return t, nil
}
