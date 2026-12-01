package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"mymule/internal/backup"
	"mymule/internal/config"
)

// BackupControl is what the backup endpoints need from the daemon.
type BackupControl struct {
	Dir     string             // the data folder
	Version string             // the running MyMule
	Flush   func()             // writes what is kept in memory (credits, statistics)
	Restart func()             // restarts MyMule, which applies a staged restore
	Check   config.FolderCheck // new folders in mymule.conf
}

// EnableBackup adds POST /api/v1/backup (body {"password": "..."}: the
// backup, encrypted with it) and POST /api/v1/restore (body: a backup,
// header X-Backup-Password).
//
// A restore through the API is not a way around what the API may not
// change: from the backup's mymule.conf only the settings the API may
// change are taken, and folders are checked as when changed by hand. The
// other files are put in place when MyMule restarts, right after. (mymule
// restore, run on the computer itself, restores everything.)
func (r *REST) EnableBackup(b BackupControl) {
	r.mux.HandleFunc("POST /api/v1/backup", func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Password string `json:"password"`
		}
		if !decode(w, req, &body) {
			return
		}
		if b.Flush != nil {
			b.Flush()
		}
		data, err := backup.Create(b.Dir, body.Password, b.Version, time.Now())
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		name := "mymule-backup-" + time.Now().Format("2006-01-02") + ".mymule-backup"
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write(data)
	})
	r.mux.HandleFunc("POST /api/v1/restore", func(w http.ResponseWriter, req *http.Request) {
		data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, backup.MaxSize))
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		c, err := backup.Open(data, req.Header.Get("X-Backup-Password"))
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		settings, err := restoreSettings(c, b.Check)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		files := map[string][]byte{}
		var names []string
		for name, content := range c.Files {
			if name != backup.ConfFile {
				files[name] = content
				names = append(names, name)
			}
		}
		if err := backup.Stage(b.Dir, files); err != nil {
			fail(w, http.StatusInternalServerError, err)
			return
		}
		reply(w, map[string]any{"files": names, "settings": settings, "restarting": b.Restart != nil})
		if b.Restart != nil {
			go func() {
				time.Sleep(500 * time.Millisecond) // the answer goes out first
				b.Restart()
			}()
		}
	})
}

// restoreSettings writes into mymule.conf the settings of the backup's
// that the API may change and differ from the current ones, and returns
// how many.
func restoreSettings(c backup.Contents, check config.FolderCheck) (int, error) {
	text, ok := c.Conf()
	if !ok {
		return 0, nil
	}
	values, err := config.SettingsFromText(string(text))
	if err != nil {
		return 0, fmt.Errorf("the backup's mymule.conf: %w", err)
	}
	current, err := config.ReadSettingsForEdit()
	if err != nil {
		return 0, err
	}
	for _, si := range current {
		v, ok := values[si.Key]
		switch {
		case !ok:
		case si.Locked:
			delete(values, si.Key)
		case !si.Secret && strings.TrimSpace(v) == strings.TrimSpace(si.Value):
			delete(values, si.Key)
		case si.Secret && v == "" && !si.Set:
			delete(values, si.Key)
		}
	}
	if len(values) == 0 {
		return 0, nil
	}
	if err := config.UpdateSettings(values, check); err != nil {
		if errors.Is(err, config.ErrLockedSetting) {
			return 0, err
		}
		return 0, fmt.Errorf("the backup's settings: %w (nothing restored; mymule restore on the computer itself restores everything)", err)
	}
	return len(values), nil
}
