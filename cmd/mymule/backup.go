package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"mymule/internal/backup"
	"mymule/internal/config"
	"mymule/internal/fsutil"
)

// passwordEnv gives the backup password without asking (scripts, cron).
const passwordEnv = "MYMULE_BACKUP_PASSWORD"

// cmdBackup writes an encrypted backup of the data folder.
func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	out := fs.String("o", "mymule-backup-"+time.Now().Format("2006-01-02")+".mymule-backup", "file to write")
	fs.Parse(args)
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	if _, err := daemonClient(); err == nil {
		// What it keeps in memory is saved every few minutes.
		fmt.Fprintln(os.Stderr, "note: MyMule is running; the backup has its data as last saved (the web interface's backup saves first)")
	}
	pw, err := password(true)
	if err != nil {
		return err
	}
	data, err := backup.Create(dir, pw, version, time.Now())
	if err != nil {
		return err
	}
	if err := fsutil.WriteFile(*out, data, 0o600); err != nil {
		return err
	}
	fmt.Printf("backup written: %s (%d KB)\nKeep the password: without it the backup cannot be opened.\n", *out, (len(data)+1023)/1024)
	return nil
}

// cmdRestore restores a backup, all of it (mymule.conf included), with
// MyMule stopped: this is how to move MyMule to another computer.
func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: mymule restore <backup file>")
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	pw, err := password(false)
	if err != nil {
		return err
	}
	c, err := backup.Open(data, pw)
	if err != nil {
		return err
	}
	if conf, ok := c.Conf(); ok {
		if _, err := config.SettingsFromText(string(conf)); err != nil {
			return fmt.Errorf("the backup's mymule.conf does not read: %w", err)
		}
	}
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	if err := backup.Write(dir, c.Files); err != nil {
		return err
	}
	var names []string
	for name := range c.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Printf("restored into %s from the backup of %s (MyMule %s):\n  %s\n",
		dir, c.Manifest.Created.Local().Format("2006-01-02 15:04"), c.Manifest.Version, strings.Join(names, ", "))
	fmt.Println("Check the folders in mymule.conf (download_dir, temp_dir...) exist on this computer, then start MyMule.")
	return nil
}

// password reads the backup password from MYMULE_BACKUP_PASSWORD, or asks
// for it without showing it (twice for a new backup).
func password(confirm bool) (string, error) {
	if pw, ok := os.LookupEnv(passwordEnv); ok {
		return pw, nil
	}
	restore, ok := termSetup()
	if !ok {
		return "", fmt.Errorf("set the password in %s (no terminal to ask in)", passwordEnv)
	}
	defer restore()
	in := bufio.NewReader(os.Stdin)
	ask := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		var b []byte
		for {
			c, err := in.ReadByte()
			if err != nil {
				return "", err
			}
			switch c {
			case '\r', '\n':
				fmt.Fprintln(os.Stderr)
				return string(b), nil
			case 3: // Ctrl+C
				fmt.Fprintln(os.Stderr)
				return "", errors.New("cancelled")
			case 8, 127:
				if len(b) > 0 {
					b = b[:len(b)-1]
				}
			default:
				b = append(b, c)
			}
		}
	}
	pw, err := ask("Backup password: ")
	if err != nil || !confirm {
		return pw, err
	}
	if len(pw) < backup.MinPassword {
		return "", fmt.Errorf("the password must be at least %d characters", backup.MinPassword)
	}
	again, err := ask("Again: ")
	if err != nil {
		return "", err
	}
	if again != pw {
		return "", errors.New("the two passwords differ")
	}
	return pw, nil
}
