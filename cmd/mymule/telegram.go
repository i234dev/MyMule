package main

import (
	"context"
	"sort"
	"strings"
	"time"

	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/release"
	"mymule/internal/server"
	"mymule/internal/telegram"
)

// startTelegram starts the Telegram bot of telegram_control, if set.
func startTelegram(ctx context.Context, e *engine) {
	if settings.TelegramControl == "" {
		return
	}
	token, chat, err := telegram.ParseControl(settings.TelegramControl)
	if err != nil {
		logf("telegram_control: %v", err)
		return
	}
	b := &telegram.Bot{Token: token, Chat: chat, Engine: botEngine{e}, Log: logf}
	logf("Telegram: answering chat %d", chat)
	go b.Run(ctx)
}

// botEngine is what the Telegram bot does in MyMule.
type botEngine struct{ e *engine }

// Search searches the servers and Kad, and puts first the videos the
// user's preferences for movies and series prefer (languages, resolution,
// no cam copies); what is not a video (music, books...) comes after, by
// sources.
func (b botEngine) Search(ctx context.Context, query string) ([]telegram.Found, error) {
	res, _, err := b.e.SearchGlobal(ctx, server.Query{Keywords: query}, 6*time.Second)
	if err != nil {
		return nil, err
	}
	p := b.e.prefs.Get().Search
	prefs := release.Prefs{Languages: p.Languages, Subs: p.Subs, Resolution: p.Resolution,
		MaxSize: int64(p.MaxSizeGB * (1 << 30)), NoCam: p.HideCam}
	if len(prefs.Languages) == 0 {
		prefs.Languages = settings.SearchLanguages
	}
	return rankFound(res, prefs), nil
}

// rankFound orders search results for the bot (see botEngine.Search).
func rankFound(res []server.Result, prefs release.Prefs) []telegram.Found {
	type cand struct {
		c      release.Candidate
		link   string
		scored bool
	}
	seen := map[ed2k.Hash]bool{}
	var cs []cand
	for _, r := range res {
		if seen[r.Hash] || r.Name == "" {
			continue
		}
		seen[r.Hash] = true
		c := release.Candidate{Name: r.Name, Size: int64(r.Size), Sources: int(r.Sources), Complete: int(r.CompleteSources)}
		// The servers matched the words already; what is scored here is
		// the copy (languages, resolution, source), so the name is its
		// own title, and an episode is taken as one.
		info := release.Parse(r.Name)
		scored := release.Evaluate(&c, release.Target{Titles: []string{r.Name}, Series: info.Season > 0 || info.Episode > 0}, prefs)
		if scored && c.Hidden {
			continue // a cam copy, too big...: not offered
		}
		cs = append(cs, cand{c, r.Link().String(), scored})
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].scored != cs[j].scored {
			return cs[i].scored
		}
		if cs[i].scored && cs[i].c.Score != cs[j].c.Score {
			return cs[i].c.Score > cs[j].c.Score
		}
		return cs[i].c.Sources > cs[j].c.Sources
	})
	out := make([]telegram.Found, 0, len(cs))
	for _, x := range cs {
		f := telegram.Found{Link: x.link, Name: x.c.Name, Size: x.c.Size, Sources: x.c.Sources}
		if x.scored {
			var about []string
			for _, l := range x.c.Info.Languages {
				about = append(about, strings.ToUpper(l))
			}
			if x.c.Info.Resolution != "" {
				about = append(about, x.c.Info.Resolution)
			}
			f.About = strings.Join(about, " · ")
		}
		out = append(out, f)
	}
	return out
}

// Add adds an ed2k link.
func (b botEngine) Add(link string) (string, error) {
	l, err := ed2k.ParseLink(link)
	if err != nil {
		return "", err
	}
	if err := b.e.AddLink(l); err != nil {
		return "", err
	}
	return l.Name, nil
}

// Downloads lists the downloads, unfinished first.
func (b botEngine) Downloads() []telegram.Download {
	_, files := b.e.Status()
	out := make([]telegram.Download, 0, len(files))
	for _, f := range files {
		d := telegram.Download{Name: f.Name, Speed: f.Speed, State: stateOf(f)}
		if f.Size > 0 {
			d.Progress = float64(f.Done) / float64(f.Size)
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return (out[i].State == "finished") != (out[j].State == "finished") && out[j].State == "finished"
	})
	return out
}

func stateOf(f download.FileStatus) string {
	switch {
	case f.Finished:
		return "finished"
	case f.Paused:
		return "paused"
	case f.Downloading > 0 || f.Speed > 0:
		return "downloading"
	case f.Queued > 0:
		return "queued"
	}
	return "stalled"
}
