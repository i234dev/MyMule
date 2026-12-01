package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"mymule/internal/api"
	"mymule/internal/download"
	"mymule/internal/ed2k"
	"mymule/internal/library"
	"mymule/internal/meta"
	"mymule/internal/release"
	"mymule/internal/server"
	"mymule/internal/telegram"
)

// startTelegram starts the Telegram bot of telegram_control, if set. With
// the web interface on, it also does movies and series as it does.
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
			f.About = about(x.c.Info)
		}
		out = append(out, f)
	}
	return out
}

// Add adds an ed2k link, to go into category's folder when not "".
func (b botEngine) Add(link, category string) (string, error) {
	l, err := ed2k.ParseLink(link)
	if err != nil {
		return "", err
	}
	if category != "" {
		c, ok := b.e.prefs.Category(category)
		if !ok {
			return "", fmt.Errorf("no category called %s (or its folder is no longer accepted)", category)
		}
		category = c.Name
	}
	if err := b.e.AddLink(l); err != nil {
		return "", err
	}
	if category != "" {
		b.e.items.Put(l.Hash.String(), library.Item{Kind: library.KindCategory, Category: category})
	}
	return l.Name, nil
}

// Categories are the names of the usable categories.
func (b botEngine) Categories() []string {
	var out []string
	for _, c := range b.e.prefs.Categories() {
		out = append(out, c.Name)
	}
	return out
}

// Media is what the web interface does for movies and series (nil when it
// is off, or the movie database too).
func (b botEngine) Media() telegram.Media {
	if b.e.rest == nil || !b.e.rest.MediaEnabled() {
		return nil
	}
	return botMedia{b.e.rest}
}

// botMedia is the web interface's movies and series, for the bot.
type botMedia struct{ r *api.REST }

func (m botMedia) Works(ctx context.Context, query, lang string) ([]telegram.Work, error) {
	works, err := m.r.SearchWorks(ctx, query, lang)
	if err != nil {
		return nil, err
	}
	out := make([]telegram.Work, 0, len(works))
	for _, w := range works {
		out = append(out, telegram.Work{ID: w.ID, Title: w.Title, Year: w.Year, Series: w.Kind == meta.Series, About: w.Description})
	}
	return out, nil
}

func (m botMedia) Seasons(ctx context.Context, id, lang string) ([]telegram.Season, error) {
	w, err := m.r.GetWork(ctx, id, lang)
	if err != nil {
		return nil, err
	}
	var out []telegram.Season
	for _, s := range w.Seasons {
		if s.Number > 0 { // not the specials
			out = append(out, telegram.Season{Number: s.Number, Episodes: s.Episodes})
		}
	}
	return out, nil
}

func (m botMedia) Releases(ctx context.Context, id, lang string, season, episode int) ([]telegram.Found, error) {
	rels, _, err := m.r.FindReleases(ctx, id, lang, season, episode)
	if err != nil {
		return nil, err
	}
	var out []telegram.Found
	for _, x := range rels {
		if x.Hidden {
			continue // a cam copy, too big, not out yet...
		}
		out = append(out, telegram.Found{Link: x.Link, Name: x.Name, Size: x.Size, Sources: x.Sources, About: about(x.Info)})
	}
	return out, nil
}

func (m botMedia) AddMedia(ctx context.Context, link, id, lang string, season, episode int) (string, error) {
	l, err := ed2k.ParseLink(link)
	if err != nil {
		return "", err
	}
	if err := m.r.AddMedia(ctx, l, id, lang, season, episode); err != nil {
		return "", err
	}
	return l.Name, nil
}

// Want puts it on the wish list. A followed series is followed from its
// last season: its episodes, and the new ones (not every season before).
func (m botMedia) Want(ctx context.Context, id, lang string, season, episode int, follow bool) (string, error) {
	from := 0
	if follow {
		w, err := m.r.GetWork(ctx, id, lang)
		if err != nil {
			return "", err
		}
		for _, s := range w.Seasons {
			from = max(from, s.Number)
		}
		from = max(from, 1)
	}
	e, err := m.r.Want(ctx, id, lang, season, episode, follow, from, time.Time{})
	if err != nil {
		return "", err
	}
	what := e.Title
	if e.Year > 0 {
		what += fmt.Sprintf(" (%d)", e.Year)
	}
	switch {
	case follow:
		what += fmt.Sprintf(", T%d →", from)
	case e.Season > 0 && e.Episode > 0:
		what += fmt.Sprintf(" %dx%02d", e.Season, e.Episode)
	case e.Season > 0:
		what += fmt.Sprintf(" T%d", e.Season)
	}
	return what, nil
}

func about(info release.Info) string {
	var parts []string
	for _, l := range info.Languages {
		parts = append(parts, strings.ToUpper(l))
	}
	if info.Resolution != "" {
		parts = append(parts, info.Resolution)
	}
	return strings.Join(parts, " · ")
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
