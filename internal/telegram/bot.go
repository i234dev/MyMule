// Package telegram lets the user control MyMule from Telegram: a bot that
// answers one chat only. For what the user writes it asks what it is: a
// movie or series (looked up in the movie database, then the best copies
// of the one chosen, downloaded into the library, or the wish list), or
// something else (searched for as it is). ed2k:// links in a message are
// added; /status lists the downloads.
//
// MyMule asks Telegram for messages (long polling): nothing needs to be
// reachable from the internet.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Found is a file found, best first.
type Found struct {
	Link    string // ed2k:// link
	Name    string
	Size    int64
	Sources int
	About   string // what was understood of it: "ES · 1080p", empty if nothing
}

// Work is a movie or series of the movie database.
type Work struct {
	ID     string
	Title  string
	Year   int
	Series bool
	About  string // a line about it
}

// Season is a season of a series.
type Season struct {
	Number   int
	Episodes int
}

// Download is a download as /status shows it.
type Download struct {
	Name     string
	Progress float64 // 0..1
	Speed    float64 // bytes/s
	State    string  // downloading, queued, stalled, paused, finished
}

// Engine is what the bot does in MyMule.
type Engine interface {
	// Search searches the network for anything (not a movie or series).
	Search(ctx context.Context, query string) ([]Found, error)
	// Add downloads link, into category's folder when not "".
	Add(link, category string) (name string, err error)
	Downloads() []Download
	Categories() []string
	// Media is nil without a movie database (the web interface off).
	Media() Media
}

// Media is what the bot does with movies and series.
type Media interface {
	Works(ctx context.Context, query, lang string) ([]Work, error)
	Seasons(ctx context.Context, id, lang string) ([]Season, error)
	// Releases are the copies of a movie, or of a series' episode (or
	// whole season, episode 0), best first.
	Releases(ctx context.Context, id, lang string, season, episode int) ([]Found, error)
	// AddMedia downloads link as that work's, into the library.
	AddMedia(ctx context.Context, link, id, lang string, season, episode int) (name string, err error)
	// Want puts it on the wish list (follow: every new episode of a
	// series), and says what was put there.
	Want(ctx context.Context, id, lang string, season, episode int, follow bool) (string, error)
}

// Bot is a Telegram bot for one chat.
type Bot struct {
	Token  string
	Chat   int64
	Engine Engine
	Log    func(format string, args ...any)
	// For tests: Telegram's address and the HTTP client.
	Base   string
	Client *http.Client

	mu       sync.Mutex
	flows    map[int]*flow // what each question is about, the last maxFlows
	next     int
	strayLog time.Time // last time a message from another chat was logged
	busy     chan struct{}
}

// flow is one search, from what the user wrote to the download.
type flow struct {
	mu              sync.Mutex // one button of it at a time
	query, lang     string
	at              time.Time
	works           []Work
	work            Work
	seasons         []Season
	season, episode int
	found           []Found
	media           bool // found are copies of work
	category        string
}

const (
	maxFlows    = 30
	flowTTL     = 2 * time.Hour
	shown       = 5 // files offered
	maxWorks    = 6
	pollTimeout = 50 * time.Second
	atOnce      = 4 // messages handled at the same time
)

func ParseControl(s string) (token string, chat int64, err error) {
	s = strings.TrimSpace(s)
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return "", 0, errors.New("use BOT_TOKEN/CHAT_ID")
	}
	token = s[:i]
	if !tokenRe.MatchString(token) {
		return "", 0, errors.New("the bot token is not one (it looks like 123456789:ABC...)")
	}
	chat, err = strconv.ParseInt(s[i+1:], 10, 64)
	if err != nil || chat == 0 {
		return "", 0, errors.New("the chat ID must be a number (your user ID, or a group's, negative)")
	}
	return token, chat, nil
}

var tokenRe = regexp.MustCompile(`^[0-9]{3,20}:[A-Za-z0-9_-]{20,100}$`)

// Run answers messages until ctx is done.
func (b *Bot) Run(ctx context.Context) {
	b.busy = make(chan struct{}, atOnce)
	defer func() { // wait for the messages being handled
		for range atOnce {
			b.busy <- struct{}{}
		}
	}()
	offset := 0
	failures := 0
	for ctx.Err() == nil {
		updates, err := b.updates(ctx, offset)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			if failures == 1 || failures%30 == 0 {
				b.log("telegram: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(time.Duration(failures)*5*time.Second, 2*time.Minute)):
			}
			continue
		}
		failures = 0
		for _, u := range updates {
			offset = max(offset, u.ID+1)
			// Searches take a while: a few at the same time, so a button
			// pressed meanwhile is not kept waiting.
			b.busy <- struct{}{}
			go func() {
				defer func() { <-b.busy }()
				b.handle(ctx, u)
			}()
		}
	}
}

// ---- Telegram's API ----

type update struct {
	ID       int       `json:"update_id"`
	Message  *message  `json:"message"`
	Callback *callback `json:"callback_query"`
}

type message struct {
	ID   int    `json:"message_id"`
	Chat chat   `json:"chat"`
	From *user  `json:"from"`
	Text string `json:"text"`
}

type chat struct {
	ID int64 `json:"id"`
}

type user struct {
	Language string `json:"language_code"`
}

type callback struct {
	ID      string   `json:"id"`
	From    *user    `json:"from"`
	Message *message `json:"message"`
	Data    string   `json:"data"`
}

type button struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

func (b *Bot) updates(ctx context.Context, offset int) ([]update, error) {
	q := url.Values{"timeout": {strconv.Itoa(int(pollTimeout.Seconds()))},
		"allowed_updates": {`["message","callback_query"]`}}
	if offset > 0 {
		q.Set("offset", strconv.Itoa(offset))
	}
	var out []update
	err := b.call(ctx, "getUpdates?"+q.Encode(), nil, &out, pollTimeout+15*time.Second)
	return out, err
}

func (b *Bot) send(ctx context.Context, text string, buttons [][]button) {
	body := map[string]any{"chat_id": b.Chat, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}}
	if len(buttons) > 0 {
		body["reply_markup"] = map[string]any{"inline_keyboard": buttons}
	}
	if err := b.call(ctx, "sendMessage", body, nil, 30*time.Second); err != nil {
		b.log("telegram: sending a message: %v", err)
	}
}

func (b *Bot) edit(ctx context.Context, msg int, text string, buttons [][]button) {
	body := map[string]any{"chat_id": b.Chat, "message_id": msg, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}}
	if len(buttons) > 0 {
		body["reply_markup"] = map[string]any{"inline_keyboard": buttons}
	}
	if err := b.call(ctx, "editMessageText", body, nil, 30*time.Second); err != nil && !strings.Contains(err.Error(), "not modified") {
		b.log("telegram: editing a message: %v", err)
	}
}

func (b *Bot) answer(ctx context.Context, id, text string) {
	b.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": id, "text": text}, nil, 30*time.Second)
}

// call calls a method of the bot API. Errors never carry the token (it is
// in the address).
func (b *Bot) call(ctx context.Context, method string, body any, out any, timeout time.Duration) error {
	base := b.Base
	if base == "" {
		base = "https://api.telegram.org"
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var req *http.Request
	var err error
	if body == nil {
		req, err = http.NewRequestWithContext(ctx, "GET", base+"/bot"+b.Token+"/"+method, nil)
	} else {
		data, _ := json.Marshal(body)
		req, err = http.NewRequestWithContext(ctx, "POST", base+"/bot"+b.Token+"/"+method, bytes.NewReader(data))
		if req != nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return errors.New("bad request")
	}
	client := b.Client
	if client == nil {
		client = &http.Client{}
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which has the token
		}
		return fmt.Errorf("%s: %v", strings.SplitN(method, "?", 2)[0], err)
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Result      json.RawMessage `json:"result"`
		Description string          `json:"description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return fmt.Errorf("%s: Telegram answered %s", strings.SplitN(method, "?", 2)[0], resp.Status)
	}
	if !r.OK {
		return fmt.Errorf("%s: %s", strings.SplitN(method, "?", 2)[0], r.Description)
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (b *Bot) log(format string, args ...any) {
	if b.Log != nil {
		b.Log(format, args...)
	}
}

// ---- what the bot does ----

func (b *Bot) handle(ctx context.Context, u update) {
	switch {
	case u.Message != nil:
		m := u.Message
		if m.Chat.ID != b.Chat {
			b.stray(m.Chat.ID)
			return
		}
		b.onMessage(ctx, m.Text, langOf(m.From))
	case u.Callback != nil:
		c := u.Callback
		if c.Message == nil || c.Message.Chat.ID != b.Chat {
			if c.Message != nil {
				b.stray(c.Message.Chat.ID)
			}
			return
		}
		b.onButton(ctx, c, langOf(c.From))
	}
}

// stray logs, at most every 10 minutes, that another chat wrote to the
// bot: it does nothing for anyone else.
func (b *Bot) stray(id int64) {
	b.mu.Lock()
	log := time.Since(b.strayLog) > 10*time.Minute
	if log {
		b.strayLog = time.Now()
	}
	b.mu.Unlock()
	if log {
		b.log("telegram: ignored a message from chat %d (only chat %d is answered)", id, b.Chat)
	}
}

var linkRe = regexp.MustCompile(`(?i)ed2k://\|file\|[^\s]+?\|/`)

func (b *Bot) onMessage(ctx context.Context, text, lang string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	if links := linkRe.FindAllString(text, 20); len(links) > 0 {
		var lines []string
		for _, l := range links {
			if name, err := b.Engine.Add(l, ""); err != nil {
				lines = append(lines, "✗ "+say(lang, "cannot add")+": "+err.Error())
			} else {
				lines = append(lines, "✓ "+say(lang, "added")+": "+name)
			}
		}
		b.send(ctx, strings.Join(lines, "\n"), nil)
		return
	}
	first, rest, _ := strings.Cut(text, " ")
	cmd, _, _ := strings.Cut(strings.ToLower(first), "@") // /status@MyBot in groups
	rest = strings.TrimSpace(rest)
	switch cmd {
	case "/start", "/help", "/ayuda":
		b.send(ctx, say(lang, "help"), nil)
		return
	case "/status", "/estado":
		b.send(ctx, b.status(lang), nil)
		return
	case "/movie", "/series", "/peli", "/pelicula", "/película", "/serie":
		if rest != "" {
			n, f := b.newFlow(rest, lang)
			b.works(ctx, 0, n, f)
			return
		}
	case "/other", "/otro", "/search", "/buscar":
		if rest != "" {
			n, f := b.newFlow(rest, lang)
			b.other(ctx, 0, n, f)
			return
		}
	}
	if strings.HasPrefix(cmd, "/") {
		b.send(ctx, say(lang, "help"), nil)
		return
	}
	n, f := b.newFlow(text, lang)
	if b.Engine.Media() == nil {
		b.other(ctx, 0, n, f)
		return
	}
	b.send(ctx, "«"+f.query+"»: "+say(lang, "what is it"), [][]button{{
		{Text: "🎬 " + say(lang, "movie/series"), Data: data('m', n)},
		{Text: "📁 " + say(lang, "other"), Data: data('o', n)},
		{Text: "✖ " + say(lang, "cancel"), Data: data('x', n)},
	}})
}

// newFlow starts a search and returns its number.
func (b *Bot) newFlow(query, lang string) (int, *flow) {
	if len(query) > 200 {
		query = query[:200]
	}
	f := &flow{query: query, lang: lang, at: time.Now()}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.flows == nil {
		b.flows = map[int]*flow{}
	}
	b.next++
	b.flows[b.next] = f
	delete(b.flows, b.next-maxFlows)
	return b.next, f
}

func data(kind byte, n int, args ...int) string {
	s := string(kind) + ":" + strconv.Itoa(n)
	for _, a := range args {
		s += ":" + strconv.Itoa(a)
	}
	return s
}

func (b *Bot) onButton(ctx context.Context, c *callback, lang string) {
	parts := strings.Split(c.Data, ":")
	if len(parts) < 2 || len(parts[0]) != 1 {
		b.answer(ctx, c.ID, "")
		return
	}
	n, err := strconv.Atoi(parts[1])
	arg := -1
	if len(parts) > 2 {
		if a, err := strconv.Atoi(parts[2]); err == nil {
			arg = a
		}
	}
	b.mu.Lock()
	f, ok := b.flows[n]
	b.mu.Unlock()
	if err != nil || !ok || time.Since(f.at) > flowTTL {
		b.answer(ctx, c.ID, say(lang, "too old"))
		return
	}
	b.answer(ctx, c.ID, "")
	f.mu.Lock()
	defer f.mu.Unlock()
	msg := c.Message.ID
	switch parts[0][0] {
	case 'x':
		b.edit(ctx, msg, "«"+f.query+"»: "+say(f.lang, "cancelled"), nil)
		b.mu.Lock()
		delete(b.flows, n)
		b.mu.Unlock()
	case 'm':
		b.works(ctx, msg, n, f)
	case 'o':
		b.other(ctx, msg, n, f)
	case 'c':
		cats := b.Engine.Categories()
		if arg >= 0 && arg < len(cats) {
			f.category = cats[arg]
		}
		b.searchOther(ctx, msg, n, f)
	case 'w':
		if arg < 0 || arg >= len(f.works) {
			return
		}
		f.work = f.works[arg]
		if !f.work.Series {
			b.releases(ctx, msg, n, f)
			return
		}
		if s, e := seasonEpisode(f.query); s > 0 {
			f.season, f.episode = s, e
			b.releases(ctx, msg, n, f)
			return
		}
		b.seasonsOf(ctx, msg, n, f)
	case 's':
		f.season, f.episode = arg, 0
		b.episodesOf(ctx, msg, n, f)
	case 'e':
		f.episode = max(arg, 0)
		b.releases(ctx, msg, n, f)
	case 'l', 'f':
		m := b.Engine.Media()
		if m == nil || f.work.ID == "" {
			return
		}
		follow := parts[0][0] == 'f'
		what, err := m.Want(ctx, f.work.ID, f.lang, f.season, f.episode, follow)
		if err != nil {
			b.send(ctx, "✗ "+say(f.lang, "cannot want")+": "+err.Error(), nil)
			return
		}
		key := "wanted"
		if follow {
			key = "following"
		}
		b.edit(ctx, msg, "⭐ "+say(f.lang, key)+": "+what, nil)
	case 'd':
		if arg < 0 || arg >= len(f.found) {
			return
		}
		b.download(ctx, f, f.found[arg])
	}
}

// works looks the query up in the movie database and offers what it found.
func (b *Bot) works(ctx context.Context, msg, n int, f *flow) {
	m := b.Engine.Media()
	if m == nil {
		b.other(ctx, msg, n, f)
		return
	}
	b.show(ctx, msg, say(f.lang, "looking up")+" «"+f.query+"»…", nil)
	query := f.query
	if s, _ := seasonEpisode(query); s > 0 {
		query = strings.TrimSpace(seasonEpisodeRe.ReplaceAllString(query, " "))
	}
	works, err := m.Works(ctx, query, f.lang)
	if err != nil {
		b.show(ctx, msg, "✗ "+err.Error(), [][]button{{{Text: "📁 " + say(f.lang, "search as other"), Data: data('o', n)}}})
		return
	}
	if len(works) > maxWorks {
		works = works[:maxWorks]
	}
	f.works = works
	if len(works) == 0 {
		b.show(ctx, msg, say(f.lang, "no work")+" «"+query+"».", [][]button{{
			{Text: "📁 " + say(f.lang, "search as other"), Data: data('o', n)},
			{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)},
		}})
		return
	}
	var rows [][]button
	for i, w := range works {
		rows = append(rows, []button{{Text: workLabel(w), Data: data('w', n, i)}})
	}
	rows = append(rows, []button{
		{Text: "📁 " + say(f.lang, "other"), Data: data('o', n)},
		{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)},
	})
	b.show(ctx, msg, "«"+f.query+"»: "+say(f.lang, "which one"), rows)
}

func workLabel(w Work) string {
	icon := "🎬 "
	if w.Series {
		icon = "📺 "
	}
	s := icon + w.Title
	if w.Year > 0 {
		s += " (" + strconv.Itoa(w.Year) + ")"
	}
	return s
}

// card is the head of a message about the chosen work.
func card(f *flow) string {
	s := workLabel(f.work)
	if f.work.Series && f.season > 0 {
		if f.episode > 0 {
			s += fmt.Sprintf(" · %dx%02d", f.season, f.episode)
		} else {
			s += " · " + say(f.lang, "season") + " " + strconv.Itoa(f.season)
		}
	}
	if f.work.About != "" {
		about := f.work.About
		if r := []rune(about); len(r) > 240 {
			about = string(r[:240]) + "…"
		}
		s += "\n" + about
	}
	return s
}

func (b *Bot) seasonsOf(ctx context.Context, msg, n int, f *flow) {
	m := b.Engine.Media()
	seasons, err := m.Seasons(ctx, f.work.ID, f.lang)
	if err != nil {
		b.show(ctx, msg, card(f)+"\n\n✗ "+err.Error(), nil)
		return
	}
	f.seasons = seasons
	var rows [][]button
	var row []button
	for _, s := range seasons {
		row = append(row, button{Text: say(f.lang, "S") + strconv.Itoa(s.Number), Data: data('s', n, s.Number)})
		if len(row) == 6 {
			rows, row = append(rows, row), nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	rows = append(rows, []button{
		{Text: "⭐ " + say(f.lang, "follow"), Data: data('f', n)},
		{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)},
	})
	b.show(ctx, msg, card(f)+"\n\n"+say(f.lang, "which season"), rows)
}

func (b *Bot) episodesOf(ctx context.Context, msg, n int, f *flow) {
	episodes := 0
	for _, s := range f.seasons {
		if s.Number == f.season {
			episodes = s.Episodes
		}
	}
	rows := [][]button{{{Text: say(f.lang, "whole season"), Data: data('e', n, 0)}}}
	var row []button
	for e := 1; e <= min(episodes, 60); e++ {
		row = append(row, button{Text: strconv.Itoa(e), Data: data('e', n, e)})
		if len(row) == 8 {
			rows, row = append(rows, row), nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	rows = append(rows, []button{{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)}})
	b.show(ctx, msg, card(f)+"\n\n"+say(f.lang, "which episode"), rows)
}

// releases offers the best copies of the chosen work.
func (b *Bot) releases(ctx context.Context, msg, n int, f *flow) {
	m := b.Engine.Media()
	b.show(ctx, msg, card(f)+"\n\n"+say(f.lang, "searching copies")+"…", nil)
	found, err := m.Releases(ctx, f.work.ID, f.lang, f.season, f.episode)
	want := []button{
		{Text: "⭐ " + say(f.lang, "wish list"), Data: data('l', n)},
		{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)},
	}
	if err != nil {
		b.show(ctx, msg, card(f)+"\n\n✗ "+err.Error(), [][]button{want})
		return
	}
	f.found, f.media = cut(found), true
	if len(f.found) == 0 {
		b.show(ctx, msg, card(f)+"\n\n"+say(f.lang, "no copies"), [][]button{want})
		return
	}
	b.show(ctx, msg, card(f)+"\n\n"+list(f.found, f.lang), [][]button{downloadRow(n, f.found), want})
}

// other searches the query as it is (asking for a category first, if
// there are any).
func (b *Bot) other(ctx context.Context, msg, n int, f *flow) {
	cats := b.Engine.Categories()
	if len(cats) == 0 {
		b.searchOther(ctx, msg, n, f)
		return
	}
	var rows [][]button
	var row []button
	for i, c := range cats {
		row = append(row, button{Text: c, Data: data('c', n, i)})
		if len(row) == 3 {
			rows, row = append(rows, row), nil
		}
	}
	row = append(row, button{Text: say(f.lang, "no category"), Data: data('c', n, len(cats))})
	rows = append(rows, row, []button{{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)}})
	b.show(ctx, msg, "«"+f.query+"»: "+say(f.lang, "which category"), rows)
}

func (b *Bot) searchOther(ctx context.Context, msg, n int, f *flow) {
	b.show(ctx, msg, say(f.lang, "searching")+" «"+f.query+"»…", nil)
	sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	found, err := b.Engine.Search(sctx, f.query)
	if err != nil {
		b.show(ctx, msg, say(f.lang, "search failed")+": "+err.Error(), nil)
		return
	}
	f.found, f.media = cut(found), false
	if len(f.found) == 0 {
		b.show(ctx, msg, say(f.lang, "nothing found")+": «"+f.query+"»", nil)
		return
	}
	head := "«" + f.query + "»"
	if f.category != "" {
		head += " → " + f.category
	}
	b.show(ctx, msg, head+"\n\n"+list(f.found, f.lang), [][]button{downloadRow(n, f.found),
		{{Text: "✖ " + say(f.lang, "cancel"), Data: data('x', n)}}})
}

func (b *Bot) download(ctx context.Context, f *flow, x Found) {
	var name string
	var err error
	if f.media {
		name, err = b.Engine.Media().AddMedia(ctx, x.Link, f.work.ID, f.lang, f.season, f.episode)
	} else {
		name, err = b.Engine.Add(x.Link, f.category)
	}
	if err != nil {
		b.send(ctx, "✗ "+say(f.lang, "cannot add")+": "+err.Error(), nil)
		return
	}
	line := "✓ " + say(f.lang, "added") + ": " + name
	switch {
	case f.media:
		line += "\n" + say(f.lang, "to library")
	case f.category != "":
		line += "\n→ " + f.category
	}
	b.send(ctx, line, nil)
}

func cut(found []Found) []Found {
	if len(found) > shown {
		return found[:shown]
	}
	return found
}

func list(found []Found, lang string) string {
	var lines []string
	for i, f := range found {
		line := fmt.Sprintf("%d. %s\n    %s · %d %s", i+1, f.Name, size(f.Size), f.Sources, say(lang, "sources"))
		if f.About != "" {
			line += " · " + f.About
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n\n")
}

func downloadRow(n int, found []Found) []button {
	var row []button
	for i := range found {
		row = append(row, button{Text: "⬇ " + strconv.Itoa(i+1), Data: data('d', n, i)})
	}
	return row
}

// show edits message msg (0: sends a new one).
func (b *Bot) show(ctx context.Context, msg int, text string, buttons [][]button) {
	if msg == 0 {
		b.send(ctx, text, buttons)
		return
	}
	b.edit(ctx, msg, text, buttons)
}

var seasonEpisodeRe = regexp.MustCompile(`(?i)\b(?:s(\d{1,2})(?:\s*e(\d{1,3}))?|(\d{1,2})x(\d{1,3}))\b`)

// seasonEpisode reads "2x05", "s02e05" or "s02" in what the user wrote.
func seasonEpisode(q string) (season, episode int) {
	m := seasonEpisodeRe.FindStringSubmatch(q)
	if m == nil {
		return 0, 0
	}
	if m[1] != "" {
		season, _ = strconv.Atoi(m[1])
		episode, _ = strconv.Atoi(m[2])
	} else {
		season, _ = strconv.Atoi(m[3])
		episode, _ = strconv.Atoi(m[4])
	}
	return season, episode
}

func (b *Bot) status(lang string) string {
	dls := b.Engine.Downloads()
	if len(dls) == 0 {
		return say(lang, "no downloads")
	}
	var lines []string
	for i, d := range dls {
		if i == 15 {
			lines = append(lines, fmt.Sprintf("… +%d", len(dls)-i))
			break
		}
		line := fmt.Sprintf("%s %s — %.0f%%", stateIcon(d.State), d.Name, d.Progress*100)
		if d.Speed > 0 {
			line += " · " + size(int64(d.Speed)) + "/s"
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func stateIcon(s string) string {
	switch s {
	case "downloading":
		return "⬇"
	case "finished":
		return "✓"
	case "paused":
		return "⏸"
	}
	return "…"
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// ---- languages ----

func langOf(u *user) string {
	if u != nil && strings.HasPrefix(strings.ToLower(u.Language), "es") {
		return "es"
	}
	return "en"
}

var texts = map[string]map[string]string{
	"en": {
		"help":             "Write what you are looking for and I ask you what it is:\n🎬 a movie or series: I look it up, you choose which, and I offer its best copies (it goes into your library), or put it on the wish list.\n📁 something else (music, books, programs...): I search for it as it is.\nTo skip the question: /movie matrix, /series breaking bad 2x05, /other something.\nSend me ed2k:// links and I add them. /status: the downloads.",
		"what is it":       "what is it?",
		"movie/series":     "Movie/series",
		"other":            "Other",
		"cancel":           "Cancel",
		"cancelled":        "cancelled.",
		"looking up":       "Looking up",
		"which one":        "which one?",
		"no work":          "No movie or series found for",
		"search as other":  "Search as other",
		"season":           "season",
		"S":                "S",
		"which season":     "Which season?",
		"follow":           "Follow the series",
		"whole season":     "Whole season",
		"which episode":    "The whole season, or an episode?",
		"searching copies": "Searching for copies",
		"no copies":        "No copies found now. Put it on the wish list and I download it when it shows up.",
		"wish list":        "Wish list",
		"wanted":           "On the wish list",
		"following":        "Following: every new episode will be downloaded",
		"cannot want":      "Cannot put it on the wish list",
		"which category":   "which category?",
		"no category":      "None",
		"to library":       "It goes into your library when it finishes.",
		"searching":        "Searching",
		"search failed":    "The search failed",
		"nothing found":    "Nothing found",
		"sources":          "sources",
		"added":            "Added",
		"cannot add":       "Cannot add it",
		"too old":          "That search is too old: write it again",
		"no downloads":     "No downloads.",
	},
	"es": {
		"help":             "Escríbeme lo que buscas y te pregunto qué es:\n🎬 una película o serie: la busco, eliges cuál y te ofrezco sus mejores copias (va a tu biblioteca), o la apunto en la lista de deseos.\n📁 otra cosa (música, libros, programas...): la busco tal cual.\nPara saltarte la pregunta: /peli matrix, /serie breaking bad 2x05, /otro algo.\nMándame enlaces ed2k:// y los añado. /estado: las descargas.",
		"what is it":       "¿qué es?",
		"movie/series":     "Peli/serie",
		"other":            "Otro",
		"cancel":           "Cancelar",
		"cancelled":        "cancelado.",
		"looking up":       "Buscando",
		"which one":        "¿cuál?",
		"no work":          "No encuentro ninguna película o serie que se llame",
		"search as other":  "Buscar como otro",
		"season":           "temporada",
		"S":                "T",
		"which season":     "¿Qué temporada?",
		"follow":           "Seguir la serie",
		"whole season":     "Temporada completa",
		"which episode":    "¿La temporada completa o un capítulo?",
		"searching copies": "Buscando copias",
		"no copies":        "Ahora no hay copias. Apúntala en la lista de deseos y la descargo cuando aparezca.",
		"wish list":        "Lista de deseos",
		"wanted":           "Apuntado en la lista de deseos",
		"following":        "Siguiendo: descargaré cada capítulo nuevo",
		"cannot want":      "No se puede apuntar en la lista de deseos",
		"which category":   "¿en qué categoría?",
		"no category":      "Ninguna",
		"to library":       "Irá a tu biblioteca cuando termine.",
		"searching":        "Buscando",
		"search failed":    "La búsqueda ha fallado",
		"nothing found":    "No he encontrado nada",
		"sources":          "fuentes",
		"added":            "Añadido",
		"cannot add":       "No se puede añadir",
		"too old":          "Esa búsqueda es antigua: escríbela otra vez",
		"no downloads":     "No hay descargas.",
	},
}

func say(lang, key string) string {
	if s, ok := texts[lang][key]; ok {
		return s
	}
	return texts["en"][key]
}
