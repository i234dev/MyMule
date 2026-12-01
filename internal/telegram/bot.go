// Package telegram lets the user control MyMule from Telegram: a bot that
// answers one chat only. A message is searched for on the eD2K network
// and Kad, and the best files come back with a button each to download
// them; ed2k:// links in a message are added; /status lists the
// downloads.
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

// Found is a file found by a search, best first.
type Found struct {
	Link    string // ed2k:// link
	Name    string
	Size    int64
	Sources int
	About   string // what was understood of it: "ES · 1080p", empty if nothing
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
	Search(ctx context.Context, query string) ([]Found, error)
	Add(link string) (name string, err error)
	Downloads() []Download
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
	searches map[int]searchResult // by number, the last maxSearches
	next     int
	strayLog time.Time // last time a message from another chat was logged
}

type searchResult struct {
	found []Found
	at    time.Time
}

const (
	maxSearches = 20
	searchTTL   = 2 * time.Hour
	shown       = 6 // results in a reply
	pollTimeout = 50 * time.Second
)

// ParseControl reads telegram_control: BOT_TOKEN/CHAT_ID.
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
			b.handle(ctx, u)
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
			if name, err := b.Engine.Add(l); err != nil {
				lines = append(lines, "✗ "+say(lang, "cannot add")+": "+err.Error())
			} else {
				lines = append(lines, "✓ "+say(lang, "added")+": "+name)
			}
		}
		b.send(ctx, strings.Join(lines, "\n"), nil)
		return
	}
	cmd, _, _ := strings.Cut(strings.ToLower(text), " ")
	cmd, _, _ = strings.Cut(cmd, "@") // /status@MyBot in groups
	switch cmd {
	case "/start", "/help", "/ayuda":
		b.send(ctx, say(lang, "help"), nil)
		return
	case "/status", "/estado":
		b.send(ctx, b.status(lang), nil)
		return
	}
	if strings.HasPrefix(cmd, "/") {
		for _, c := range []string{"/buscar ", "/search ", "/b "} {
			if strings.HasPrefix(strings.ToLower(text), c) {
				text = strings.TrimSpace(text[len(c):])
				cmd = ""
			}
		}
		if cmd != "" {
			b.send(ctx, say(lang, "help"), nil)
			return
		}
	}
	b.search(ctx, text, lang)
}

func (b *Bot) search(ctx context.Context, query, lang string) {
	if len(query) > 200 {
		query = query[:200]
	}
	b.send(ctx, say(lang, "searching")+" "+query+"…", nil)
	sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	found, err := b.Engine.Search(sctx, query)
	if err != nil {
		b.send(ctx, say(lang, "search failed")+": "+err.Error(), nil)
		return
	}
	if len(found) == 0 {
		b.send(ctx, say(lang, "nothing found")+": "+query, nil)
		return
	}
	if len(found) > shown {
		found = found[:shown]
	}
	b.mu.Lock()
	if b.searches == nil {
		b.searches = map[int]searchResult{}
	}
	b.next++
	n := b.next
	b.searches[n] = searchResult{found: found, at: time.Now()}
	delete(b.searches, n-maxSearches)
	b.mu.Unlock()

	var lines []string
	var row []button
	for i, f := range found {
		line := fmt.Sprintf("%d. %s\n    %s · %d %s", i+1, f.Name, size(f.Size), f.Sources, say(lang, "sources"))
		if f.About != "" {
			line += " · " + f.About
		}
		lines = append(lines, line)
		row = append(row, button{Text: "⬇ " + strconv.Itoa(i+1), Data: fmt.Sprintf("d:%d:%d", n, i)})
	}
	b.send(ctx, strings.Join(lines, "\n\n"), [][]button{row})
}

func (b *Bot) onButton(ctx context.Context, c *callback, lang string) {
	var n, i int
	if _, err := fmt.Sscanf(c.Data, "d:%d:%d", &n, &i); err != nil {
		b.answer(ctx, c.ID, "")
		return
	}
	b.mu.Lock()
	s, ok := b.searches[n]
	b.mu.Unlock()
	if !ok || time.Since(s.at) > searchTTL || i < 0 || i >= len(s.found) {
		b.answer(ctx, c.ID, say(lang, "search too old"))
		return
	}
	name, err := b.Engine.Add(s.found[i].Link)
	if err != nil {
		b.answer(ctx, c.ID, err.Error())
		b.send(ctx, "✗ "+say(lang, "cannot add")+": "+err.Error(), nil)
		return
	}
	b.answer(ctx, c.ID, say(lang, "added"))
	b.send(ctx, "✓ "+say(lang, "added")+": "+name, nil)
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
		"help":           "Write what you are looking for (a movie, a series, a song...) and I search the eD2K network and Kad: the best files come back with a button to download each.\nSend me ed2k:// links and I add them.\n/status: the downloads.",
		"searching":      "Searching",
		"search failed":  "The search failed",
		"nothing found":  "Nothing found",
		"sources":        "sources",
		"added":          "Added",
		"cannot add":     "Cannot add it",
		"search too old": "That search is too old: search again",
		"no downloads":   "No downloads.",
	},
	"es": {
		"help":           "Escríbeme lo que buscas (una película, una serie, una canción...) y lo busco en la red eD2K y en Kad: te devuelvo los mejores ficheros con un botón para descargar cada uno.\nMándame enlaces ed2k:// y los añado.\n/estado: las descargas.",
		"searching":      "Buscando",
		"search failed":  "La búsqueda ha fallado",
		"nothing found":  "No he encontrado nada",
		"sources":        "fuentes",
		"added":          "Añadido",
		"cannot add":     "No se puede añadir",
		"search too old": "Esa búsqueda es antigua: busca otra vez",
		"no downloads":   "No hay descargas.",
	},
}

func say(lang, key string) string {
	if s, ok := texts[lang][key]; ok {
		return s
	}
	return texts["en"][key]
}
