package telegram

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const token = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// fakeTelegram serves the bot API: updates given by the test, one batch per
// getUpdates, and records what the bot sends and edits.
type fakeTelegram struct {
	mu      sync.Mutex
	pending [][]update
	out     []map[string]any // sendMessage and editMessageText, in order
	nextID  int
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/bot"+token+"/") {
		http.NotFound(w, r)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, "/bot"+token+"/")
	reply := func(v any) {
		b, _ := json.Marshal(map[string]any{"ok": true, "result": v})
		w.Write(b)
	}
	switch method {
	case "getUpdates":
		f.mu.Lock()
		var batch []update
		if len(f.pending) > 0 {
			batch, f.pending = f.pending[0], f.pending[1:]
		}
		f.mu.Unlock()
		if batch == nil {
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Millisecond):
			}
			batch = []update{}
		}
		reply(batch)
	case "sendMessage", "editMessageText":
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		body["method"] = method
		f.mu.Lock()
		f.nextID++
		if method == "sendMessage" {
			body["message_id"] = float64(f.nextID)
		}
		f.out = append(f.out, body)
		f.mu.Unlock()
		reply(map[string]any{"message_id": f.nextID})
	case "answerCallbackQuery":
		reply(true)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeTelegram) push(us ...update) {
	f.mu.Lock()
	f.pending = append(f.pending, us)
	f.mu.Unlock()
}

// waitFor waits for a message (sent or edited) whose text has want, and
// returns it.
func (f *fakeTelegram) waitFor(t *testing.T, want string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		for i := len(f.out) - 1; i >= 0; i-- {
			if text, _ := f.out[i]["text"].(string); strings.Contains(text, want) {
				m := f.out[i]
				f.out = append(f.out[:i], f.out[i+1:]...)
				f.mu.Unlock()
				return m
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var texts []string
	for _, m := range f.out {
		texts = append(texts, fmt.Sprint(m["text"]))
	}
	t.Fatalf("no message with %q; there are: %q", want, texts)
	return nil
}

// buttons returns the buttons of a message: text -> data.
func buttons(m map[string]any) map[string]string {
	out := map[string]string{}
	rm, _ := m["reply_markup"].(map[string]any)
	rows, _ := rm["inline_keyboard"].([]any)
	for _, row := range rows {
		for _, b := range row.([]any) {
			bm := b.(map[string]any)
			out[bm["text"].(string)] = bm["callback_data"].(string)
		}
	}
	return out
}

type fakeEngine struct {
	mu       sync.Mutex
	added    []string // link|category, or media:link|work|season|episode
	wanted   []string
	releases []string // id|season|episode asked
	noMedia  bool
	cats     []string
}

func (e *fakeEngine) Search(ctx context.Context, q string) ([]Found, error) {
	switch q {
	case "nada":
		return nil, nil
	case "roto":
		return nil, errors.New("no server")
	}
	var out []Found
	for i := range 8 {
		out = append(out, Found{Link: fmt.Sprintf("ed2k://|file|other%d.mp3|1000|%032d|/", i, i), Name: fmt.Sprintf("%s %d.mp3", q, i), Size: 5 << 20, Sources: 10 - i})
	}
	return out, nil
}

func (e *fakeEngine) Add(link, category string) (string, error) {
	if strings.Contains(link, "|bad|") {
		return "", errors.New("bad link")
	}
	e.mu.Lock()
	e.added = append(e.added, link+"|"+category)
	e.mu.Unlock()
	return "added.file", nil
}

func (e *fakeEngine) Downloads() []Download {
	return []Download{{Name: "uno.mkv", Progress: 0.5, Speed: 2 << 20, State: "downloading"}}
}

func (e *fakeEngine) Categories() []string { return e.cats }

func (e *fakeEngine) Media() Media {
	if e.noMedia {
		return nil
	}
	return e
}

func (e *fakeEngine) Works(ctx context.Context, q, lang string) ([]Work, error) {
	if q == "nada" {
		return nil, nil
	}
	return []Work{
		{ID: "m1", Title: "Matrix", Year: 1999, About: "Un hacker descubre la verdad."},
		{ID: "m2", Title: "Matrix Reloaded", Year: 2003},
		{ID: "s1", Title: "Breaking Bad", Year: 2008, Series: true},
	}, nil
}

func (e *fakeEngine) Seasons(ctx context.Context, id, lang string) ([]Season, error) {
	return []Season{{1, 7}, {2, 13}}, nil
}

func (e *fakeEngine) Releases(ctx context.Context, id, lang string, season, episode int) ([]Found, error) {
	e.mu.Lock()
	e.releases = append(e.releases, fmt.Sprintf("%s|%d|%d", id, season, episode))
	e.mu.Unlock()
	var out []Found
	for i := range 7 {
		out = append(out, Found{Link: fmt.Sprintf("ed2k://|file|%s-%d.mkv|1000|%032d|/", id, i, i), Name: fmt.Sprintf("%s copy %d.mkv", id, i), Size: 2 << 30, Sources: 9 - i, About: "ES · 1080p"})
	}
	return out, nil
}

func (e *fakeEngine) AddMedia(ctx context.Context, link, id, lang string, season, episode int) (string, error) {
	e.mu.Lock()
	e.added = append(e.added, fmt.Sprintf("media:%s|%s|%d|%d", link, id, season, episode))
	e.mu.Unlock()
	return id + ".mkv", nil
}

func (e *fakeEngine) Want(ctx context.Context, id, lang string, season, episode int, follow bool) (string, error) {
	e.mu.Lock()
	e.wanted = append(e.wanted, fmt.Sprintf("%s|%d|%d|%v", id, season, episode, follow))
	e.mu.Unlock()
	return "Breaking Bad (2008)", nil
}

func (e *fakeEngine) last(t *testing.T, of *[]string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		if len(*of) > 0 {
			s := (*of)[len(*of)-1]
			e.mu.Unlock()
			return s
		}
		e.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing done")
	return ""
}

func startBot(t *testing.T, eng *fakeEngine) *fakeTelegram {
	t.Helper()
	tg := &fakeTelegram{}
	srv := httptest.NewServer(tg)
	t.Cleanup(srv.Close)
	b := &Bot{Token: token, Chat: 42, Engine: eng, Base: srv.URL}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return tg
}

var updateID = 0

func msg(chatID int64, text, lang string) update {
	updateID++
	return update{ID: updateID, Message: &message{ID: updateID, Chat: chat{ID: chatID}, From: &user{Language: lang}, Text: text}}
}

// press presses a button of message m.
func press(chatID int64, m map[string]any, data string) update {
	updateID++
	id, _ := m["message_id"].(float64)
	return update{ID: updateID, Callback: &callback{ID: fmt.Sprint(updateID), From: &user{Language: "es"},
		Message: &message{ID: int(id), Chat: chat{ID: chatID}}, Data: data}}
}

// A movie: what is it, which one, its best copies; a copy goes into the
// library.
func TestMovie(t *testing.T) {
	eng := &fakeEngine{}
	tg := startBot(t, eng)
	tg.push(msg(42, "Matrix", "es"))
	q := tg.waitFor(t, "«Matrix»: ¿qué es?")
	bs := buttons(q)
	if len(bs) != 3 || bs["🎬 Peli/serie"] == "" || bs["📁 Otro"] == "" || bs["✖ Cancelar"] == "" {
		t.Fatalf("buttons %v", bs)
	}
	tg.push(press(42, q, bs["🎬 Peli/serie"]))
	works := tg.waitFor(t, "¿cuál?")
	wb := buttons(works)
	if wb["🎬 Matrix (1999)"] == "" || wb["📺 Breaking Bad (2008)"] == "" {
		t.Fatalf("works %v", wb)
	}
	works["message_id"] = q["message_id"]
	tg.push(press(42, works, wb["🎬 Matrix (1999)"]))
	copies := tg.waitFor(t, "m1 copy 0.mkv")
	if copies["method"] != "editMessageText" || !strings.Contains(copies["text"].(string), "Un hacker descubre") || strings.Contains(copies["text"].(string), "copy 5") {
		t.Fatalf("copies: %v", copies)
	}
	cb := buttons(copies)
	if cb["⬇ 5"] == "" || cb["⬇ 6"] != "" || cb["⭐ Lista de deseos"] == "" {
		t.Fatalf("copy buttons %v", cb)
	}
	copies["message_id"] = q["message_id"]
	tg.push(press(42, copies, cb["⬇ 2"]))
	tg.waitFor(t, "Irá a tu biblioteca")
	if got := eng.last(t, &eng.added); !strings.HasPrefix(got, "media:ed2k://|file|m1-1.mkv") || !strings.HasSuffix(got, "|m1|0|0") {
		t.Fatalf("added %s", got)
	}
}

// A series: the episode in what was written goes straight to its copies;
// otherwise season, then episode (or the whole season); and it can be
// followed.
func TestSeries(t *testing.T) {
	eng := &fakeEngine{}
	tg := startBot(t, eng)
	pick := func(text string) map[string]any {
		tg.push(msg(42, text, "es"))
		q := tg.waitFor(t, "«"+text+"»: ¿qué es?")
		tg.push(press(42, q, buttons(q)["🎬 Peli/serie"]))
		works := tg.waitFor(t, "¿cuál?")
		works["message_id"] = q["message_id"]
		tg.push(press(42, works, buttons(works)["📺 Breaking Bad (2008)"]))
		return q
	}

	q := pick("breaking bad 2x05")
	tg.waitFor(t, "s1 copy 0.mkv")
	if got := eng.last(t, &eng.releases); got != "s1|2|5" {
		t.Fatalf("releases of %s", got)
	}

	q = pick("breaking bad")
	seasons := tg.waitFor(t, "¿Qué temporada?")
	sb := buttons(seasons)
	if sb["T1"] == "" || sb["T2"] == "" || sb["⭐ Seguir la serie"] == "" {
		t.Fatalf("seasons %v", sb)
	}
	seasons["message_id"] = q["message_id"]
	tg.push(press(42, seasons, sb["T2"]))
	eps := tg.waitFor(t, "¿La temporada completa o un capítulo?")
	eb := buttons(eps)
	if eb["13"] == "" || eb["14"] != "" || eb["Temporada completa"] == "" {
		t.Fatalf("episodes %v", eb)
	}
	eps["message_id"] = q["message_id"]
	tg.push(press(42, eps, eb["3"]))
	copies := tg.waitFor(t, "s1 copy 0.mkv")
	if !strings.Contains(copies["text"].(string), "2x03") {
		t.Fatalf("card %q", copies["text"])
	}
	copies["message_id"] = q["message_id"]
	tg.push(press(42, copies, buttons(copies)["⭐ Lista de deseos"]))
	tg.waitFor(t, "Apuntado en la lista de deseos")
	if got := eng.last(t, &eng.wanted); got != "s1|2|3|false" {
		t.Fatalf("wanted %s", got)
	}

	q = pick("breaking bad")
	seasons = tg.waitFor(t, "¿Qué temporada?")
	seasons["message_id"] = q["message_id"]
	tg.push(press(42, seasons, buttons(seasons)["⭐ Seguir la serie"]))
	tg.waitFor(t, "Siguiendo")
	if got := eng.last(t, &eng.wanted); got != "s1|0|0|true" {
		t.Fatalf("followed %s", got)
	}
}

// Something else: a category first when there are any, then the search as
// it is; a file goes into that category.
func TestOther(t *testing.T) {
	eng := &fakeEngine{cats: []string{"Música", "Libros"}}
	tg := startBot(t, eng)
	tg.push(msg(42, "queen", "es"))
	q := tg.waitFor(t, "«queen»: ¿qué es?")
	tg.push(press(42, q, buttons(q)["📁 Otro"]))
	cats := tg.waitFor(t, "¿en qué categoría?")
	cats["message_id"] = q["message_id"]
	tg.push(press(42, cats, buttons(cats)["Música"]))
	found := tg.waitFor(t, "queen 0.mp3")
	if !strings.Contains(found["text"].(string), "→ Música") {
		t.Fatalf("found %q", found["text"])
	}
	found["message_id"] = q["message_id"]
	tg.push(press(42, found, buttons(found)["⬇ 1"]))
	tg.waitFor(t, "→ Música")
	if got := eng.last(t, &eng.added); !strings.HasSuffix(got, "|Música") || !strings.Contains(got, "other0.mp3") {
		t.Fatalf("added %s", got)
	}

	// Cancel.
	tg.push(msg(42, "algo", "es"))
	q = tg.waitFor(t, "«algo»: ¿qué es?")
	tg.push(press(42, q, buttons(q)["✖ Cancelar"]))
	if c := tg.waitFor(t, "cancelado"); len(buttons(c)) != 0 {
		t.Fatal("buttons left after cancelling")
	}
}

// Without a movie database everything is searched as it is.
func TestNoMedia(t *testing.T) {
	eng := &fakeEngine{noMedia: true}
	tg := startBot(t, eng)
	tg.push(msg(42, "Matrix", "en"))
	tg.waitFor(t, "Matrix 0.mp3")
}

// ed2k links are added; /estado lists the downloads; other chats get
// nothing, and their buttons do nothing; failed searches say why.
func TestLinksStatusAndOtherChats(t *testing.T) {
	eng := &fakeEngine{noMedia: true}
	tg := startBot(t, eng)
	tg.push(msg(7, "Matrix", "es"), // another chat
		update{ID: 900, Callback: &callback{ID: "x", Message: &message{Chat: chat{ID: 7}}, Data: "d:1:0"}},
		msg(42, "mira: ed2k://|file|a.iso|5|0123456789ABCDEF0123456789ABCDEF|/ y ed2k://|file|bad|5|0123456789ABCDEF0123456789ABCDEF|/", "en"))
	links := tg.waitFor(t, "Added")
	if text := links["text"].(string); !strings.Contains(text, "✓ Added: added.file") || !strings.Contains(text, "✗ Cannot add it: bad link") {
		t.Fatalf("links: %q", text)
	}
	tg.push(msg(42, "/estado", "es"))
	tg.waitFor(t, "uno.mkv — 50%")
	tg.push(msg(42, "nada", "es"))
	tg.waitFor(t, "No he encontrado nada")
	tg.push(msg(42, "roto", "en"))
	tg.waitFor(t, "The search failed: no server")
	tg.mu.Lock()
	defer tg.mu.Unlock()
	for _, m := range tg.out {
		if m["chat_id"].(float64) != 42 {
			t.Fatalf("a message to chat %v", m["chat_id"])
		}
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.added) != 1 {
		t.Fatalf("added %v (another chat's button?)", eng.added)
	}
}

func TestSeasonEpisode(t *testing.T) {
	for q, want := range map[string][2]int{"breaking bad 2x05": {2, 5}, "the office S03E12": {3, 12},
		"lost s02": {2, 0}, "matrix 1999": {0, 0}, "1080p": {0, 0}} {
		if s, e := seasonEpisode(q); s != want[0] || e != want[1] {
			t.Errorf("%q: %d %d", q, s, e)
		}
	}
}

func TestParseControl(t *testing.T) {
	if tok, chat, err := ParseControl(token + "/-1001234"); err != nil || tok != token || chat != -1001234 {
		t.Fatalf("%q %d %v", tok, chat, err)
	}
	for _, bad := range []string{"", token, "nonsense/42", token + "/x", token + "/0"} {
		if _, _, err := ParseControl(bad); err == nil {
			t.Errorf("%q taken", bad)
		} else if strings.Contains(err.Error(), "AAAAAAAA") {
			t.Errorf("the error repeats the token: %v", err)
		}
	}
}
