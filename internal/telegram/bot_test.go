package telegram

import (
	"context"
	"encoding/json"
	"errors"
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
// getUpdates, and records what the bot sends.
type fakeTelegram struct {
	mu      sync.Mutex
	pending [][]update
	sent    []map[string]any
	answers []map[string]any
	notify  chan struct{}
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
			case <-time.After(50 * time.Millisecond):
			}
			batch = []update{}
		}
		reply(batch)
	case "sendMessage", "answerCallbackQuery":
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		f.mu.Lock()
		if method == "sendMessage" {
			f.sent = append(f.sent, body)
		} else {
			f.answers = append(f.answers, body)
		}
		f.mu.Unlock()
		reply(map[string]any{})
		select {
		case f.notify <- struct{}{}:
		default:
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeTelegram) push(us ...update) {
	f.mu.Lock()
	f.pending = append(f.pending, us)
	f.mu.Unlock()
}

// waitSent waits until the bot has sent n messages.
func (f *fakeTelegram) waitSent(t *testing.T, n int) []map[string]any {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		f.mu.Lock()
		if len(f.sent) >= n {
			out := append([]map[string]any{}, f.sent...)
			f.mu.Unlock()
			return out
		}
		f.mu.Unlock()
		select {
		case <-f.notify:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("the bot sent %d messages, want %d", len(f.sent), n)
		}
	}
}

type fakeEngine struct {
	mu    sync.Mutex
	added []string
}

func (e *fakeEngine) Search(ctx context.Context, q string) ([]Found, error) {
	if q == "nada" {
		return nil, nil
	}
	if q == "roto" {
		return nil, errors.New("no server")
	}
	var out []Found
	for i := range 8 {
		out = append(out, Found{Link: "ed2k://|file|r" + string(rune('a'+i)) + ".mkv|1000|0123456789ABCDEF0123456789ABCDE" + string(rune('0'+i)) + "|/",
			Name: q + " result " + string(rune('a'+i)), Size: 1 << 30, Sources: 10 - i, About: "ES · 1080p"})
	}
	return out, nil
}

func (e *fakeEngine) Add(link string) (string, error) {
	if strings.Contains(link, "|bad|") {
		return "", errors.New("bad link")
	}
	e.mu.Lock()
	e.added = append(e.added, link)
	e.mu.Unlock()
	return "added.mkv", nil
}

func (e *fakeEngine) Downloads() []Download {
	return []Download{{Name: "uno.mkv", Progress: 0.5, Speed: 2 << 20, State: "downloading"}}
}

func startBot(t *testing.T) (*fakeTelegram, *fakeEngine) {
	t.Helper()
	tg := &fakeTelegram{notify: make(chan struct{}, 100)}
	srv := httptest.NewServer(tg)
	t.Cleanup(srv.Close)
	eng := &fakeEngine{}
	b := &Bot{Token: token, Chat: 42, Engine: eng, Base: srv.URL}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return tg, eng
}

func msg(id int, chatID int64, text, lang string) update {
	return update{ID: id, Message: &message{ID: id, Chat: chat{ID: chatID}, From: &user{Language: lang}, Text: text}}
}

// A search comes back as the best files with a button each, in the user's
// language; a button adds its file.
func TestSearchAndDownload(t *testing.T) {
	tg, eng := startBot(t)
	tg.push(msg(1, 42, "Matrix", "es"))
	sent := tg.waitSent(t, 2)
	if !strings.HasPrefix(sent[0]["text"].(string), "Buscando Matrix") {
		t.Fatalf("first message %q", sent[0]["text"])
	}
	text := sent[1]["text"].(string)
	if !strings.Contains(text, "1. Matrix result a") || !strings.Contains(text, "fuentes") || strings.Contains(text, "7. ") {
		t.Fatalf("results %q", text)
	}
	kb := sent[1]["reply_markup"].(map[string]any)["inline_keyboard"].([]any)[0].([]any)
	if len(kb) != shown {
		t.Fatalf("%d buttons", len(kb))
	}
	data := kb[1].(map[string]any)["callback_data"].(string)
	tg.push(update{ID: 2, Callback: &callback{ID: "cb", From: &user{Language: "es"}, Message: &message{Chat: chat{ID: 42}}, Data: data}})
	sent = tg.waitSent(t, 3)
	if !strings.Contains(sent[2]["text"].(string), "Añadido") {
		t.Fatalf("after the button: %q", sent[2]["text"])
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.added) != 1 || !strings.Contains(eng.added[0], "rb.mkv") {
		t.Fatalf("added %v", eng.added)
	}
}

// ed2k links are added; /estado lists the downloads; other chats get
// nothing, and their buttons do nothing.
func TestLinksStatusAndOtherChats(t *testing.T) {
	tg, eng := startBot(t)
	tg.push(msg(1, 7, "Matrix", "es"), // another chat
		update{ID: 2, Callback: &callback{ID: "x", Message: &message{Chat: chat{ID: 7}}, Data: "d:1:0"}},
		msg(3, 42, "mira: ed2k://|file|a.iso|5|0123456789ABCDEF0123456789ABCDEF|/ y ed2k://|file|bad|5|0123456789ABCDEF0123456789ABCDEF|/", "en"))
	sent := tg.waitSent(t, 1)
	text := sent[0]["text"].(string)
	if !strings.Contains(text, "✓ Added: added.mkv") || !strings.Contains(text, "✗ Cannot add it: bad link") {
		t.Fatalf("links: %q", text)
	}
	tg.push(msg(4, 42, "/estado", "es"))
	sent = tg.waitSent(t, 2)
	if !strings.Contains(sent[1]["text"].(string), "uno.mkv — 50%") {
		t.Fatalf("status %q", sent[1]["text"])
	}
	tg.push(msg(5, 42, "nada", "es"), msg(6, 42, "roto", "en"))
	sent = tg.waitSent(t, 6)
	if !strings.Contains(sent[3]["text"].(string), "No he encontrado nada") || !strings.Contains(sent[5]["text"].(string), "The search failed: no server") {
		t.Fatalf("empty and failed searches: %q / %q", sent[3]["text"], sent[5]["text"])
	}
	for _, m := range sent {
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
