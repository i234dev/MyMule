package api

import (
	"context"

	"mymule/internal/ed2k"
	"mymule/internal/meta"
)

// What the web interface does for movies and series, for the Telegram bot.

// MediaEnabled reports whether movies and series can be looked up.
func (r *REST) MediaEnabled() bool { return r.media != nil && r.items != nil }

// SearchWorks looks up movies and series by title.
func (r *REST) SearchWorks(ctx context.Context, text, lang string) ([]meta.Work, error) {
	works, err := r.media.Search(ctx, text, lang)
	if err != nil {
		return nil, mediaError{err}
	}
	return works, nil
}

// GetWork returns a movie or series (with its seasons).
func (r *REST) GetWork(ctx context.Context, id, lang string) (meta.Work, error) {
	w, err := r.media.Get(ctx, id, lang)
	if err != nil {
		return meta.Work{}, mediaError{err}
	}
	return w, nil
}

// FindReleases returns the files found for a work (an episode, a season,
// or a movie), best first, scored with the user's preferences; and when
// it comes out at home, if it has not yet.
func (r *REST) FindReleases(ctx context.Context, id, lang string, season, episode int) ([]Release, *meta.Availability, error) {
	found, err := r.findReleases(ctx, id, lang, season, episode)
	if err != nil {
		return nil, nil, err
	}
	return found.releases, found.notOut, nil
}

// AddMedia downloads link as a file of the work, to be organised into the
// library when it finishes.
func (r *REST) AddMedia(ctx context.Context, link ed2k.Link, workID, lang string, season, episode int) error {
	_, err := r.addMedia(ctx, link, workID, lang, season, episode)
	return err
}
