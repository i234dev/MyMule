package transfer

import (
	"mymule/ed3k/filehash"
	"time"
)

type reportedBlock struct {
	root   filehash.Digest
	offset uint64
}

// A report can only trigger a bounded recheck of data sent on this stream.
// All outgoing blocks are also verified immediately before transmission.
func (u *Uploader) report(file *SharedFile, id uploadID, offset uint64, sent map[uint64]time.Time, now time.Time) {
	if at, ok := sent[offset]; !ok || now.Sub(at) >= 10*time.Minute || offset >= file.Size() || offset%filehash.BlockSize != 0 {
		return
	}
	key := reportedBlock{id.root, offset}
	u.mu.Lock()
	if u.reports == nil {
		u.reports = make(map[reportedBlock]time.Time)
		u.byPeer = make(map[nodeID][]time.Time)
	}
	if !now.Before(u.pruneReports) {
		for k, at := range u.reports {
			if now.Sub(at) >= time.Hour {
				delete(u.reports, k)
			}
		}
		for k, times := range u.byPeer {
			if now.Sub(times[len(times)-1]) >= 24*time.Hour {
				delete(u.byPeer, k)
			}
		}
		u.pruneReports = now.Add(time.Minute)
	}
	times := u.byPeer[id.peer]
	for len(times) > 0 && now.Sub(times[0]) >= 24*time.Hour {
		times = times[1:]
	}
	if now.Sub(u.reports[key]) < time.Hour || len(times) >= 16 || len(u.reports) >= 8192 || len(u.byPeer) >= 8192 && len(times) == 0 {
		u.mu.Unlock()
		return
	}
	u.reports[key] = now
	u.byPeer[id.peer] = append(times, now)
	u.mu.Unlock()
	b := make([]byte, min(filehash.BlockSize, file.Size()-offset))
	if n, _ := file.reader.ReadAt(b, int64(offset)); n != len(b) || file.tree.VerifyBlock(offset/filehash.BlockSize, b) != nil {
		u.mu.Lock()
		if u.files[id.root] == file {
			delete(u.files, id.root)
			u.notify()
		}
		u.mu.Unlock()
	}
}
