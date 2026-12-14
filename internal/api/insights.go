// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package api

import (
	"crypto/sha256"
	"errors"
	"sync"
	"time"

	"github.com/Privasys/container-app-register/internal/auth"
	"github.com/Privasys/container-app-register/internal/insights"
)

// errTooManyReports says a person's pages sent more usage reports than any
// page does.
var errTooManyReports = errors.New("too many usage reports: try again later")

// reportLimit is how many batches one person's pages may send in a window:
// a page sends one at most every two seconds of activity, and one every
// fifteen while open.
const (
	reportLimit  = 300
	reportWindow = 10 * time.Minute
)

// reportCounts counts batches per sender in the current window, in memory
// only, under a hash: the sender is never written down.
type reportCounts struct {
	mu     sync.Mutex
	window time.Time
	counts map[[32]byte]int
}

var senders reportCounts

func (c *reportCounts) allow(tenant, sub string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.window) >= reportWindow {
		c.window, c.counts = now, map[[32]byte]int{}
	}
	key := sha256.Sum256([]byte(tenant + "\x00" + sub))
	c.counts[key]++
	return c.counts[key] <= reportLimit
}

// receiveInsights takes a batch of usage reports from a signed-in page and
// folds it into today's counts. Who sent it is used for the rate limit, in
// memory, and kept nowhere.
func (s *Server) receiveInsights(req *request) (any, error) {
	if s.Insights == nil {
		return nil, insights.ErrNotKept
	}
	if !senders.allow(req.p.Tenant, req.p.Sub, time.Now()) {
		return nil, errTooManyReports
	}
	batch, err := insights.Decode(req.r.Body)
	if err != nil {
		return nil, err
	}
	if err := s.Insights.Fold(req.p.Tenant, batch); err != nil {
		return nil, err
	}
	return map[string]any{"received": true}, nil
}

// readInsights serves a period's counts to a role holding insights, every
// figure under the threshold held back.
func (s *Server) readInsights(req *request) (any, error) {
	if s.Insights == nil {
		return nil, insights.ErrNotKept
	}
	if !req.p.Can(auth.PermInsights) {
		return nil, errors.New(req.p.Acting + " may not read usage insights")
	}
	q := req.r.URL.Query()
	through := time.Now().UTC()
	if v := q.Get("through"); v != "" {
		at, err := time.Parse(time.DateOnly, v)
		if err != nil {
			return nil, errors.New("through is a date, 2006-01-02")
		}
		through = at
	}
	days := 30
	switch q.Get("period") {
	case "", "30d":
	case "7d":
		days = 7
	default:
		return nil, errors.New("period is 7d or 30d")
	}
	from := through.AddDate(0, 0, 1-days)
	return s.Insights.Read(req.p.Tenant, from, through, insights.Filter{
		View: q.Get("view"), Role: q.Get("role"), Band: q.Get("band"), Build: q.Get("build"),
	})
}
