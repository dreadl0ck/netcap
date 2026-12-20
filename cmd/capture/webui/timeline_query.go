/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package webui

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/RoaringBitmap/roaring"
)

// tlKey is the total order used to walk audit records chronologically:
// timestamp first, then layer and type so equal timestamps stay deterministic,
// then the record ordinal within its file.
type tlKey struct {
	Time      int64
	LayerRank int
	Type      string
	Ordinal   int32
}

func (k tlKey) less(o tlKey) bool {
	if k.Time != o.Time {
		return k.Time < o.Time
	}

	if k.LayerRank != o.LayerRank {
		return k.LayerRank < o.LayerRank
	}

	if k.Type != o.Type {
		return k.Type < o.Type
	}

	return k.Ordinal < o.Ordinal
}

func (k tlKey) encode() string {
	raw := strconv.FormatInt(k.Time, 10) + "|" +
		strconv.Itoa(k.LayerRank) + "|" +
		k.Type + "|" +
		strconv.FormatInt(int64(k.Ordinal), 10)

	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

const maxTimelineCursorBytes = 512

func decodeTimelineCursor(s string) (*tlKey, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > maxTimelineCursorBytes {
		return nil, errors.New("cursor exceeds 512 bytes")
	}

	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("malformed cursor")
	}

	parts := strings.SplitN(string(raw), "|", 5)
	if len(parts) != 4 {
		return nil, errors.New("malformed cursor")
	}

	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return nil, errors.New("malformed cursor")
	}

	rank, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, errors.New("malformed cursor")
	}

	ordinal, err := strconv.ParseInt(parts[3], 10, 32)
	if err != nil {
		return nil, errors.New("malformed cursor")
	}

	return &tlKey{Time: ts, LayerRank: rank, Type: parts[2], Ordinal: int32(ordinal)}, nil
}

// timelineQuery is one resolved request against a built index.
type timelineQuery struct {
	stop         <-chan struct{}
	Start        int64
	End          int64
	Tracks       []*tlTypeIndex
	Search       string // already lowercased
	Host         string // exact source or destination IP
	CommunityIDs map[string]bool
	Limit        int
	After        *tlKey
	Before       *tlKey
}

// limitations distinguishes omitted events from omitted filter metadata.
func (q *timelineQuery) limitations() []string {
	filtered := q.Host != "" || q.Search != "" || len(q.CommunityIDs) != 0
	var out []string
	for _, t := range q.Tracks {
		if t.Truncated {
			out = append(out, fmt.Sprintf("%s: only %d of %d records are indexed; counts and events may be incomplete", t.Name, len(t.Events), t.Total))
		}
		if filtered && t.MetadataTruncated {
			out = append(out, fmt.Sprintf("%s: %d events lack endpoint or Community ID metadata; host, Community ID and search filters may omit them", t.Name, t.MissingMetadata))
		}
	}
	return out
}

func (q *timelineQuery) truncated() bool {
	for _, t := range q.Tracks {
		if t.Truncated {
			return true
		}
	}
	return false
}

func (q *timelineQuery) canceled() bool {
	select {
	case <-q.stop:
		return true
	default:
		return false
	}
}

// scanRange returns the [lo, hi) window of a track that can contain matches.
// Duration tracks start earlier because a record may begin before the window
// and still overlap it.
func (q *timelineQuery) scanRange(t *tlTypeIndex) (int, int) {
	start := q.Start

	if t.hasDuration() && t.MaxDuration > 0 {
		if start > t.MaxDuration {
			start -= t.MaxDuration
		} else {
			start = 0
		}
	}

	return t.lowerBound(start), t.upperBound(q.End)
}

// match reports whether event i of track t belongs to the query result.
func (q *timelineQuery) match(t *tlTypeIndex, i int) bool {
	e := t.Events[i]

	if e.Time > q.End {
		return false
	}

	if e.Time < q.Start {
		// Only duration records may start before the window.
		if !t.hasDuration() || t.Ends[i] < q.Start {
			return false
		}
	}
	if q.Host != "" && t.str(e.Src) != q.Host && t.str(e.Dst) != q.Host {
		return false
	}
	if len(q.CommunityIDs) > 0 {
		matched := t.cids != nil && q.CommunityIDs[t.str(t.cids[i])]
		if !matched {
			for _, id := range t.extraCIDs[e.Ordinal] {
				if q.CommunityIDs[t.str(id)] {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}

	if q.Search == "" {
		return true
	}

	if strings.Contains(strings.ToLower(t.Name), q.Search) {
		return true
	}

	if strings.Contains(strings.ToLower(t.str(e.Src)), q.Search) {
		return true
	}

	return strings.Contains(strings.ToLower(t.str(e.Dst)), q.Search)
}

func (q *timelineQuery) key(t *tlTypeIndex, i int) tlKey {
	return tlKey{Time: t.Events[i].Time, LayerRank: t.LayerRank, Type: t.Name, Ordinal: t.Events[i].Ordinal}
}

// count returns the number of records matching the query window and filters,
// ignoring pagination.
func (q *timelineQuery) count() int64 {
	var total int64

	for _, t := range q.Tracks {
		if q.canceled() {
			return 0
		}
		lo, hi := q.scanRange(t)
		if hi <= lo {
			continue
		}
		if q.Search == "" && q.Host == "" && len(q.CommunityIDs) == 0 {
			if !t.hasDuration() {
				total += int64(hi - lo)
				continue
			}
			// Only events starting before the window need an end-time check.
			inside := min(hi, max(lo, t.lowerBound(q.Start)))
			total += int64(hi - inside)
			for i, end := range t.Ends[lo:inside] {
				if i%256 == 0 && q.canceled() {
					return 0
				}
				if end >= q.Start {
					total++
				}
			}
			continue
		}
		if q.Search == "" && !t.hasDuration() {
			if bitmap := q.candidates(t); bitmap != nil {
				total += timelineRankBefore(bitmap, hi) - timelineRankBefore(bitmap, lo)
				continue
			}
		}

		q.eachMatch(t, lo, hi, func(int) { total++ })
	}

	return total
}

// nearest returns the event whose start timestamp is closest to at. It uses
// binary search per track, then walks only as far as needed to satisfy text
// filters. Equal distances use the same deterministic ordering as pagination.
func (q *timelineQuery) nearest(at int64) *timelineHit {
	var best *timelineHit
	var bestDistance uint64

	for _, t := range q.Tracks {
		lo, hi := q.scanRange(t)
		if lo >= hi {
			continue
		}

		pos := sort.Search(hi-lo, func(i int) bool { return t.Events[lo+i].Time >= at }) + lo
		selected := q.candidates(t)

		for _, direction := range []int{-1, 1} {
			i := pos
			if direction < 0 {
				i--
			}

			if direction < 0 {
				i = q.prevMatch(t, i, lo, selected)
				if i >= lo {
					// The backward scan finds the timestamp; ties favor the first matching ordinal.
					first := max(lo, t.lowerBound(t.Events[i].Time))
					if first < i {
						i = q.nextMatch(t, first, i+1, selected)
					}
				}
			} else {
				i = q.nextMatch(t, i, hi, selected)
			}
			if q.canceled() {
				return nil
			}
			if i >= lo && i < hi {
				distance := timelineDistance(t.Events[i].Time, at)
				candidate := timelineHit{Track: t, Index: i}
				if best == nil || distance < bestDistance ||
					(distance == bestDistance && q.key(t, i).less(q.key(best.Track, best.Index))) {
					best = &candidate
					bestDistance = distance
				}
			}
		}
	}

	return best
}

func timelineDistance(a, b int64) uint64 {
	if a >= b {
		return uint64(a - b)
	}

	return uint64(b - a)
}

// compareTrackKey orders two tracks the way tlKey does for equal timestamps.
func compareTrackKey(rankA int, nameA string, rankB int, nameB string) int {
	if rankA != rankB {
		if rankA < rankB {
			return -1
		}

		return 1
	}

	return strings.Compare(nameA, nameB)
}

// forwardStart positions a track after the given cursor.
func (q *timelineQuery) forwardStart(t *tlTypeIndex, lo int, after *tlKey) int {
	if after == nil {
		return lo
	}

	pos := t.lowerBound(after.Time)
	if pos < lo {
		pos = lo
	}

	switch compareTrackKey(t.LayerRank, t.Name, after.LayerRank, after.Type) {
	case -1:
		// Same timestamp sorts before the cursor for this track: skip the block.
		if p := t.upperBound(after.Time); p > pos {
			pos = p
		}
	case 0:
		hiT := t.upperBound(after.Time)
		if pos < hiT {
			block := t.Events[pos:hiT]
			pos += sort.Search(len(block), func(i int) bool { return block[i].Ordinal > after.Ordinal })
		}
	}

	return pos
}

// backwardEnd returns the exclusive upper bound of a track before the cursor.
func (q *timelineQuery) backwardEnd(t *tlTypeIndex, hi int, before *tlKey) int {
	if before == nil {
		return hi
	}

	pos := t.upperBound(before.Time)
	if pos > hi {
		pos = hi
	}

	switch compareTrackKey(t.LayerRank, t.Name, before.LayerRank, before.Type) {
	case 1:
		// Same timestamp sorts after the cursor for this track: drop the block.
		if p := t.lowerBound(before.Time); p < pos {
			pos = p
		}
	case 0:
		loT := t.lowerBound(before.Time)
		if loT < pos {
			block := t.Events[loT:pos]
			pos = loT + sort.Search(len(block), func(i int) bool { return block[i].Ordinal >= before.Ordinal })
		}
	}

	return pos
}

// timelineHit is one resolved event returned by the merge.
type timelineHit struct {
	Track *tlTypeIndex
	Index int
}

// page walks the merged chronological order and returns up to Limit events.
// With Before set it walks backwards and returns the page preceding the cursor,
// still in ascending order.
func (q *timelineQuery) page() []timelineHit {
	type cursor struct {
		track    *tlTypeIndex
		pos      int
		bound    int
		key      tlKey
		selected *roaring.Bitmap
	}
	backward := q.Before != nil
	cursors := make([]cursor, 0, len(q.Tracks))
	for _, t := range q.Tracks {
		if q.canceled() {
			return nil
		}
		lo, hi := q.scanRange(t)
		selected := q.candidates(t)
		var pos, bound int
		if backward {
			pos, bound = q.prevMatch(t, q.backwardEnd(t, hi, q.Before)-1, lo, selected), lo-1
		} else {
			pos, bound = q.nextMatch(t, q.forwardStart(t, lo, q.After), hi, selected), hi
		}
		if pos != bound {
			cursors = append(cursors, cursor{t, pos, bound, q.key(t, pos), selected})
		}
	}
	less := func(i, j int) bool {
		if backward {
			i, j = j, i
		}
		return cursors[i].key.less(cursors[j].key)
	}
	siftDown := func(i int) {
		for child := 2*i + 1; child < len(cursors); child = 2*i + 1 {
			if right := child + 1; right < len(cursors) && less(right, child) {
				child = right
			}
			if !less(child, i) {
				break
			}
			cursors[i], cursors[child] = cursors[child], cursors[i]
			i = child
		}
	}
	for i := len(cursors)/2 - 1; i >= 0; i-- {
		siftDown(i)
	}
	hits := make([]timelineHit, 0, q.Limit)
	for len(hits) < q.Limit && len(cursors) > 0 {
		if q.canceled() {
			return nil
		}
		c := cursors[0]
		hits = append(hits, timelineHit{Track: c.track, Index: c.pos})
		if len(hits) == q.Limit {
			break
		}
		if backward {
			c.pos = q.prevMatch(c.track, c.pos-1, c.bound+1, c.selected)
		} else {
			c.pos = q.nextMatch(c.track, c.pos+1, c.bound, c.selected)
		}
		if c.pos == c.bound {
			last := len(cursors) - 1
			cursors[0] = cursors[last]
			cursors = cursors[:last]
		} else {
			c.key = q.key(c.track, c.pos)
			cursors[0] = c
		}
		siftDown(0)
	}
	if backward {
		slices.Reverse(hits)
	}
	return hits
}

// buckets returns per-track density counts across the query window. Duration
// records increment every bucket they overlap so bars stay visible when zoomed out.
func (q *timelineQuery) buckets(count int) (map[string][]int64, int64) {
	out := make(map[string][]int64, len(q.Tracks))
	var matchCount int64

	span := q.End - q.Start
	if span < 0 || count <= 0 {
		return out, 0
	}

	for _, t := range q.Tracks {
		counts := make([]int64, count)
		lo, hi := q.scanRange(t)
		if span > 0 && !t.hasDuration() && q.Search == "" && hi-lo > 8*count {
			selected := q.candidates(t)
			if selected != nil || (q.Host == "" && len(q.CommunityIDs) == 0) {
				first := timelineRankBefore(selected, lo)
				last := timelineRankBefore(selected, hi)
				if last-first > int64(8*count) {
					previous := first
					for i := 1; i < count; i++ {
						if q.canceled() {
							return nil, 0
						}
						// The first integer timestamp in bucket i is ceil(i*span/count).
						high, low := bits.Mul64(uint64(span), uint64(i))
						offset, remainder := bits.Div64(high, low, uint64(count))
						if remainder != 0 {
							offset++
						}
						next := timelineRankBefore(selected, t.lowerBound(q.Start+int64(offset)))
						counts[i-1] = next - previous
						previous = next
					}
					counts[count-1] = last - previous
					matchCount += last - first
					out[t.Name] = counts
					continue
				}
			}
		}
		delta := make([]int64, count+1)

		q.eachMatch(t, lo, hi, func(i int) {
			matchCount++

			start := t.Events[i].Time
			end := start

			if t.hasDuration() && t.Ends[i] > start {
				end = t.Ends[i]
			}

			from := timelineBucketOf(start, q.Start, span, count)
			to := timelineBucketOf(end, q.Start, span, count)

			delta[from]++
			if to+1 < len(delta) {
				delta[to+1]--
			}
		})

		var active int64
		for i := range counts {
			active += delta[i]
			counts[i] = active
		}

		out[t.Name] = counts
	}

	return out, matchCount
}

func timelineRankBefore(bitmap *roaring.Bitmap, pos int) int64 {
	if bitmap == nil || pos == 0 {
		return int64(pos)
	}
	return int64(bitmap.Rank(uint32(pos - 1)))
}

// timelineBucketOf maps a timestamp onto a bucket index, clamped to the window.
func timelineBucketOf(ts, start, span int64, count int) int {
	if span == 0 || ts <= start {
		return 0
	}

	offset := uint64(ts) - uint64(start)
	if offset >= uint64(span) {
		return count - 1
	}
	hi, lo := bits.Mul64(offset, uint64(count))
	idx, _ := bits.Div64(hi, lo, uint64(span))
	return int(idx)
}
