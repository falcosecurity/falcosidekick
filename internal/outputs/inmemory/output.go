// Copyright (C) 2026 The Falco Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package inmemory

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/falcosecurity/falcosidekick/internal/domain/event"
	"github.com/falcosecurity/falcosidekick/internal/domain/output"
	"github.com/falcosecurity/falcosidekick/internal/outputs/shared"
	"github.com/falcosecurity/falcosidekick/internal/utils"
)

const (
	name = "inmemory"

	fieldPriority = "priority"
	fieldRule     = "rule"
	fieldSource   = "source"
	fieldHostname = "hostname"
	fieldTags     = "tags"

	defaultCapacity   = 10000
	defaultGCInterval = 10 * time.Second
)

// capacityRange bounds the ring, which is allocated in full when the output is created.
var capacityRange = utils.IntRange{Min: 1, Max: 100_000}

// OutputType describes the in-memory event store for the output catalog.
var OutputType = output.Type{
	New:         createOutput,
	Name:        name,
	Category:    output.CategoryStorage,
	EventSource: true,
	Schema: output.Schema{
		Fields: append([]output.SchemaField{
			output.SchemaField{
				Name: "capacity", Type: "int", Default: defaultCapacity, Required: true, Label: "Max Events",
				Description: "Number of events kept in memory; once full, each new event replaces the oldest.",
			}.WithIntRange(capacityRange),
			{
				Name: "ttl", Type: "string", Default: "0", Label: "Event TTL (0 = no expiry)",
				Description: "Go duration, such as `24h`, after which an event is removed, measured from the event time. `0` keeps events until replaced.",
			},
			{
				Name: "gc_interval", Type: "string", Default: "10s", Label: "GC Interval (when TTL > 0)",
				Description: "Go duration, such as `10s`, between removals of expired events; refused without `ttl`. `0` uses the default.",
			},
		}, shared.RuntimeConfigSchemaFields()...),
	},
}

type config struct {
	Runtime    output.RuntimeConfig `mapstructure:"runtime"`
	TTL        time.Duration        `mapstructure:"ttl"`
	GCInterval time.Duration        `mapstructure:"gc_interval"`
	Capacity   int                  `mapstructure:"capacity"`
}

// driver is a ring buffer: head is the next write, tail the oldest event, count the occupied slots.
// Overwrite and GC only advance tail, so valid events stay contiguous.
type driver struct {
	stopGC     chan struct{}
	byRule     map[string]map[int]struct{}
	byPriority map[string]map[int]struct{}
	bySource   map[string]map[int]struct{}
	byHostname map[string]map[int]struct{}
	byTag      map[string]map[int]struct{}
	events     []*event.Event
	runtime    output.RuntimeConfig
	head       int
	gcInterval time.Duration
	ttl        time.Duration
	tail       int
	count      int
	capacity   int
	mu         sync.RWMutex
}

func (d *driver) RuntimeConfig() output.RuntimeConfig { return d.runtime }

func (c *config) validate() utils.ValidationErrors {
	var errs utils.ValidationErrors
	// Zero is an omitted capacity: NormalizeConfig refuses an explicit 0 before decoding.
	if c.Capacity == 0 {
		c.Capacity = defaultCapacity
	} else {
		capacityRange.Check(&errs, "capacity", c.Capacity)
	}
	if c.TTL < 0 {
		errs.Add("ttl", "must be >= 0 (0 = no expiry)")
	}
	switch {
	case c.GCInterval < 0:
		errs.Add("gc_interval", "must be >= 0")
	case c.GCInterval > 0 && c.TTL == 0:
		errs.Add("gc_interval", "needs ttl: without it no event expires")
	case c.TTL > 0 && c.GCInterval == 0:
		c.GCInterval = defaultGCInterval
	}
	if len(errs) > 0 {
		return errs
	}
	return nil
}

func createOutput(raw map[string]any, _ output.Deps) (output.Driver, error) {
	var cfg config
	if err := shared.DecodeDriverConfig(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s config: %w", name, err)
	}
	if errs := cfg.validate(); len(errs) > 0 {
		return nil, fmt.Errorf("%s: %w", name, errs)
	}

	return &driver{
		runtime:    cfg.Runtime,
		events:     make([]*event.Event, cfg.Capacity),
		capacity:   cfg.Capacity,
		ttl:        cfg.TTL,
		gcInterval: cfg.GCInterval,
		byRule:     make(map[string]map[int]struct{}),
		byPriority: make(map[string]map[int]struct{}),
		bySource:   make(map[string]map[int]struct{}),
		byHostname: make(map[string]map[int]struct{}),
		byTag:      make(map[string]map[int]struct{}),
		stopGC:     make(chan struct{}),
	}, nil
}

func (d *driver) Name() string { return name }

func (d *driver) Init(_ context.Context) error {
	if d.ttl > 0 {
		go d.runGC(d.gcInterval)
	}
	return nil
}

// Send overwrites the oldest event when the buffer is full.
// Send stores a copy: the dispatcher hands the same event to every output.
func (d *driver) Send(_ context.Context, evt *event.Event) error {
	evt = evt.Clone()
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.count == d.capacity {
		d.removeFromIndexes(d.head)
		d.tail = (d.tail + 1) % d.capacity
	} else {
		d.count++
	}

	d.events[d.head] = evt
	d.addToIndexes(d.head, evt)
	d.head = (d.head + 1) % d.capacity

	return nil
}

func (d *driver) HealthCheck(_ context.Context) error { return nil }

func (d *driver) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.stopGC:
	default:
		close(d.stopGC)
	}
	return nil
}

func (d *driver) Search(_ context.Context, query *output.SearchQuery) (*output.SearchResult, error) {
	if err := query.Normalize(); err != nil {
		return nil, err
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	candidates := d.findMatchingEventsInOrder(&query.Filters, query.Filters.Filter)

	sortEvents(candidates, query.SortBy, query.SortDesc)

	total := int64(len(candidates))
	if query.Page-1 > len(candidates)/query.Limit {
		return &output.SearchResult{
			Events: []event.Event{}, Total: total,
			Page: query.Page, Limit: query.Limit,
		}, nil
	}

	offset := (query.Page - 1) * query.Limit
	end := offset + min(query.Limit, len(candidates)-offset)

	page := make([]event.Event, 0, end-offset)
	for _, e := range candidates[offset:end] {
		page = append(page, *e.Clone())
	}

	return &output.SearchResult{
		Events: page, Total: total,
		Page: query.Page, Limit: query.Limit,
	}, nil
}

func (d *driver) Count(_ context.Context, filters *output.Filters) (int64, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return int64(len(d.findMatchingEvents(filters, filters.Filter))), nil
}

func (d *driver) GetEvent(_ context.Context, uuid string) (*event.Event, error) {
	if uuid == "" {
		return nil, output.ErrEmptyUUID
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	for i := 0; i < d.count; i++ {
		pos := (d.tail + i) % d.capacity
		e := d.events[pos]
		if e != nil && e.UUID == uuid {
			return e.Clone(), nil
		}
	}
	return nil, nil
}

func (d *driver) CountBy(_ context.Context, field string, filters *output.Filters) (map[string]int64, error) {
	if err := output.ValidateGroupBy(field); err != nil {
		return nil, err
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	if hasNoFilters(filters) {
		return d.countFromIndex(field), nil
	}

	return countFromEvents(d.findMatchingEvents(filters, filters.Filter), field), nil
}

func (d *driver) Histogram(_ context.Context, req *output.HistogramRequest) (*output.HistogramResult, error) {
	if err := req.Normalize(); err != nil {
		return nil, err
	}

	sinceMs := req.Filters.Since.Milliseconds()
	bucketMs := req.BucketMs
	nowMs := time.Now().UnixMilli()
	fromMs := nowMs - sinceMs
	numBuckets := int(sinceMs / bucketMs)
	if sinceMs%bucketMs != 0 {
		numBuckets++
	}
	toMs := fromMs + int64(numBuckets)*bucketMs

	buckets := make([]output.HistogramBucket, numBuckets)
	for i := range buckets {
		buckets[i].T = fromMs + int64(i)*bucketMs
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	candidates := d.findMatchingEvents(&req.Filters, req.Filters.Filter)
	for _, e := range candidates {
		i := int((e.Time.UnixMilli() - fromMs) / bucketMs)
		if i < 0 || i >= numBuckets {
			continue
		}
		buckets[i].Count++
		if req.GroupBy != "" {
			if buckets[i].By == nil {
				buckets[i].By = make(map[string]int64)
			}
			accumulateByField(buckets[i].By, e, req.GroupBy)
		}
	}

	return &output.HistogramResult{
		Buckets:  buckets,
		BucketMs: bucketMs,
		From:     fromMs,
		To:       toMs,
		GroupBy:  req.GroupBy,
	}, nil
}

func (d *driver) addToIndexes(pos int, evt *event.Event) {
	addToIndex(d.byRule, evt.Rule, pos)
	addToIndex(d.byPriority, evt.Priority.String(), pos)
	addToIndex(d.bySource, evt.Source, pos)
	if evt.Hostname != "" {
		addToIndex(d.byHostname, evt.Hostname, pos)
	}
	for _, tag := range evt.Tags {
		addToIndex(d.byTag, tag, pos)
	}
}

func (d *driver) removeFromIndexes(pos int) {
	e := d.events[pos]
	if e == nil {
		return
	}
	removeFromIndex(d.byRule, e.Rule, pos)
	removeFromIndex(d.byPriority, e.Priority.String(), pos)
	removeFromIndex(d.bySource, e.Source, pos)
	removeFromIndex(d.byHostname, e.Hostname, pos)
	for _, tag := range e.Tags {
		removeFromIndex(d.byTag, tag, pos)
	}
}

func addToIndex(idx map[string]map[int]struct{}, key string, pos int) {
	if _, ok := idx[key]; !ok {
		idx[key] = make(map[int]struct{})
	}
	idx[key][pos] = struct{}{}
}

func removeFromIndex(idx map[string]map[int]struct{}, key string, pos int) {
	if set, ok := idx[key]; ok {
		delete(set, pos)
		if len(set) == 0 {
			delete(idx, key)
		}
	}
}

// findMatchingEvents returns the matching events in no particular order.
func (d *driver) findMatchingEvents(filters *output.Filters, freeText string) []*event.Event {
	return d.eventsAt(maps.Keys(d.findMatchingPositions(filters)), filters, freeText)
}

// findMatchingEventsInOrder returns the matching events in the order they were stored, oldest first.
func (d *driver) findMatchingEventsInOrder(filters *output.Filters, freeText string) []*event.Event {
	positions := slices.Collect(maps.Keys(d.findMatchingPositions(filters)))
	// The ring starts at tail, so the distance from it is the order of arrival.
	age := func(pos int) int { return (pos - d.tail + d.capacity) % d.capacity }
	slices.SortFunc(positions, func(a, b int) int { return age(a) - age(b) })
	return d.eventsAt(slices.Values(positions), filters, freeText)
}

func (d *driver) eventsAt(positions iter.Seq[int], filters *output.Filters, freeText string) []*event.Event {
	var result []*event.Event
	for pos := range positions {
		e := d.events[pos]
		if e == nil {
			continue
		}
		if filters.Since > 0 && e.Time.Before(time.Now().Add(-filters.Since)) {
			continue
		}
		if freeText != "" && !matchesFreeText(e, freeText) {
			continue
		}
		result = append(result, e)
	}

	return result
}

func (d *driver) findMatchingPositions(filters *output.Filters) map[int]struct{} {
	if hasNoStructuredFilters(filters) {
		return d.collectAllPositions()
	}

	var result map[int]struct{}
	first := true

	narrow := func(index map[string]map[int]struct{}, values []string) {
		if len(values) == 0 {
			return
		}
		union := collectUnion(index, values)
		if first {
			result = union
			first = false
		} else {
			result = intersectSets(result, union)
		}
	}

	narrow(d.byPriority, priorityKeys(filters.Priority))
	narrow(d.byRule, filters.Rule)
	narrow(d.bySource, filters.Source)
	narrow(d.byHostname, filters.Hostname)
	narrow(d.byTag, filters.Tags)

	if first {
		return d.collectAllPositions()
	}

	return result
}

func (d *driver) collectAllPositions() map[int]struct{} {
	positions := make(map[int]struct{}, d.count)
	for i := 0; i < d.count; i++ {
		pos := (d.tail + i) % d.capacity
		positions[pos] = struct{}{}
	}
	return positions
}

func collectUnion(index map[string]map[int]struct{}, values []string) map[int]struct{} {
	result := make(map[int]struct{})
	for _, v := range values {
		for pos := range index[v] {
			result[pos] = struct{}{}
		}
	}
	return result
}

func intersectSets(a, b map[int]struct{}) map[int]struct{} {
	if len(a) > len(b) {
		a, b = b, a
	}
	result := make(map[int]struct{}, len(a))
	for pos := range a {
		if _, ok := b[pos]; ok {
			result[pos] = struct{}{}
		}
	}
	return result
}

func (d *driver) countFromIndex(field string) map[string]int64 {
	var idx map[string]map[int]struct{}
	switch field {
	case fieldPriority:
		idx = d.byPriority
	case fieldRule:
		idx = d.byRule
	case fieldSource:
		idx = d.bySource
	case fieldHostname:
		idx = d.byHostname
	case fieldTags:
		idx = d.byTag
	}

	result := make(map[string]int64, len(idx))
	for key, positions := range idx {
		result[key] = int64(len(positions))
	}
	return result
}

func countFromEvents(events []*event.Event, field string) map[string]int64 {
	result := make(map[string]int64)
	for _, e := range events {
		accumulateByField(result, e, field)
	}
	return result
}

func accumulateByField(dst map[string]int64, e *event.Event, field string) {
	switch field {
	case fieldPriority:
		dst[e.Priority.String()]++
	case fieldRule:
		dst[e.Rule]++
	case fieldSource:
		dst[e.Source]++
	case fieldHostname:
		dst[e.Hostname]++
	case fieldTags:
		seen := make(map[string]struct{}, len(e.Tags))
		for _, tag := range e.Tags {
			if _, ok := seen[tag]; ok {
				continue
			}
			seen[tag] = struct{}{}
			dst[tag]++
		}
	}
}

func (d *driver) runGC(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-d.stopGC:
			return
		case <-ticker.C:
			d.removeExpired()
		}
	}
}

func (d *driver) removeExpired() {
	d.mu.Lock()
	defer d.mu.Unlock()

	cutoff := time.Now().Add(-d.ttl)
	for d.count > 0 {
		e := d.events[d.tail]
		if e == nil || !e.Time.Before(cutoff) {
			break
		}
		d.removeFromIndexes(d.tail)
		d.events[d.tail] = nil
		d.tail = (d.tail + 1) % d.capacity
		d.count--
	}
}
