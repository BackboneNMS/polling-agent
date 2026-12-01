package main

import (
	"context"
	"main/src/api"
	"slices"
	"sync"
	"time"
)

// workQueue holds the background work the polling server asked for in the device list (full discoveries, config
// backups and subnet scans), worked through by a few workers separately from the poll cycles. id identifies an item
// from one device list to the next, wants picks the items that need the work, and compare orders them.
type workQueue[T any] struct {
	mu       sync.Mutex
	id       func(T) string
	wants    func(T) bool
	compare  func(a, b T) int
	pending  []T
	inFlight map[string]struct{}
	finished map[string]time.Time
	wake     chan struct{}
}

// deviceQueue holds devices waiting for a discovery or a config backup, identified by their IDs
type deviceQueue = workQueue[api.Device]

func newDeviceQueue(wants func(api.Device) bool, compare func(a, b api.Device) int) *deviceQueue {
	return newWorkQueue(func(device api.Device) string { return device.ID }, wants, compare)
}

func newWorkQueue[T any](id func(T) string, wants func(T) bool, compare func(a, b T) int) *workQueue[T] {
	return &workQueue[T]{
		id:       id,
		wants:    wants,
		compare:  compare,
		inFlight: make(map[string]struct{}),
		finished: make(map[string]time.Time),
		wake:     make(chan struct{}, 1),
	}
}

// Schedule replaces the queue with the items that need the work in a device list fetched at fetchedAt. Items being
// worked on right now are left out, and so are items finished since the list was fetched, since the server could not
// have known about those results yet.
func (q *workQueue[T]) Schedule(items []T, fetchedAt time.Time) int {
	q.mu.Lock()
	defer q.mu.Unlock()

	for id, finishedAt := range q.finished {
		if finishedAt.Before(fetchedAt) {
			delete(q.finished, id)
		}
	}

	pending := make([]T, 0)

	for _, item := range items {
		_, inFlight := q.inFlight[q.id(item)]
		_, finished := q.finished[q.id(item)]

		if q.wants(item) && !inFlight && !finished {
			pending = append(pending, item)
		}
	}

	slices.SortStableFunc(pending, q.compare)

	q.pending = pending

	if len(pending) > 0 {
		q.signal()
	}

	return len(pending)
}

// next waits for the next item and marks it in flight. It returns false once ctx is done.
func (q *workQueue[T]) next(ctx context.Context) (T, bool) {
	for {
		q.mu.Lock()

		if len(q.pending) > 0 {
			item := q.pending[0]
			q.pending = q.pending[1:]
			q.inFlight[q.id(item)] = struct{}{}

			// Wake another worker for the rest of the queue
			if len(q.pending) > 0 {
				q.signal()
			}

			q.mu.Unlock()

			return item, true
		}

		q.mu.Unlock()

		select {
		case <-q.wake:
		case <-ctx.Done():
			var none T

			return none, false
		}
	}
}

func (q *workQueue[T]) done(id string) {
	q.mu.Lock()
	defer q.mu.Unlock()

	delete(q.inFlight, id)
	q.finished[id] = time.Now()
}

// signal wakes one waiting worker without blocking. The caller must hold q.mu.
func (q *workQueue[T]) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// runWorkers takes items off the queue on `workers` goroutines until ctx is done, calling work for each one
func (q *workQueue[T]) runWorkers(ctx context.Context, name string, workers int, work func(context.Context, T)) {
	var wg sync.WaitGroup

	for range workers {
		wg.Go(func() {
			for {
				item, ok := q.next(ctx)

				if !ok {
					return
				}

				RunRecovered(name, func() { work(ctx, item) })

				q.done(q.id(item))
			}
		})
	}

	wg.Wait()
}

// compareRequestedThenOldest orders devices with a pending request first (the earliest request first), then devices
// never worked on, then the ones worked on longest ago
func compareRequestedThenOldest(aRequestedAt, bRequestedAt, aLastAt, bLastAt *time.Time) int {
	if (aRequestedAt != nil) != (bRequestedAt != nil) {
		if aRequestedAt != nil {
			return -1
		}

		return 1
	}

	if aRequestedAt != nil {
		return aRequestedAt.Compare(*bRequestedAt)
	}

	if (aLastAt != nil) != (bLastAt != nil) {
		if aLastAt == nil {
			return -1
		}

		return 1
	}

	if aLastAt != nil {
		return aLastAt.Compare(*bLastAt)
	}

	return 0
}
