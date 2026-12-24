package alderson

import "sync/atomic"

// Stats holds process-local counters for one provisioned handler.
// Values are safe to read concurrently with request handling.
type Stats struct {
	Enqueued          uint64 `json:"enqueued"`
	DroppedQueueFull  uint64 `json:"dropped_queue_full"`
	DroppedBackend    uint64 `json:"dropped_backend"`
	Flushed           uint64 `json:"flushed"`
	FlushErrors       uint64 `json:"flush_errors"`
	EnforceAllowed    uint64 `json:"enforce_allowed"`
	EnforceDenied     uint64 `json:"enforce_denied"`
	EnforceFailOpen   uint64 `json:"enforce_fail_open"`
	EnforceFailClosed uint64 `json:"enforce_fail_closed"`
	Skipped           uint64 `json:"skipped"`
}

type counters struct {
	enqueued          atomic.Uint64
	droppedQueueFull  atomic.Uint64
	droppedBackend    atomic.Uint64
	flushed           atomic.Uint64
	flushErrors       atomic.Uint64
	enforceAllowed    atomic.Uint64
	enforceDenied     atomic.Uint64
	enforceFailOpen   atomic.Uint64
	enforceFailClosed atomic.Uint64
	skipped           atomic.Uint64
}

func (c *counters) snapshot() Stats {
	if c == nil {
		return Stats{}
	}
	return Stats{
		Enqueued:          c.enqueued.Load(),
		DroppedQueueFull:  c.droppedQueueFull.Load(),
		DroppedBackend:    c.droppedBackend.Load(),
		Flushed:           c.flushed.Load(),
		FlushErrors:       c.flushErrors.Load(),
		EnforceAllowed:    c.enforceAllowed.Load(),
		EnforceDenied:     c.enforceDenied.Load(),
		EnforceFailOpen:   c.enforceFailOpen.Load(),
		EnforceFailClosed: c.enforceFailClosed.Load(),
		Skipped:           c.skipped.Load(),
	}
}
