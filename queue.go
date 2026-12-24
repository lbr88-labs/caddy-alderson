package alderson

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

type queuedEvent struct {
	event ScoreEvent
}

type eventQueue struct {
	ch            chan queuedEvent
	client        *Client
	batchSize     int
	flushInterval time.Duration
	flushTimeout  time.Duration
	logger        *zap.Logger
	stats         *counters
	logDetections bool

	mu     sync.RWMutex
	closed bool

	wg     sync.WaitGroup
	cancel context.CancelFunc

	dropLog  atomic.Int64
	errorLog atomic.Int64
}

func newEventQueue(client *Client, batchSize, queueSize, workers int, flushInterval, flushTimeout time.Duration, logger *zap.Logger, stats *counters, logDetections bool) *eventQueue {
	if workers < 1 {
		workers = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &eventQueue{
		ch:            make(chan queuedEvent, queueSize),
		client:        client,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		flushTimeout:  flushTimeout,
		logger:        logger,
		stats:         stats,
		logDetections: logDetections,
		cancel:        cancel,
	}
	q.wg.Add(workers)
	for i := 0; i < workers; i++ {
		go q.worker(ctx)
	}
	return q
}

// tryEnqueue never blocks. It returns false when the queue is full or closed.
func (q *eventQueue) tryEnqueue(event ScoreEvent) bool {
	if q == nil {
		return false
	}
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return false
	}
	select {
	case q.ch <- queuedEvent{event: event}:
		q.stats.enqueued.Add(1)
		return true
	default:
		q.stats.droppedQueueFull.Add(1)
		q.warnDrop("alderson shadow queue full; dropping event", zap.Int("queue_size", cap(q.ch)))
		return false
	}
}

func (q *eventQueue) stop() {
	if q == nil {
		return
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		q.wg.Wait()
		return
	}
	q.closed = true
	close(q.ch)
	q.mu.Unlock()
	q.wg.Wait()
	if q.cancel != nil {
		q.cancel()
	}
}

func (q *eventQueue) worker(ctx context.Context) {
	defer q.wg.Done()

	batch := make([]ScoreEvent, 0, q.batchSize)
	timer := time.NewTimer(q.flushInterval)
	defer timer.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		q.flush(ctx, batch)
		batch = batch[:0]
	}

	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(q.flushInterval)
	}

	for {
		select {
		case item, ok := <-q.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, item.event)
			if len(batch) >= q.batchSize {
				flush()
				resetTimer()
			}
		case <-timer.C:
			flush()
			timer.Reset(q.flushInterval)
		}
	}
}

func (q *eventQueue) flush(parent context.Context, batch []ScoreEvent) {
	events := append([]ScoreEvent(nil), batch...)
	ctx := parent
	var cancel context.CancelFunc
	if q.flushTimeout > 0 {
		ctx, cancel = context.WithTimeout(parent, q.flushTimeout)
		defer cancel()
	}

	decisions, err := q.client.ScoreBatch(ctx, events)
	if err != nil {
		// Fall back to POST /v1/score only when the batch route is absent.
		if isNotFound(err) && q.flushSingles(ctx, events) {
			return
		}
		q.stats.flushErrors.Add(1)
		q.stats.droppedBackend.Add(uint64(len(events)))
		q.warnError("alderson shadow flush failed; dropping batch",
			zap.Int("batch_size", len(events)),
			zap.Error(err),
		)
		return
	}
	q.stats.flushed.Add(uint64(len(events)))
	q.logBatch(events, decisions)
}

func (q *eventQueue) flushSingles(ctx context.Context, events []ScoreEvent) bool {
	ok := 0
	for _, event := range events {
		dec, err := q.client.Score(ctx, event)
		if err != nil {
			if ok == 0 {
				return false
			}
			q.stats.droppedBackend.Add(1)
			q.warnError("alderson shadow score failed; dropping event", zap.Error(err))
			continue
		}
		ok++
		q.stats.flushed.Add(1)
		q.logDecision(event, dec)
	}
	return ok > 0
}

func (q *eventQueue) logBatch(events []ScoreEvent, decisions []Decision) {
	if !q.logDetections || q.logger == nil {
		return
	}
	for i, dec := range decisions {
		var event ScoreEvent
		if i < len(events) {
			event = events[i]
		}
		q.logDecision(event, dec)
	}
}

func (q *eventQueue) logDecision(event ScoreEvent, dec Decision) {
	if !q.logDetections || q.logger == nil {
		return
	}
	if dec.Tier == "" || dec.Tier == "allow" || dec.Tier == "allowlisted" {
		return
	}
	q.logger.Info("alderson detection",
		zap.String("mode", "shadow"),
		zap.String("tier", dec.Tier),
		zap.Float32("event_score", dec.EventScore),
		zap.Float32("entity_score", dec.EntityScore),
		zap.String("entity_id", dec.EntityID),
		zap.String("target_id", dec.TargetID),
		zap.Bool("syntax_hit", dec.SyntaxHit),
		zap.String("syntax_evidence", dec.SyntaxEvidence),
		zap.String("raw_target", event.TargetID),
	)
}

func (q *eventQueue) warnDrop(msg string, fields ...zap.Field) {
	if q.logger == nil || !allowLog(&q.dropLog, time.Second) {
		return
	}
	fields = append(fields, zap.Uint64("dropped_queue_full", q.stats.droppedQueueFull.Load()))
	q.logger.Warn(msg, fields...)
}

func (q *eventQueue) warnError(msg string, fields ...zap.Field) {
	if q.logger == nil || !allowLog(&q.errorLog, time.Second) {
		return
	}
	fields = append(fields,
		zap.Uint64("dropped_backend", q.stats.droppedBackend.Load()),
		zap.Uint64("flush_errors", q.stats.flushErrors.Load()),
	)
	q.logger.Warn(msg, fields...)
}

func isNotFound(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unexpected status 404")
}

func allowLog(last *atomic.Int64, every time.Duration) bool {
	now := time.Now().UnixNano()
	prev := last.Load()
	if now-prev < int64(every) {
		return false
	}
	return last.CompareAndSwap(prev, now)
}
