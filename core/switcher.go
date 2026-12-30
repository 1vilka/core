package core

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
)

// switcher — выход «proxy», который передаёт соединения текущему серверу. Сервер меняется без остановки ядра,
// поэтому туннель стоит на месте и трафик не утекает. Старые соединения при смене рвутся сразу:
// через мёртвый сервер программы иначе ждали бы ответа минутами.
type switcher struct {
	tag      string
	fallback *switcher    // куда отдавать соединения, пока сервера нет; у «proxy» запасного нет
	received atomic.Int64 // байты от сервера; замеры сюда не входят

	mu      sync.Mutex
	current outbound.Handler
	ctx     context.Context
	cancel  context.CancelFunc
}

func newSwitcher(tag string, fallback *switcher) *switcher {
	s := &switcher{tag: tag, fallback: fallback}
	s.use(nil)
	return s
}

func (s *switcher) use(handler outbound.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.current = handler
	s.ctx, s.cancel = context.WithCancel(context.Background())
}

func (s *switcher) reset() {
	s.mu.Lock()
	handler := s.current
	s.mu.Unlock()
	s.use(handler)
}

func (s *switcher) Dispatch(ctx context.Context, link *buf.Link) {
	s.mu.Lock()
	handler, session := s.current, s.ctx
	s.mu.Unlock()

	reader, writer := link.Reader, link.Writer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	abort := func() {
		cancel()
		common.Interrupt(reader)
		common.Interrupt(writer)
	}
	if handler == nil && s.fallback == nil {
		abort()
		return
	}
	stop := context.AfterFunc(session, abort)
	defer stop()
	if handler == nil {
		s.fallback.Dispatch(ctx, link)
		return
	}
	handler.Dispatch(ctx, &buf.Link{Reader: reader, Writer: &countingWriter{writer, &s.received}})
}

func (s *switcher) Tag() string                          { return s.tag }
func (s *switcher) Start() error                         { return nil }
func (s *switcher) Close() error                         { s.use(nil); return nil }
func (s *switcher) SenderSettings() *serial.TypedMessage { return nil }
func (s *switcher) ProxySettings() *serial.TypedMessage  { return nil }

type countingWriter struct {
	buf.Writer
	total *atomic.Int64
}

func (w *countingWriter) WriteMultiBuffer(data buf.MultiBuffer) error {
	w.total.Add(int64(data.Len()))
	return w.Writer.WriteMultiBuffer(data)
}

func (w *countingWriter) Close() error { return common.Close(w.Writer) }
func (w *countingWriter) Interrupt()   { common.Interrupt(w.Writer) }
