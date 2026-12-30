package core

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
)

// adBlocker — выход «ads»: обрывает соединение и считает его. Обычный blackhole считает только байты.
type adBlocker struct{ blocked atomic.Int64 }

func (a *adBlocker) Dispatch(_ context.Context, link *buf.Link) {
	a.blocked.Add(1)
	common.Interrupt(link.Reader)
	common.Interrupt(link.Writer)
}

func (a *adBlocker) Tag() string                          { return tagAds }
func (a *adBlocker) Start() error                         { return nil }
func (a *adBlocker) Close() error                         { return nil }
func (a *adBlocker) SenderSettings() *serial.TypedMessage { return nil }
func (a *adBlocker) ProxySettings() *serial.TypedMessage  { return nil }
