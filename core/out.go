package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	xray "github.com/xtls/xray-core/core"
)

// Здесь общее для выходов, которых нет в Xray: Amnezia, TUIC и AnyTLS.

// dispatch выполняет соединение и закрывает его концы. life — жизнь самого выхода.
func dispatch(ctx, life context.Context, link *buf.Link, process func(context.Context, *buf.Link) error) {
	reader, writer := link.Reader, link.Writer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(life, cancel)
	defer stop()
	if err := process(ctx, link); err != nil {
		common.Interrupt(writer)
	} else {
		common.Close(writer)
	}
	common.Interrupt(reader)
}

// destination — куда соединяться. Возвращает link, в котором адреса UDP уже такие, каких ждёт программа.
func destination(ctx context.Context, name string, link *buf.Link) (xnet.Destination, *buf.Link, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return xnet.Destination{}, nil, errors.New("неизвестно, куда соединяться")
	}
	ob := outbounds[len(outbounds)-1]
	ob.Name, ob.CanSpliceCopy = name, 3
	target := ob.Target
	// Программа обращалась к IP, а мы — к имени, которое узнали из пакета: в ответах ей нужен прежний адрес
	if original := ob.OriginalTarget.Address; target.Network == xnet.Network_UDP && original != nil && original != target.Address {
		link = &buf.Link{
			Reader: &buf.EndpointOverrideReader{Reader: link.Reader, Dest: target.Address, OriginalDest: original},
			Writer: &buf.EndpointOverrideWriter{Writer: link.Writer, Dest: target.Address, OriginalDest: original},
		}
	}
	return target, link, nil
}

// relay переливает данные в обе стороны, пока соединение живо.
func relay(ctx context.Context, instance *xray.Instance, link *buf.Link, reader buf.Reader, writer buf.Writer) error {
	timeouts := instance.Policy.ForLevel(0).Timeouts
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, timeouts.ConnectionIdle)
	upload := func() error {
		defer timer.SetTimeout(timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, writer, buf.UpdateActivity(timer))
	}
	download := func() error {
		defer timer.SetTimeout(timeouts.UplinkOnly)
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	return task.Run(ctx, upload, task.OnSuccess(download, task.Close(link.Writer)))
}

// Адреса серверов общие для всех ядер: туннель не может узнать адрес сервера через сам этот сервер, поэтому берёт
// найденный до включения.
var (
	knownMu    sync.Mutex
	knownHosts = map[string]knownHost{}
)

type knownHost struct {
	address netip.Addr
	at      time.Time
}

func resolve(ctx context.Context, host string, port int, fresh bool) (netip.AddrPort, error) {
	if address, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(address, uint16(port)), nil
	}
	knownMu.Lock()
	known, ok := knownHosts[host]
	knownMu.Unlock()
	if ok && !fresh && time.Since(known.at) < time.Hour {
		return netip.AddrPortFrom(known.address, uint16(port)), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if len(found) == 0 && ctx.Err() == nil {
		found, err = net.DefaultResolver.LookupNetIP(ctx, "ip6", host)
	}
	if len(found) == 0 {
		if ok {
			return netip.AddrPortFrom(known.address, uint16(port)), nil
		}
		return netip.AddrPort{}, err
	}
	address := found[0].Unmap()
	knownMu.Lock()
	knownHosts[host] = knownHost{address, time.Now()}
	knownMu.Unlock()
	return netip.AddrPortFrom(address, uint16(port)), nil
}
