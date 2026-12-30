package mobile

import (
	"errors"

	xnet "github.com/xtls/xray-core/common/net"
)

// Apps отвечает, какому приложению принадлежит соединение: имя пакета или пустая строка. Знает это только Android.
type Apps interface {
	Find(network, sourceIP string, sourcePort int, targetIP string, targetPort int) string
}

var errUnknownApp = errors.New("неизвестное приложение")

// SetApps нужен правилам для приложений.
func SetApps(apps Apps) {
	xnet.RegisterAndroidProcessFinder(func(network, sourceIP string, sourcePort uint16, targetIP string, targetPort uint16) (int, string, string, error) {
		name := apps.Find(network, sourceIP, int(sourcePort), targetIP, int(targetPort))
		if name == "" {
			return 0, "", "", errUnknownApp
		}
		return 0, name, name, nil
	})
}
