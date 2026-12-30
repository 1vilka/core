// Вырезает из полных списков Xray только Россию и рекламу: geoip.dat и geosite.dat весят десятки мегабайт.
// geo <папка с geoip.dat и geosite.dat> <куда>
package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"
)

func main() {
	from, to := os.Args[1], os.Args[2]
	cut(filepath.Join(from, "geoip.dat"), filepath.Join(to, "ru-ip.dat"), "RU")
	cut(filepath.Join(from, "geosite.dat"), filepath.Join(to, "ru-site.dat"), "CATEGORY-RU", "TLD-RU", "CATEGORY-ADS-ALL")
}

// Файл — это список записей (поле 1), в каждой поле 1 — название страны или категории.
func cut(from, to string, wanted ...string) {
	data, err := os.ReadFile(from)
	if err != nil {
		log.Fatal(err)
	}
	var out []byte
	for left := slices.Clone(wanted); len(data) > 0; {
		_, _, tag := protowire.ConsumeTag(data)
		if tag < 0 {
			log.Fatal(from, ": непонятный формат")
		}
		entry, size := protowire.ConsumeBytes(data[tag:])
		if size < 0 {
			log.Fatal(from, ": непонятный формат")
		}
		_, _, inner := protowire.ConsumeTag(entry)
		name, _ := protowire.ConsumeBytes(entry[inner:])
		if i := slices.Index(left, strings.ToUpper(string(name))); i >= 0 {
			out = append(out, data[:tag+size]...)
			left = slices.Delete(left, i, i+1)
		}
		if data = data[tag+size:]; len(data) == 0 && len(left) > 0 {
			log.Fatal(from, ": нет ", left)
		}
	}
	if err := os.WriteFile(to, out, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Println(to, len(out))
}
