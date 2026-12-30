// Собирает ядро для Android: dist/core.aar и списки сайтов рядом. Нужны Android SDK с NDK и JDK (ANDROID_HOME и JAVA_HOME).
// go run ./tools/android [-abi arm64,arm,amd64]
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Отсюда берутся только списки сайтов, само ядро собирается из исходников (go.mod)
const (
	xrayURL  = "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip"
	xrayHash = "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d"
)

func main() {
	log.SetFlags(0)
	abi := flag.String("abi", "arm64,arm,amd64", "для каких процессоров")
	flag.Parse()
	dist, err := filepath.Abs("dist")
	check(err)
	lists, tools := filepath.Join(dist, "lists"), filepath.Join(dist, "bin")
	check(os.MkdirAll(lists, 0o755))
	if _, err := os.Stat(filepath.Join(lists, "geosite.dat")); err != nil {
		download(lists)
	}
	run("go", "run", "./tools/geo", lists, dist)

	os.Setenv("GOBIN", tools)
	run("go", "install", "golang.org/x/mobile/cmd/gomobile", "golang.org/x/mobile/cmd/gobind")
	os.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	targets := "android/" + strings.ReplaceAll(*abi, ",", ",android/")
	// 16 КБ — размер страницы памяти на новых телефонах, без него библиотека там не загрузится
	run(filepath.Join(tools, "gomobile"), "bind", "-target", targets, "-androidapi", "26", "-trimpath",
		"-ldflags", "-s -w -checklinkname=0 -extldflags=-Wl,-z,max-page-size=16384", "-o", filepath.Join(dist, "core.aar"), "./mobile")
}

func download(to string) {
	response, err := http.Get(xrayURL)
	check(err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	check(err)
	if hash := sha256.Sum256(data); hex.EncodeToString(hash[:]) != xrayHash {
		log.Fatal("хэш архива Xray не совпал")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	check(err)
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		file, err := archive.Open(name)
		check(err)
		content, err := io.ReadAll(file)
		check(err)
		check(os.WriteFile(filepath.Join(to, name), content, 0o644))
	}
}

func run(name string, args ...string) {
	command := exec.Command(name, args...)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		log.Fatalf("%s: %v", name, err)
	}
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
