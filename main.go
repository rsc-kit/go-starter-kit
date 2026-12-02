// The kit's Go server: what the pages call, the guards their middleware.ts
// files name, and the few routes the browser reaches directly.
//
// Nothing here serves a page. The renderer does, on its own port, and posts
// each rpc() and each form here.
package main

import (
	"bufio"
	"cmp"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	rsckit "github.com/rsc-kit/go"

	"github.com/rsc-kit/go-starter-kit/app"
	"github.com/rsc-kit/go-starter-kit/database"
	"github.com/rsc-kit/go-starter-kit/rsc"
	"github.com/rsc-kit/go-starter-kit/session"
	"github.com/rsc-kit/go-starter-kit/web"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:"+cmp.Or(os.Getenv("PORT"), "8080"), "where to listen; RSC_BACKEND in .env")
	manifest := flag.String("manifest", "", "write rsc-host.json here and exit; vite.config.ts runs this as dev and every build start")
	calls := flag.Bool("calls", false, "answer the build's rpc() calls on stdin; the build adds this, from the manifest")
	key := flag.Bool("key", false, "print a new APP_KEY for .env and exit")
	flag.Parse()

	if *key {
		fmt.Println(app.NewKey())
		return
	}

	loadEnv(".env")

	reg := rsckit.NewRegistry()
	// What rpc() answers the same for everyone is stored at build.
	reg.BuildCalls("-calls")
	rsc.Register(reg)

	// The build adds -calls to the manifest command: then it is the calls,
	// answered below once the app is set up.
	if *manifest != "" && !*calls {
		if err := reg.WriteManifest(*manifest); err != nil {
			log.Fatal(err)
		}
		return
	}

	db, err := database.Open(cmp.Or(os.Getenv("DB_DATABASE"), "database/database.sqlite"))
	if err != nil {
		log.Fatal(err)
	}

	if err := app.Configure(db); err != nil {
		log.Fatal(err)
	}
	session.Configure(db, app.Secure())

	// The build's calls are answered by the app as it runs: with its database
	// and its sessions. Before this, they were answered before either was
	// set up, and every function that looked for a visitor panicked on a nil
	// session manager - the page was still taken as per visitor, since the
	// cookie had been asked for first, but every build printed the stack.
	if *calls {
		if err := reg.ServeCalls(os.Stdin, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}

	go func() {
		for range time.Tick(time.Hour) {
			if err := session.Prune(db); err != nil {
				log.Printf("pruning sessions: %v", err)
			}
		}
	}()

	callback, err := rsckit.NewCallbackHandler(reg, os.Getenv("RSC_HOST_CALL_SECRET"))
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("POST /__rsc/host-call", callback)
	if err := web.Routes(mux); err != nil {
		log.Fatal(err)
	}

	log.Printf("listening on %s for %s", *addr, app.URL)
	log.Fatal(server(*addr, mux).ListenAndServe())
}

// server is what listens. A connection is given ten seconds to say what it
// wants and two minutes to sit idle: http.ListenAndServe waits on both for as
// long as the other end likes, and a few thousand connections that never
// finish their headers are every file the process may open. Nothing limits
// the answer - a batch of a page's reads is streamed as each finishes, and a
// write timeout would cut the slow ones off.
func server(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

// loadEnv sets what .env says, leaving alone what the environment already
// has: KEY=value lines, # comments, optional quotes.
func loadEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		name, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			continue
		}

		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}

		if _, set := os.LookupEnv(name); !set {
			os.Setenv(name, value)
		}
	}
}
