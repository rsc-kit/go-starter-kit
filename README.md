# rsc-kit Go Starter Kit

A Go backend with its pages rendered as React Server Components by
[rsc-kit](https://docs.rsc-kit.dev). The UI is the one the Laravel starter kit
ships, with the same routes and the same forms; behind it, Go answers every
`rpc()` and form through [rsckit-go](https://github.com/rsc-kit/rsc-kit-go).

It includes registration, login, email verification, password reset, password
confirmation, two-factor authentication with recovery codes, passkeys, profile
and security settings, appearance and account deletion. Users live in SQLite,
sessions are server-side, and there is no framework: `net/http`, `scs` for
sessions and `go-webauthn` for passkeys.

## Getting started

```bash
bun create rsc-kit my-app --kit go
cd my-app
npm run dev
```

Open the app at [localhost:3000](http://localhost:3000). That is the
renderer. Go listens on `127.0.0.1:8080` behind it and is restarted when a
`.go` file changes. With `MAIL_HOST` unset, emails, including verification and
reset links, are written to the dev server's output.

Cloned rather than created, run `npm install && npm run setup` first: it
writes `.env` with fresh secrets and downloads the Go modules.

The guide is at
[docs.rsc-kit.dev/hosts/go/starter-kit](https://docs.rsc-kit.dev/hosts/go/starter-kit/).

## Where things are

| | |
|---|---|
| `resources/js/app` | Pages, layouts and `middleware.ts` guards |
| `rsc` | What pages read and forms submit to: `rpc('Shared.user')` is `Shared.user` in `rsc/shared.go` |
| `web` | The routes a browser reaches directly: passkey ceremonies and the email verification link |
| `app` | Users, passkeys and the signed links |
| `auth` | Passwords, TOTP, rate limits and signed tokens. It imports nothing from the kit |
| `session` | Sessions in SQLite, carried on host calls as well as on `web`'s routes |
| `database/migrations` | Applied in order at startup |

## Production

```bash
npm run build
go build -o server .
./server &
npm start
```

Both read `.env`. Set `APP_URL` to the address visitors use, since links and
passkeys are bound to it, and keep `RSC_BACKEND` pointing at the Go server.

`APP_ENV` is `production` unless set: a password is then at least 12
characters, as the Laravel kit's are in production; `local`, as `.env.example`
has it, accepts 8.

## License

MIT.
