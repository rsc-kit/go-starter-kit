// What makes this kit this kit. Every other file under resources/js is the
// same in each rsc-kit starter kit - Laravel, Go and Node - and is synced
// between them; only this one says which backend is answering.
export const kit = {
    backend: 'Go',
    repository: 'https://github.com/rsc-kit/go-starter-kit',
    docs: 'https://docs.rsc-kit.dev/hosts/go/starter-kit/',
    where: [
        ['resources/js/app', 'Pages, layouts and middleware.ts guards'],
        ['rsc', "What pages read and forms submit to: rpc('Shared.user') is registered in rsc/shared.go"],
        ['auth', 'Passwords, sessions, tokens, TOTP and rate limits - imports nothing else here'],
    ],
} as const;
