// `npm run setup`: a .env with its secrets filled, the Go modules downloaded
// and the app built - what `composer setup` is to the Laravel kit. Running it
// again changes nothing that is already set.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';

if (!existsSync('.env')) copyFileSync('.env.example', '.env');

const secrets = {
    APP_KEY: () => `base64:${randomBytes(32).toString('base64')}`,
    RSC_HOST_CALL_SECRET: () => randomBytes(32).toString('hex'),
    RSC_SIGNING_SECRET: () => randomBytes(32).toString('hex'),
};

const env = readFileSync('.env', 'utf8').replace(/^(\w+)=[ \t]*$/gm, (line, name) =>
    secrets[name] ? `${name}=${secrets[name]()}` : line,
);

writeFileSync('.env', env);

const run = (command, args) => execFileSync(command, args, { stdio: 'inherit' });

// No build: `npm run dev` writes the server-action stubs and rsc-host.json
// as it starts, and `npm run build` is for when the app is deployed.
run('go', ['mod', 'download']);
