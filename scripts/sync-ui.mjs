// The UI is the Laravel starter kit's: every kit ships the same resources/,
// and only resources/js/kit.ts - what names the backend - is a kit's own.
//
//   node scripts/sync-ui.mjs ../laravel-starter-kit          copy it here
//   node scripts/sync-ui.mjs ../laravel-starter-kit --check  fail on any drift
//
// A change to a page is made in the Laravel kit and copied out, so the kits
// cannot drift apart one fix at a time. CI runs --check against its main.
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const [source, flag] = process.argv.slice(2);
const own = new Set(['js/kit.ts']);
// Generated from the backend's manifest by the build, and gitignored.
const generated = (path) => path.startsWith('js/server-actions/');

if (!source || !existsSync(join(source, 'resources'))) {
    console.error('usage: node scripts/sync-ui.mjs <laravel-starter-kit> [--check]');
    process.exit(2);
}

function files(root) {
    const out = [];
    const walk = (dir) => {
        if (!existsSync(dir)) return;
        for (const name of readdirSync(dir)) {
            const path = join(dir, name);
            if (statSync(path).isDirectory()) walk(path);
            else out.push(relative(root, path));
        }
    };
    walk(root);

    return out.filter((path) => !own.has(path) && !generated(path)).sort();
}

const theirs = join(source, 'resources');
const ours = 'resources';
const drift = [];

for (const path of new Set([...files(theirs), ...files(ours)])) {
    const a = join(theirs, path);
    const b = join(ours, path);

    if (!existsSync(a)) drift.push(['only here', path]);
    else if (!existsSync(b)) drift.push(['missing', path]);
    else if (!readFileSync(a).equals(readFileSync(b))) drift.push(['differs', path]);
}

if (flag === '--check') {
    for (const [what, path] of drift) console.error(`${what}: resources/${path}`);
    if (drift.length) {
        console.error(`\n${drift.length} file(s) drifted from the Laravel kit. Make the change there, then run node scripts/sync-ui.mjs <it>.`);
        process.exit(1);
    }
    process.exit(0);
}

for (const [what, path] of drift) {
    if (what === 'only here') rmSync(join(ours, path));
    else cpSync(join(theirs, path), join(ours, path));
    console.log(`${what}: resources/${path}`);
}
