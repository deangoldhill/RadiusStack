#!/usr/bin/env node
'use strict';

const readline = require('node:readline/promises');
const {Writable} = require('node:stream');
const {extractReference} = require('./backup_env_reference');

async function run() {
    const [archive, output, ...extra] = process.argv.slice(2);
    if (!archive || !output || extra.length || output === '-' || !process.stdin.isTTY) {
        process.stderr.write('Usage (interactive terminal only): node api/extract-env-reference.js BACKUP.json NEW-OUTPUT-FILE\n');
        process.exitCode = 2;
        return;
    }
    // readline puts the TTY into raw mode; discard all its echo/redraw output.
    const silent = new Writable({write(_chunk,_encoding,done) { done(); }});
    const prompt = readline.createInterface({input:process.stdin,output:silent,terminal:true,historySize:0});
    const cancelled = new AbortController();
    prompt.once('SIGINT',()=>cancelled.abort());
    prompt.once('close',()=>cancelled.abort());
    let secret;
    process.stderr.write('Backup passphrase (hidden; use the reference passphrase for older backups): ');
    try { secret = await prompt.question('',{signal:cancelled.signal}); }
    finally { prompt.close(); process.stderr.write('\n'); }
    const version = await extractReference(archive,output,secret);
    process.stderr.write(version === 2 ?
        'Effective API environment JSON written to a new private file. It is not a .env file and was not applied.\n' :
        'Legacy .env bytes written to a new private file. They were not applied.\n');
}

run().catch(error => {
    const safeErrors = new Set(['Incorrect passphrase or damaged encrypted deployment reference.',
        'Invalid or unsupported encrypted deployment reference.','Archive has no encrypted deployment reference.',
        'Duplicate deployment reference.','Input must be a regular JSON archive, at most 700 MB.',
        'Backup exceeds the 700 MB limit.','Backup nesting exceeds the offline safety limit.']);
    const message = error.code === 'EEXIST' ? 'Output already exists; it was not replaced.' :
        error.code === 'ENV_REFERENCE_INPUT' || safeErrors.has(error.message) ? error.message :
        'Extraction failed. Check the archive, passphrase and output directory.';
    process.stderr.write(message + '\n');
    process.exitCode = 1;
});
