import {assert} from '@augment-vir/assert';
import {runShellCommand} from '@augment-vir/node';
import {describe, it} from '@augment-vir/test';
import {execFile} from 'node:child_process';
import {mkdir, mkdtemp, readFile, rm, symlink, writeFile} from 'node:fs/promises';
import {delimiter, join} from 'node:path';
import {promisify} from 'node:util';
import {notCommittedDirPath, repoRootDirPath} from './file-paths.mock.js';

const scriptFilePath = join(import.meta.dirname, 'cli.script.ts');

describe('cli.script.ts', () => {
    it('checks npm for updates only when installed globally', async () => {
        await mkdir(notCommittedDirPath, {
            recursive: true,
        });
        const directory = await mkdtemp(join(notCommittedDirPath, 'update-'));
        try {
            await writeFile(
                join(directory, 'npm'),
                [
                    '#!/bin/sh',
                    'echo "$*" >> "$GLOBAL_ROOT/calls"',
                    'if [ "$*" = "root -g" ]; then echo "$GLOBAL_ROOT"; exit; fi',
                    '[ "$*" = "view cert-vir@latest version" ] || exit 1',
                    'echo 100.0.0',
                ].join('\n'),
                {
                    mode: 0o755,
                },
            );
            async function runList() {
                const {stdout, stderr} = await promisify(execFile)(
                    process.execPath,
                    [
                        '--import',
                        'tsx',
                        scriptFilePath,
                        'list',
                        '--certificates-dir-path',
                        directory,
                    ],
                    {
                        env: {
                            ...process.env,
                            PATH: [
                                directory,
                                process.env.PATH,
                            ].join(delimiter),
                            GLOBAL_ROOT: directory,
                        },
                    },
                );
                assert.isIn('cert-vir list complete.', stdout);
                return stderr;
            }

            assert.isNotIn('npm i -g', await runList());
            assert.isNotIn('view', await readFile(join(directory, 'calls'), 'utf8'));

            await symlink(repoRootDirPath, join(directory, 'cert-vir'), 'dir');
            const stderr = await runList();
            assert.isIn('\ncert-vir 100.0.0 is available', stderr);
            assert.isIn('npm i -g cert-vir@latest', stderr);
        } finally {
            await rm(directory, {
                force: true,
                recursive: true,
            });
        }
    });

    it('signs a leaf certificate', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();

        try {
            const {exitCode, stderr} = await runShellCommand(
                [
                    `npx tsx ${scriptFilePath} leaf`,
                    `--certificates-dir-path ${certificatesDirPath}`,
                    '--certificate-common-name script-test.example.com',
                    '--certificate-file-name cert-vir-script-test-leaf',
                    '--domain-names script-test.example.com',
                    '--root-certification-encryption-password unused-by-an-unencrypted-key',
                ].join(' '),
            );

            assert.strictEquals(exitCode, 0, stderr);
            assert.isIn(
                'BEGIN CERTIFICATE',
                await readFile(join(certificatesDirPath, 'cert-vir-script-test-leaf.crt'), 'utf8'),
            );
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('logs a failure without crashing', async () => {
        await mkdir(notCommittedDirPath, {
            recursive: true,
        });
        const certificatesDirPath = await mkdtemp(
            join(notCommittedDirPath, 'cert-vir-script-test-'),
        );

        try {
            const {exitCode, stderr} = await runShellCommand(
                [
                    `npx tsx ${scriptFilePath} leaf`,
                    `--certificates-dir-path ${certificatesDirPath}`,
                    '--root-certificate-path /this/root/does/not/exist.crt',
                    '--certificate-common-name script-test.example.com',
                    '--certificate-file-name cert-vir-script-failure-leaf',
                    '--domain-names script-test.example.com',
                    '--root-certification-encryption-password unused-by-a-missing-key',
                ].join(' '),
            );

            assert.strictEquals(exitCode, 0);
            assert.isIn('/this/root/does/not/exist.crt', stderr);
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });
});

/**
 * The key is intentionally left unencrypted: `openssl` only needs a passphrase for an encrypted
 * key, so this keeps the signing step from trying to read one from the terminal.
 */
async function createUnencryptedRootCertificate() {
    await mkdir(notCommittedDirPath, {
        recursive: true,
    });
    const certificatesDirPath = await mkdtemp(join(notCommittedDirPath, 'cert-vir-script-test-'));
    const rootDirPath = join(certificatesDirPath, 'root');
    const rootKeyFilePath = join(rootDirPath, 'rootCA.key');
    const rootCrtFilePath = join(rootDirPath, 'rootCA.crt');

    await mkdir(rootDirPath, {
        recursive: true,
    });
    await runShellCommand(`openssl genrsa -out '${rootKeyFilePath}' 2048`, {
        rejectOnError: true,
    });
    await runShellCommand(
        `openssl req -x509 -new -key '${rootKeyFilePath}' -sha256 -days 3650 -out '${rootCrtFilePath}' -subj "/CN=cert-vir Script Test Root"`,
        {
            rejectOnError: true,
        },
    );

    return certificatesDirPath;
}
