// cspell:word addext

import {assert, assertWrap, check} from '@augment-vir/assert';
import {runShellCommand} from '@augment-vir/node';
import {describe, it} from '@augment-vir/test';
import {X509Certificate} from 'node:crypto';
import {mkdir, mkdtemp, readFile, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {PassThrough} from 'node:stream';
import {extractParams, extractReplacedCertificate, runCertVirCli} from './cli.js';
import {CertVirCommand} from './command.js';
import {runEditCertificateCommand, runLeafCertificateCommand} from './commands/leaf.command.js';
import {notCommittedDirPath} from './file-paths.mock.js';

/**
 * `@inquirer/prompts` reads `process.stdin` once per prompt and deliberately discards anything that
 * is already buffered when the prompt starts, so each prompt gets a fresh stream that only writes
 * its answer once the prompt has attached to it.
 */
async function withPromptAnswers<T>(
    answers: ReadonlyArray<string | (() => Promise<string>)>,
    callback: () => Promise<T>,
) {
    const originalStdin = assertWrap.isDefined(Object.getOwnPropertyDescriptor(process, 'stdin'));
    const originalStdout = assertWrap.isDefined(Object.getOwnPropertyDescriptor(process, 'stdout'));
    const remainingAnswers = [...answers];
    const promptOutput = new PassThrough();
    promptOutput.resume();

    Object.defineProperty(process, 'stdin', {
        configurable: true,
        get() {
            const promptInput = new PassThrough();
            const answer = assertWrap.isDefined(remainingAnswers.shift());

            promptInput.once('resume', () => {
                setImmediate(() => {
                    setImmediate(async () => {
                        promptInput.write(`${check.isString(answer) ? answer : await answer()}\n`);
                    });
                });
            });

            return promptInput;
        },
    });
    Object.defineProperty(process, 'stdout', {
        configurable: true,
        value: promptOutput,
    });

    try {
        return await callback();
    } finally {
        Object.defineProperty(process, 'stdin', originalStdin);
        Object.defineProperty(process, 'stdout', originalStdout);
    }
}

describe('extractParams', () => {
    it('reads every root flag', async () => {
        assert.deepEquals(
            await extractParams[CertVirCommand.Root]([
                '--certificates-dir-path',
                '/certs',
                '--root-certificate-name',
                'my-root',
                '--root-certificates-dir-name',
                'authority',
                '--root-certificate-common-name',
                'My Root',
                '--root-certificate-organization-name',
                'My Org',
                '--root-certification-encryption-password',
                'flag-password',
            ]),
            {
                certificatesDirPath: '/certs',
                rootCertificateCommonName: 'My Root',
                rootCertificateName: 'my-root',
                rootCertificateOrganizationName: 'My Org',
                rootCertificatesDirName: 'authority',
                rootCertificationEncryptionPassword: 'flag-password',
            },
        );
    });

    it('prompts for every missing root value', async () => {
        assert.deepEquals(
            await withPromptAnswers(
                [
                    'Prompted Root',
                    'Prompted Org',
                    'prompted-password',
                ],
                async () => await extractParams[CertVirCommand.Root]([]),
            ),
            {
                certificatesDirPath: undefined,
                rootCertificateCommonName: 'Prompted Root',
                rootCertificateName: undefined,
                rootCertificateOrganizationName: 'Prompted Org',
                rootCertificatesDirName: undefined,
                rootCertificationEncryptionPassword: 'prompted-password',
            },
        );
    });

    it('prefers an explicit root certificate path over the root name flags', async () => {
        assert.deepEquals(
            await extractParams[CertVirCommand.Trust]([
                '--root-certificate-path',
                '/somewhere/else/my-root.crt',
            ]),
            {
                certificatesDirPath: undefined,
                rootCertificatePath: '/somewhere/else/my-root.crt',
                rootCertificationEncryptionPassword: '',
            },
        );
    });

    it('reads every leaf flag', async () => {
        assert.deepEquals(
            await extractParams[CertVirCommand.Leaf]([
                '--certificate-common-name',
                'leaf.example.com',
                '--certificate-file-name',
                'my-leaf',
                '--domain-names',
                'leaf.example.com',
                '--domain-names',
                'other.example.com',
                '--ip-addresses',
                '127.0.0.1',
                '--root-certification-encryption-password',
                'flag-password',
            ]),
            {
                certificateCommonName: 'leaf.example.com',
                certificateFileName: 'my-leaf',
                certificatesDirPath: undefined,
                domainNames: [
                    'leaf.example.com',
                    'other.example.com',
                ],
                ipAddresses: ['127.0.0.1'],
                rootCertificateName: undefined,
                rootCertificatesDirName: undefined,
                rootCertificationEncryptionPassword: 'flag-password',
            },
        );
    });

    it('accepts ip addresses without any domain names', async () => {
        assert.deepEquals(
            (
                await extractParams[CertVirCommand.Leaf]([
                    '--certificate-common-name',
                    'leaf.example.com',
                    '--certificate-file-name',
                    'my-leaf',
                    '--ip-addresses',
                    '127.0.0.1',
                    '--root-certification-encryption-password',
                    'flag-password',
                ])
            ).domainNames,
            [],
        );
    });

    it('prompts for every missing leaf value', async () => {
        assert.deepEquals(
            await withPromptAnswers(
                [
                    '*.PromptedSite_2.Example.COM!',
                    'prompted.example.com, , other.example.com',
                    '127.0.0.1, , 127.0.0.2',
                    'prompted-password',
                ],
                async () => await extractParams[CertVirCommand.Leaf]([]),
            ),
            {
                certificateCommonName: '*.PromptedSite_2.Example.COM!',
                certificateFileName: 'prompted-site-2-example-com',
                certificatesDirPath: undefined,
                domainNames: [
                    'prompted.example.com',
                    'other.example.com',
                ],
                ipAddresses: [
                    '127.0.0.1',
                    '127.0.0.2',
                ],
                rootCertificateName: undefined,
                rootCertificatesDirName: undefined,
                rootCertificationEncryptionPassword: 'prompted-password',
            },
        );
    });

    it('rejects a blank common name before prompting for domains', async () => {
        await assert.throws(
            withPromptAnswers([''], async () => await extractParams[CertVirCommand.Leaf]([])),
            {
                matchMessage: '--certificate-file-name',
            },
        );
    });

    it('rejects a common name that produces an empty file name', async () => {
        await assert.throws(
            async () => {
                return await extractParams[CertVirCommand.Leaf]([
                    '--certificate-common-name',
                    '*...',
                ]);
            },
            {
                matchMessage: '--certificate-file-name',
            },
        );
    });

    it('reads every list flag', async () => {
        assert.deepEquals(
            await extractParams[CertVirCommand.List]([
                '--certificates-dir-path',
                '/certs',
                '--root-certificates-dir-name',
                'authority',
            ]),
            {
                certificatesDirPath: '/certs',
                rootCertificatesDirName: 'authority',
            },
        );
    });

    it('never prompts the list command for anything', async () => {
        assert.deepEquals(await extractParams[CertVirCommand.List]([]), {
            certificatesDirPath: undefined,
            rootCertificatesDirName: undefined,
        });
    });

    it('never asks the trust command for a password', async () => {
        assert.deepEquals(await extractParams[CertVirCommand.Trust]([]), {
            certificatesDirPath: undefined,
            rootCertificateName: undefined,
            rootCertificatesDirName: undefined,
            rootCertificationEncryptionPassword: '',
        });
    });
});

describe('extractReplacedCertificate', () => {
    it('points at the certificate each command overwrites', () => {
        assert.deepEquals(
            {
                leaf: extractReplacedCertificate[CertVirCommand.Leaf]({
                    certificateCommonName: 'localhost',
                    certificateFileName: 'my-site',
                    certificatesDirPath: '/certs',
                    rootCertificationEncryptionPassword: '',
                }).crtFilePath,
                list: extractReplacedCertificate[CertVirCommand.List]({}),
                root: extractReplacedCertificate[CertVirCommand.Root]({
                    certificatesDirPath: '/certs',
                    rootCertificateCommonName: 'Test Root',
                    rootCertificateOrganizationName: 'Test Org',
                    rootCertificationEncryptionPassword: '',
                }).crtFilePath,
                trust: extractReplacedCertificate[CertVirCommand.Trust]({
                    rootCertificationEncryptionPassword: '',
                }),
            },
            {
                leaf: '/certs/my-site.crt',
                list: undefined,
                root: '/certs/root/rootCA.crt',
                trust: undefined,
            },
        );
    });
});

describe(runCertVirCli.name, () => {
    it('checks the root path before asking for certificate details', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();

        try {
            await assert.throws(
                withPromptAnswers(['n'], async () => {
                    return await runCertVirCli(CertVirCommand.Root, [
                        '--certificates-dir-path',
                        certificatesDirPath,
                    ]);
                }),
                {
                    matchMessage: 'was not replaced',
                },
            );
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('requires a readable leaf before asking for edits', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();
        try {
            await assert.throws(
                runCertVirCli(CertVirCommand.Edit, [
                    '--certificates-dir-path',
                    certificatesDirPath,
                ]),
                {
                    matchMessage: 'No readable leaf certificates',
                },
            );
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('edits only the selected leaf and preserves its identity and key', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();
        const params = {
            certificatesDirPath,
            certificateCommonName: 'Local Site',
            certificateFileName: 'site.test.crt',
            domainNames: ['localhost'],
            ipAddresses: ['127.0.0.1'],
            rootCertificationEncryptionPassword: 'unused',
        };
        const sitePath = join(certificatesDirPath, params.certificateFileName);
        const otherPath = join(certificatesDirPath, 'other.crt');
        try {
            await runLeafCertificateCommand(params);
            await runLeafCertificateCommand({
                ...params,
                certificateFileName: 'other.crt',
            });
            const other = await readFile(otherPath, 'utf8');
            const before = new X509Certificate(await readFile(sitePath));
            await withPromptAnswers(
                [
                    /** Down selects the second leaf. */
                    '\u001b[B',
                    ', dev.localhost',
                    /** Ctrl+U clears the prefilled IP list. */
                    '\u0015',
                    'y',
                    'unused',
                ],
                async () => {
                    await runCertVirCli(CertVirCommand.Edit, [
                        '--certificates-dir-path',
                        certificatesDirPath,
                    ]);
                },
            );
            const after = new X509Certificate(await readFile(sitePath));
            assert.deepEquals(
                {
                    subject: after.subject,
                    names: after.subjectAltName,
                    sameKey: after.publicKey.equals(before.publicKey),
                    other: await readFile(otherPath, 'utf8'),
                },
                {
                    subject: before.subject,
                    names: 'DNS:localhost, DNS:dev.localhost',
                    sameKey: true,
                    other,
                },
            );

            await assert.throws(
                runEditCertificateCommand({
                    ...params,
                    rootCertificatePath: otherPath,
                }),
                {
                    matchMessage: 'original signing root',
                },
            );
            await writeFile(sitePath, other);
            await assert.throws(runEditCertificateCommand(params), {
                matchMessage: 'private key does not match',
            });
            await writeFile(
                sitePath,
                await readFile(join(certificatesDirPath, 'root', 'rootCA.crt')),
            );
            await assert.throws(runEditCertificateCommand(params), {
                matchMessage: 'Select a leaf certificate',
            });
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('refuses to replace an existing certificate when the prompt is declined', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();
        const leafCrtFilePath = join(certificatesDirPath, 'cert-vir-cli-existing-leaf.crt');

        await writeFile(leafCrtFilePath, 'already here');

        try {
            await assert.throws(
                withPromptAnswers(
                    [
                        'Cert Vir CLI Existing Leaf',
                        'n',
                    ],
                    async () => {
                        return await runCertVirCli(CertVirCommand.Leaf, [
                            '--certificates-dir-path',
                            certificatesDirPath,
                        ]);
                    },
                ),
                {
                    matchMessage: 'was not replaced',
                },
            );

            assert.strictEquals(await readFile(leafCrtFilePath, 'utf8'), 'already here');
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('asks before replacing a certificate created during the prompts', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();
        const leafCrtFilePath = join(certificatesDirPath, 'new-leaf.crt');

        try {
            await assert.throws(
                withPromptAnswers(
                    [
                        'New Leaf',
                        async () => {
                            await writeFile(leafCrtFilePath, 'created during prompts');
                            return 'localhost';
                        },
                        '',
                        'unused-by-an-unencrypted-key',
                        'n',
                    ],
                    async () => {
                        return await runCertVirCli(CertVirCommand.Leaf, [
                            '--certificates-dir-path',
                            certificatesDirPath,
                        ]);
                    },
                ),
                {
                    matchMessage: 'was not replaced',
                },
            );
            assert.strictEquals(await readFile(leafCrtFilePath, 'utf8'), 'created during prompts');
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('replaces an existing certificate once the prompt is accepted', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();
        const leafCrtFilePath = join(certificatesDirPath, 'cert-vir-cli-replaced-leaf.crt');

        await writeFile(leafCrtFilePath, 'already here');

        try {
            await withPromptAnswers(
                [
                    'y',
                    'cli-test.example.com',
                ],
                async () => {
                    return await runCertVirCli(CertVirCommand.Leaf, [
                        '--certificates-dir-path',
                        certificatesDirPath,
                        '--certificate-file-name',
                        'cert-vir-cli-replaced-leaf',
                        '--domain-names',
                        'cli-test.example.com',
                        '--root-certification-encryption-password',
                        'unused-by-an-unencrypted-key',
                    ]);
                },
            );

            assert.strictEquals(
                new X509Certificate(await readFile(leafCrtFilePath)).subject,
                'CN=cli-test.example.com',
            );
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });

    it('signs a leaf certificate from parsed flags', async () => {
        const certificatesDirPath = await createUnencryptedRootCertificate();

        try {
            await runCertVirCli(CertVirCommand.Leaf, [
                '--certificates-dir-path',
                certificatesDirPath,
                '--certificate-common-name',
                'cli-test.example.com',
                '--certificate-file-name',
                'cert-vir-cli-test-leaf',
                '--domain-names',
                'cli-test.example.com',
                '--root-certification-encryption-password',
                'unused-by-an-unencrypted-key',
            ]);

            assert.isIn(
                'BEGIN CERTIFICATE',
                await readFile(join(certificatesDirPath, 'cert-vir-cli-test-leaf.crt'), 'utf8'),
            );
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
    const certificatesDirPath = await mkdtemp(join(notCommittedDirPath, 'cert-vir-cli-test-'));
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
        `openssl req -x509 -new -key '${rootKeyFilePath}' -sha256 -days 3650 -out '${rootCrtFilePath}' -subj "/CN=cert-vir CLI Test Root" -addext "basicConstraints=critical,CA:TRUE"`,
        {
            rejectOnError: true,
        },
    );

    return certificatesDirPath;
}
