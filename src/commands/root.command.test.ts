/* eslint-disable sonarjs/no-hardcoded-passwords */

import {assert} from '@augment-vir/assert';
import {describe, it} from '@augment-vir/test';
import {X509Certificate} from 'node:crypto';
import {mkdir, mkdtemp, readFile, rm, stat} from 'node:fs/promises';
import {join} from 'node:path';
import {notCommittedDirPath} from '../file-paths.mock.js';
import {runRootCertificateCommand} from './root.command.js';

describe(runRootCertificateCommand.name, () => {
    it('creates an encrypted key and a self-signed CA certificate', async () => {
        await mkdir(notCommittedDirPath, {
            recursive: true,
        });
        const certificatesDirPath = await mkdtemp(
            join(notCommittedDirPath, "cert-vir root's test-"),
        );

        try {
            await runRootCertificateCommand({
                certificatesDirPath,
                rootCertificateCommonName: "Test Root's $HOME",
                rootCertificateOrganizationName: 'Test $USER Org',
                rootCertificationEncryptionPassword: 'test-password',
            });

            const rootDirPath = join(certificatesDirPath, 'root');

            assert.isAbove((await stat(join(rootDirPath, 'rootCA.key'))).size, 0);
            const certificate = new X509Certificate(
                await readFile(join(rootDirPath, 'rootCA.crt')),
            );
            assert.strictEquals(certificate.subject, "CN=Test Root's $HOME\nO=Test $USER Org");
        } finally {
            await rm(certificatesDirPath, {
                force: true,
                recursive: true,
            });
        }
    });
});
