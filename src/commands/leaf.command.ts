// cspell:words extfile cacreateserial passin tcgetattr

import {check} from '@augment-vir/assert';
import {
    extractExtension,
    replaceExtension,
    shellQuote,
    wrapInTry,
    type PartialWithUndefined,
} from '@augment-vir/common';
import {runShellCommand} from '@augment-vir/node';
import {createPrivateKey, X509Certificate} from 'node:crypto';
import {chmod, mkdir, mkdtemp, readFile, rename, rm, stat, writeFile} from 'node:fs/promises';
import {dirname, join} from 'node:path';
import {
    defaultCertificatesDirPath,
    getRootCertificatePaths,
    passwordEnvVarName,
    type CommonCertificateCommandParams,
} from './common.js';

/**
 * Params for {@link createCertificateConfigFile}.
 *
 * @category Internal
 */
export type LeafCertificateConfigParams = {
    certificateCommonName: string;
    certificateFileName: string;
} & PartialWithUndefined<{
    domainNames: string[];
    ipAddresses: string[];
}>;

/**
 * Params for {@link runLeafCertificateCommand}.
 *
 * @category Internal
 */
export type LeafCommandParams = LeafCertificateConfigParams & CommonCertificateCommandParams;

/**
 * Construct the paths to a leaf certificate's files.
 *
 * @category Internal
 */
export function getLeafCertificatePaths(
    params: Readonly<Pick<LeafCommandParams, 'certificateFileName' | 'certificatesDirPath'>>,
): {
    leafCrtFilePath: string;
    leafCsrFilePath: string;
    leafKeyFilePath: string;
} {
    const leafCrtFilePath = join(
        params.certificatesDirPath || defaultCertificatesDirPath,
        replaceExtension({
            newExtension: '.crt',
            path: params.certificateFileName,
        }),
    );

    return {
        leafCrtFilePath,
        leafCsrFilePath: replaceExtension({
            newExtension: '.csr',
            path: leafCrtFilePath,
        }),
        leafKeyFilePath: replaceExtension({
            newExtension: '.key',
            path: leafCrtFilePath,
        }),
    };
}

/**
 * Supply both replacement lists. An omitted list is cleared.
 *
 * @category Internal
 */
export type EditCommandParams = Omit<LeafCertificateConfigParams, 'certificateCommonName'> &
    CommonCertificateCommandParams;

/**
 * Accept a basename from the certificate list or a full file name without dropping internal dots.
 *
 * @category Internal
 */
export function getEditCertificateFileName(fileName: string) {
    return extractExtension(fileName).extension === '.crt' ? fileName : `${fileName}.crt`;
}

/**
 * Reissue a leaf only with its existing key and signing root.
 *
 * @category Internal
 */
export async function runEditCertificateCommand(this: void, params: Readonly<EditCommandParams>) {
    const leafParams = {
        ...params,
        certificateFileName: getEditCertificateFileName(params.certificateFileName),
    };
    const {leafCrtFilePath, leafKeyFilePath} = getLeafCertificatePaths(leafParams);
    const certificate = new X509Certificate(await readFile(leafCrtFilePath));
    const certificateCommonName = certificate.toLegacyObject().subject.CN;
    if (certificate.ca || !check.isString(certificateCommonName)) {
        throw new Error('Select a leaf certificate with a common name.');
    } else if (!certificate.checkPrivateKey(createPrivateKey(await readFile(leafKeyFilePath)))) {
        throw new Error('The private key does not match the selected leaf certificate.');
    }
    const root = new X509Certificate(
        await readFile(getRootCertificatePaths(params).rootCrtFilePath),
    );
    if (!certificate.verify(root.publicKey) || certificate.issuer !== root.subject) {
        throw new Error('Use --root-certificate-path to specify the original signing root.');
    }
    await runLeafCertificateCommand({
        ...leafParams,
        certificateCommonName,
    });
}

/**
 * Run the leaf command.
 *
 * @category Internal
 */
export async function runLeafCertificateCommand(this: void, params: Readonly<LeafCommandParams>) {
    const {rootCrtFilePath, rootKeyFilePath} = getRootCertificatePaths(params);
    const configFileContents = createCertificateConfigFile(params);
    const {leafCrtFilePath, leafCsrFilePath, leafKeyFilePath} = getLeafCertificatePaths(params);

    await mkdir(dirname(leafCrtFilePath), {
        recursive: true,
    });

    const hasExistingKey = await wrapInTry(
        async () => {
            await stat(leafKeyFilePath);
            return true;
        },
        {
            fallbackValue: false,
        },
    );

    if (!hasExistingKey) {
        await runShellCommand(`openssl genrsa -out ${shellQuote(leafKeyFilePath)} 2048`, {
            rejectOnError: true,
        });
        await chmod(leafKeyFilePath, '400');
    }

    const workDir = await mkdtemp(join(dirname(leafCrtFilePath), '.cert-vir-'));
    try {
        const configFilePath = join(workDir, 'leaf.cnf');
        const requestPath = join(workDir, 'leaf.csr');
        const certificatePath = join(workDir, 'leaf.crt');
        await writeFile(configFilePath, configFileContents);
        await runShellCommand(
            `openssl req -new -utf8 -key ${shellQuote(leafKeyFilePath)} -out ${shellQuote(requestPath)} -config ${shellQuote(configFilePath)}`,
            {
                rejectOnError: true,
            },
        );
        /**
         * `openssl` opens a console session whenever it loads an encrypted key, even though `-passin`
         * means it will never read from it. Without a controlling terminal it falls back to stdin, and
         * `tcgetattr` on the socket that `runShellCommand` puts there fails with an errno that
         * `openssl` treats as fatal. Redirecting stdin to `/dev/null` gives it a fd it accepts.
         */
        await runShellCommand(
            `openssl x509 -req -in ${shellQuote(requestPath)} -passin env:${passwordEnvVarName} -CA ${shellQuote(rootCrtFilePath)} -CAkey ${shellQuote(rootKeyFilePath)} -CAcreateserial -out ${shellQuote(certificatePath)} -days 397 -sha256 -extfile ${shellQuote(configFilePath)} -extensions ext < /dev/null`,
            {
                env: {
                    ...process.env,
                    [passwordEnvVarName]: params.rootCertificationEncryptionPassword,
                },
                rejectOnError: true,
            },
        );
        await rename(requestPath, leafCsrFilePath);
        await rename(certificatePath, leafCrtFilePath);
    } finally {
        await rm(workDir, {
            recursive: true,
            force: true,
        });
    }
}

/**
 * Creates the config file contents for creating leaf certificate.
 *
 * @category Internal
 */
export function createCertificateConfigFile({
    certificateCommonName,
    domainNames,
    ipAddresses,
}: Readonly<LeafCertificateConfigParams>): string {
    const dnsEntries = createAltEntries({
        entryType: AltEntryType.DNS,
        values: domainNames,
    });
    const ipEntries = createAltEntries({
        entryType: AltEntryType.IP,
        values: ipAddresses,
    });

    if (!ipEntries && !dnsEntries) {
        throw new Error(
            'No DNS or IP entries provided for certificate. At least one must be provided.',
        );
    }

    return `
        [req]
        distinguished_name = dn
        req_extensions = ext
        prompt = no

        [dn]
        CN = ${certificateCommonName}

        [ext]
        basicConstraints = critical,CA:FALSE
        keyUsage = critical,digitalSignature,keyEncipherment
        extendedKeyUsage = serverAuth
        subjectAltName = @alt

        [alt]
        ${dnsEntries}
        ${ipEntries}
    `;
}

enum AltEntryType {
    DNS = 'DNS',
    IP = 'IP',
}

function createAltEntries({
    entryType,
    values,
}: Readonly<{
    entryType: AltEntryType;
    values: ReadonlyArray<string> | undefined;
}>) {
    return (values || [])
        .map((value, index) => {
            return `${entryType}.${index} = ${value}`;
        })
        .join('\n');
}
