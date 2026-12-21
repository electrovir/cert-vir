import {check, checkWrap} from '@augment-vir/assert';
import {
    camelCaseToKebabCase,
    wrapInTry,
    type MaybePromise,
    type SelectFrom,
} from '@augment-vir/common';
import {confirm, input, password, select} from '@inquirer/prompts';
import {FlagRequirement, parseArgs, type ArgDefinitions, type ParseArgsParams} from 'cli-vir';
import {stat} from 'node:fs/promises';
import {runCertVir, type CommandParams} from './api.js';
import {CertVirCommand} from './command.js';
import {getRootCertificatePaths} from './commands/common.js';
import {
    getEditCertificateFileName,
    getLeafCertificatePaths,
    type LeafCertificateConfigParams,
} from './commands/leaf.command.js';
import {listLeafCertificates} from './commands/list.command.js';

/**
 * Run the raw interactive cert-vir CLI.
 *
 * @category CLI
 */
export async function runCertVirCli(
    command: CertVirCommand,
    args: ReadonlyArray<string>,
): Promise<void> {
    let missingCertificate: Readonly<Replacement> | undefined;
    const params = await extractParams[command](args, async (replacement) => {
        if (!(await confirmReplacement(replacement))) {
            missingCertificate = replacement;
        }
    });

    if (missingCertificate) {
        await confirmReplacement(missingCertificate);
    }

    await runCertVir({
        [command]: params,
    } as any);
}

/**
 * The certificate that each command would write over, if it already exists. The commands themselves
 * never check: the prompt lives here so that API consumers are never blocked on stdin.
 *
 * @category Internal
 */
export const extractReplacedCertificate: Readonly<{
    [Command in CertVirCommand]: (
        params: Readonly<CommandParams[Command] | CertificatePathParams[Command]>,
    ) => CertificatePathParams[Command] extends never ? undefined : Replacement;
}> = {
    [CertVirCommand.Edit](params) {
        return getLeafReplacement({
            ...params,
            certificateFileName: getEditCertificateFileName(params.certificateFileName),
        });
    },
    [CertVirCommand.Leaf]: getLeafReplacement,
    [CertVirCommand.List]() {
        return undefined;
    },
    [CertVirCommand.Root](params) {
        return {
            crtFilePath: getRootCertificatePaths(params).rootCrtFilePath,
            extraWarning: 'Every leaf certificate already signed by it becomes untrusted.',
        };
    },
    [CertVirCommand.Trust]() {
        return undefined;
    },
};

/**
 * Inputs needed to locate the output before prompting for certificate details.
 *
 * @category Internal
 */
export type CertificatePathParams = {
    [CertVirCommand.Edit]: Parameters<typeof getLeafCertificatePaths>[0];
    [CertVirCommand.Leaf]: Parameters<typeof getLeafCertificatePaths>[0];
    [CertVirCommand.Root]: Parameters<typeof getRootCertificatePaths>[0];
    [CertVirCommand.List]: never;
    [CertVirCommand.Trust]: never;
};

/**
 * A potential overwrite. The certificate may not exist yet.
 *
 * @category Internal
 */
export type Replacement = {
    crtFilePath: string;
    extraWarning: string;
};

function getLeafReplacement(params: CertificatePathParams[CertVirCommand.Leaf]) {
    return {
        crtFilePath: getLeafCertificatePaths(params).leafCrtFilePath,
        extraWarning: 'Its key is kept, so this is a renewal.',
    };
}

async function confirmReplacement({crtFilePath, extraWarning}: Readonly<Replacement>) {
    const certificateExists = await wrapInTry(
        async () => {
            await stat(crtFilePath);
            return true;
        },
        {
            fallbackValue: false,
        },
    );

    if (!certificateExists) {
        return false;
    }

    const shouldReplace = await confirm({
        default: false,
        message: [
            `'${crtFilePath}' already exists and will be replaced.`,
            extraWarning,
            'Continue?',
        ].join(' '),
    });

    if (!shouldReplace) {
        throw new Error(`Cancelled: '${crtFilePath}' was not replaced.`);
    }
    return true;
}

/**
 * The bin name here is only used to label the generated help message. It includes a space so that
 * it can never match an already-stripped arg and truncate the args that follow it.
 */
function createParseArgsParams(command: CertVirCommand) {
    return {
        binName: `cert-vir ${command}`,
        importMeta: import.meta,
        packageJsonPath: undefined,
    } satisfies ParseArgsParams;
}

const commonArgDefinitions = {
    certificatesDirPath: {
        description: 'The directory wherein your certificates are saved.',
        flag: {
            valueRequirement: FlagRequirement.Required,
        },
    },
    rootCertificateName: {
        description: "The root certificate's file name, without its extension.",
        flag: {
            valueRequirement: FlagRequirement.Required,
        },
    },
    rootCertificatePath: {
        description:
            "A full path directly to the root certificate's '.crt' file. Overrides all other root certificate path flags.",
        flag: {
            valueRequirement: FlagRequirement.Required,
        },
    },
    rootCertificatesDirName: {
        description: 'The folder, within the certificates directory, that holds root certificates.',
        flag: {
            valueRequirement: FlagRequirement.Required,
        },
    },
} satisfies ArgDefinitions;

const passwordArgDefinition = {
    rootCertificationEncryptionPassword: {
        description: "The encryption password for your root certificate's key.",
        flag: {
            valueRequirement: FlagRequirement.Required,
        },
    },
} satisfies ArgDefinitions;

/**
 * Extract the parameters for each command from the input raw args. Optional parameters are only
 * accepted as flag inputs (`--<property-name> value`) while required inputs, if not provided in the
 * same flag way, are prompted from the user.
 *
 * @category Internal
 */
export const extractParams: Readonly<{
    [Command in CertVirCommand]: (
        args: ReadonlyArray<string>,
        checkForReplacement?:
            | ((replacement: Readonly<Replacement>) => MaybePromise<void>)
            | undefined,
    ) => MaybePromise<CommandParams[Command]>;
}> = {
    async [CertVirCommand.Root](args, checkForReplacement) {
        const parsed = parseArgs(
            args,
            {
                ...commonArgDefinitions,
                ...passwordArgDefinition,
                rootCertificateCommonName: {
                    description: 'The common name (CN) for your root certificate.',
                    flag: {
                        valueRequirement: FlagRequirement.Required,
                    },
                },
                rootCertificateOrganizationName: {
                    description: 'The organization name (O) for your root certificate.',
                    flag: {
                        valueRequirement: FlagRequirement.Required,
                    },
                },
            },
            createParseArgsParams(CertVirCommand.Root),
        );

        const commonParams = extractCommonParams(parsed);
        await checkForReplacement?.(extractReplacedCertificate[CertVirCommand.Root](commonParams));

        return {
            ...commonParams,
            rootCertificateCommonName:
                checkWrap.isString(parsed.rootCertificateCommonName) ||
                (await input({
                    message: 'Root certificate common name:',
                })),
            rootCertificateOrganizationName:
                checkWrap.isString(parsed.rootCertificateOrganizationName) ||
                (await input({
                    message: 'Root certificate organization name:',
                })),
            rootCertificationEncryptionPassword: await extractPassword(parsed),
        };
    },
    async [CertVirCommand.Leaf](args, checkForReplacement) {
        const parsed = parseArgs(
            args,
            {
                ...commonArgDefinitions,
                ...passwordArgDefinition,
                certificateCommonName: {
                    description: 'The common name (CN) for the new leaf certificate.',
                    flag: {
                        valueRequirement: FlagRequirement.Required,
                    },
                },
                certificateFileName: {
                    description:
                        'Override the file name derived from the common name, without its extension.',
                    flag: {
                        valueRequirement: FlagRequirement.Required,
                    },
                },
                domainNames: {
                    description:
                        'A domain name to include in the certificate. Set this flag multiple times for multiple domains.',
                    flag: {
                        allowMultiple: true,
                        valueRequirement: FlagRequirement.Required,
                    },
                },
                ipAddresses: {
                    description:
                        'An IP address to include in the certificate. Set this flag multiple times for multiple addresses.',
                    flag: {
                        allowMultiple: true,
                        valueRequirement: FlagRequirement.Required,
                    },
                },
            },
            createParseArgsParams(CertVirCommand.Leaf),
        );

        const commonParams = extractCommonParams(parsed);
        const fileName = checkWrap.isString(parsed.certificateFileName);

        const commonNamePrompt = {
            message: 'Certificate common name:',
        };
        const certificateCommonName =
            checkWrap.isString(parsed.certificateCommonName) ||
            (fileName ? undefined : await input(commonNamePrompt));
        const certificateFileName =
            fileName ||
            camelCaseToKebabCase(certificateCommonName || '')
                .match(/[a-z0-9]+/g)
                ?.join('-');

        if (!certificateFileName) {
            throw new Error(
                'Use a common name with letters or digits, or pass --certificate-file-name.',
            );
        }

        await checkForReplacement?.(
            extractReplacedCertificate[CertVirCommand.Leaf]({
                ...commonParams,
                certificateFileName,
            }),
        );

        const domainNames = parsed.domainNames.filter(check.isString);
        const ipAddresses = parsed.ipAddresses.filter(check.isString);

        return {
            ...commonParams,
            certificateCommonName: certificateCommonName || (await input(commonNamePrompt)),
            certificateFileName,
            ...(domainNames.length || ipAddresses.length
                ? {
                      domainNames,
                      ipAddresses,
                  }
                : await promptAltNames()),
            rootCertificationEncryptionPassword: await extractPassword(parsed),
        };
    },
    async [CertVirCommand.Edit](args, checkForReplacement) {
        const parsed = parseArgs(
            args,
            {
                ...commonArgDefinitions,
                ...passwordArgDefinition,
            },
            createParseArgsParams(CertVirCommand.Edit),
        );
        const commonParams = extractCommonParams(parsed);
        const {certificatesDirPath, leafCertificates} = await listLeafCertificates(commonParams);
        const choices = leafCertificates
            .filter((certificate) => certificate.commonName)
            .map((certificate) => {
                return {
                    name: `${certificate.certificateFileName} (${certificate.commonName})`,
                    value: certificate,
                };
            });
        if (!choices.length) {
            throw new Error(`No readable leaf certificates in ${certificatesDirPath}.`);
        }
        const certificate = await select({
            message: 'Select a leaf certificate to edit:',
            choices,
        });
        const params = {
            ...commonParams,
            certificateFileName: `${certificate.certificateFileName}.crt`,
            ...(await promptAltNames(certificate)),
        };
        await checkForReplacement?.(extractReplacedCertificate[CertVirCommand.Edit](params));
        return {
            ...params,
            rootCertificationEncryptionPassword: await extractPassword(parsed),
        };
    },
    [CertVirCommand.List](args) {
        const parsed = parseArgs(
            args,
            {
                certificatesDirPath: commonArgDefinitions.certificatesDirPath,
                rootCertificatesDirName: commonArgDefinitions.rootCertificatesDirName,
            },
            createParseArgsParams(CertVirCommand.List),
        );

        return {
            certificatesDirPath: checkWrap.isString(parsed.certificatesDirPath),
            rootCertificatesDirName: checkWrap.isString(parsed.rootCertificatesDirName),
        };
    },
    [CertVirCommand.Trust](args) {
        return {
            ...extractCommonParams(
                parseArgs(args, commonArgDefinitions, createParseArgsParams(CertVirCommand.Trust)),
            ),
            /** The trust command never reads the root certificate's key, so it needs no password. */
            rootCertificationEncryptionPassword: '',
        };
    },
};

/**
 * `rootCertificatePath` is only included when it was actually provided because
 * `getRootCertificatePaths` picks its path strategy by checking for that key's presence, not its
 * value.
 */
function extractCommonParams(
    parsed: Readonly<{
        certificatesDirPath: string | boolean;
        rootCertificateName: string | boolean;
        rootCertificatePath: string | boolean;
        rootCertificatesDirName: string | boolean;
    }>,
) {
    return {
        certificatesDirPath: checkWrap.isString(parsed.certificatesDirPath),
        ...(check.isString(parsed.rootCertificatePath)
            ? {
                  rootCertificatePath: parsed.rootCertificatePath,
              }
            : {
                  rootCertificateName: checkWrap.isString(parsed.rootCertificateName),
                  rootCertificatesDirName: checkWrap.isString(parsed.rootCertificatesDirName),
              }),
    };
}

async function extractPassword(
    parsed: Readonly<{
        rootCertificationEncryptionPassword: string | boolean;
    }>,
) {
    return (
        checkWrap.isString(parsed.rootCertificationEncryptionPassword) ||
        (await password({
            mask: true,
            message: 'Root certificate encryption password:',
        }))
    );
}

async function promptAltNames({
    domainNames,
    ipAddresses,
}: Readonly<
    SelectFrom<
        LeafCertificateConfigParams,
        {
            domainNames: true;
            ipAddresses: true;
        }
    >
> = {}) {
    return {
        domainNames: await promptCommaSeparated('Domain names, comma separated:', domainNames),
        ipAddresses: await promptCommaSeparated('IP addresses, comma separated:', ipAddresses),
    };
}

async function promptCommaSeparated(message: string, entries?: ReadonlyArray<string>) {
    return (
        await input({
            message,
            default: entries?.join(', '),
            prefill: 'editable',
        })
    )
        .split(',')
        .map((entry) => entry.trim())
        .filter(check.isTruthy);
}
