# cert-vir

A simple CLI and API for creating a root SSL certificate and leaf certificates from it.

## Install

```sh
npm i cert-vir
```

globally:

```sh
npm i -g cert-vir
```

## Usage

### CLI

-   `cert-vir root`: create a root certificate.
-   `cert-vir leaf`: create a leaf certificate, signed by the root certificate.
-   `cert-vir edit`: edit a leaf certificate's domains and IP addresses.
-   `sudo cert-vir trust`: trust the root certificate on this machine. (macOS only currently. Requires `sudo`.)
-   `cert-vir list`: list every root and leaf certificate in the certificates directory.

The CLI prompts for missing required values. Pass a flag to skip its prompt.

```sh
cert-vir leaf --certificate-common-name "My Site" --domain-names localhost --ip-addresses 127.0.0.1
```

Run `cert-vir <command> --help` for all flags.

Certificates are saved in `~/.config/cert-vir/` unless `--certificates-dir-path` is set.

The leaf file name comes from the common name. For example, `My Site` produces `my-site.crt` and `my-site.key`. Use `--certificate-file-name` to override it.

To renew a leaf certificate, run `cert-vir leaf` again with the same file name. Its key is kept.

The CLI asks before replacing an existing certificate.

### API

For API usage, see the included TS types and the reference docs here: https://electrovir.github.io/cert-vir
