# ABA CLI

Use `aba-cli` to check protection, review alerts and open the A Better Antivirus
terminal dashboard on Windows, macOS or Linux, on a computer where ABA is
installed.

## Get started

1. [Install or update ABA](https://abetterantivirus.com/download/). The installed
   version must support the `public-cli-v1` interface.
2. Build the client from this folder with Go 1.25 or later. It uses only the
   Go standard library.

**macOS and Linux**

```sh
go build -o aba-cli ./cmd/aba
./aba-cli --check
./aba-cli status
```

**Windows PowerShell**

```powershell
go build -o aba-cli.exe ./cmd/aba
.\aba-cli.exe --check
.\aba-cli.exe status
```

Keep the name `aba-cli` so the client can coexist with the installed `aba`
command. Run `go test ./...` to check the client using a simulated installation.

## Commands

| Command | What it does |
| --- | --- |
| `aba-cli` | Open the terminal dashboard |
| `aba-cli --check` | Show both versions and check local CLI access |
| `aba-cli --check --json` | Print the same check as one JSON result |
| `aba-cli status --json` | Print status for a script |
| `aba-cli alerts` | Review alerts |
| `aba-cli help` | List commands available in your installed version |
| `aba-cli alerts --help` | Show options for a specific command |
| `aba-cli --version` | Show the installed ABA version |
| `aba-cli --client-version` | Show the client version and interface |
| `aba-cli --help` | Show quick help, even before installing ABA |

Examples assume the client is on your command search path. When running
from the build directory, use `./aba-cli` or `.\aba-cli.exe` as above.

## Check a new machine

Run `aba-cli --check`. **Client** is the version of the terminal program you
built or copied here. **Installed ABA** is the version that runs commands on
this machine. They can differ. A source build may report `dev`.

The check asks installed ABA for its version once through
`public-cli-v1 --json --version`. A successful reply confirms CLI access only.
Protection status and permissions for other commands are separate checks.

For scripts, `--check --json` writes one line to stdout, even on failure.
Read `ok`, `message` and `details`. The details include `client_version`,
`interface`, `availability` and, when confirmed, `installed_version`.

| Availability | What to do |
| --- | --- |
| `available` | Run `aba-cli help` to see commands. |
| `missing` | Install ABA on this machine. |
| `unsupported` | Update installed ABA to a version that supports the interface. |
| `denied` | Ask your administrator to check permission to run ABA. |
| `unknown` | Check the installation. The client could not verify access. |

The check exits 0 on success, 127 for a missing installation and 126 for
other launch failures. It preserves a nonzero exit code from installed ABA.
A timeout or invalid success reply returns 1.

## How it works

The client handles `--help`, `-h` and `--client-version` locally when given alone.
Except for the standalone check above, it runs other commands directly with
`public-cli-v1` followed by your original arguments. That first argument is
reserved for the client. Installed ABA validates the command and options.
The client preserves the working directory, standard input, output, error
stream and exit code. It never invokes a shell or requests elevation itself.

The client looks only in ABA's standard system installation directory. On
Windows it reads the machine's Program Files location from the registry.
On macOS and Linux the path must be root-owned and protected against group
and other writes. Keep the installed executable and its parent directories
free of symbolic links.

If ABA is missing, the client exits with code 127. Other launch failures
return 126. If ABA reports an unknown command named `public-cli-v1`, update
ABA to a compatible release. The client does not retry with an older interface.

## License

The client source is licensed under [GPL-3.0](LICENSE). ABA installers are
covered by the [ABA app licence](LICENSE-APP.md).
