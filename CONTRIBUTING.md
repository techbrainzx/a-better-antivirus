# Contributing

Thanks for helping make stealers' lives harder. Bug reports, new bait ideas and fixes are all welcome.

## Reporting

- **Security issues:** privately, see [SECURITY.md](SECURITY.md). Not in public.
- **Bugs:** tell us on [Discord](https://discord.gg/9SBt5BvGjh) or at [hello@abetterantivirus.com](mailto:hello@abetterantivirus.com)
  with `aba --version`, your system, what you expected and what happened. `aba doctor` output helps a lot.
- **False positives:** say which program tripped which bait (`aba alerts show <id>`), and whether it's a
  well-known app. These usually become a built-in rule.
- **New baits:** tell us which stealer families look where. Links to public malware analyses are perfect.

## Contributing code

Before we can accept a contribution, you agree that Vulnix may use it in ABA under any licence.

## Developing

You need Go (see `go.mod`). Every change is vetted and tested for Windows, macOS and Linux:

```
go vet ./...
go test ./...
GOOS=windows go vet ./...
GOOS=darwin go vet ./...
GOOS=linux go vet ./...
go build -o dist/aba ./cmd/aba
```

Tests that touch the real thing (audit rules, the Security log, firewall filters, fanotify, the cgroup freezer,
nftables) skip themselves unless asked for with `ABA_INTEGRATION=1` in an elevated shell. They plant baits and can
cut the network: run them in a virtual machine, not on your own PC.

## Platforms

The code is laid out so that a system's own code doesn't touch the shared logic:

- **The shared code** is every file without a system in its name: the engine, the severity logic, alerts,
  configuration, the CLI, the service's main loop, the install plan. It makes no system calls, and it must
  build and pass its tests everywhere.
- **A backend** is the files named `*_windows.go`, `*_linux.go` or `*_darwin.go`, next to the shared code that
  calls them. Go picks the file by its name, so there is nothing to register. Tests of one system's
  behaviour are named `*_<os>_test.go` the same way.

Work in your system's files; if the shared code needs something new from the system, add it to all three (a
stub that returns `platform.Unsupported(...)` is fine for the ones you can't write). Helpers only one system
needs go in their own package, like `winsec`, `evtlog`, `etw` and `instant` for Windows, `eswatch` for macOS
and `fanwatch` for Linux.
