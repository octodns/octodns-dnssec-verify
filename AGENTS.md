# Developer Agent Guide for octoDNS DNSSEC Verify

This repository contains the DNSSEC verification add-on module for octoDNS. It verifies the DNSSEC state of zones and helps users enable and change DNSSEC safely.

> [!IMPORTANT]
> **Core Workflow and Guidelines**
>
> All agents working on this repository must read and follow the general instructions and workflow guidelines defined in the core octoDNS `AGENTS.md` file.
> - **Local check**: Look for the file at `../octodns/AGENTS.md`.
> - **Remote check**: If the local file is not available, fetch it from GitHub: [octoDNS Core AGENTS.md](https://github.com/octodns/octodns/raw/refs/heads/main/AGENTS.md).
>
> You must align your code structure, style, pull request guidelines, and overall development workflows with the instructions specified there.

## Repository & Module Information

- **Package**: [octodns_dnssec_verify/](octodns_dnssec_verify/). [lookup.py](octodns_dnssec_verify/lookup.py) finds a zone's delegation at its parent and its nameservers' addresses. It and zones.py are the only modules that use octoDNS core's private API, each use is marked with `core private:`. [observe.py](octodns_dnssec_verify/observe.py) asks the delegation's nameservers, and those only in the zone's own NS records, for the zone's records, within a time budget, and returns what was seen as frozen dataclasses. [validate.py](octodns_dnssec_verify/validate.py) works out from those and the parent's DS records how validating resolvers see the zone, it makes no queries, limits how many signatures it checks and has no text for users. [checks.py](octodns_dnssec_verify/checks.py) checks what was observed and how validators see it, each check returns a finding with a status, a code and what it's based on, also without text for users. [verdict.py](octodns_dnssec_verify/verdict.py) sums that up as one status with reasons, tells whether a zone's first DS record can be published, and has `evaluate`, which runs everything on what was observed. It also has no text for users. [provider.py](octodns_dnssec_verify/provider.py) takes what octoDNS core's `Manager.dnssec_details` returns for a zone and works out which DS records would be its first, and checks that the nameservers serve the keys the provider reports. That check is never a problem, only what validators see can break a zone. All providers of a zone have to be ready for a first DS record, one that isn't or that nothing is known of means no go. [zones.py](octodns_dnssec_verify/zones.py) lists the zones in the config that have DNSSEC enabled. [explain.py](octodns_dnssec_verify/explain.py) puts all of that in words for people who aren't DNSSEC experts, as dataclasses of strings, and escapes what came from the DNS. All of the words are in [texts.py](octodns_dnssec_verify/texts.py), also the ones that explain.py joins others with. No other module has any for users but for why a query or lookup failed, which texts quote as an error, and the command's help and usage errors. [render.py](octodns_dnssec_verify/render.py) turns that into the command's text or JSON output, the JSON's keys and codes are for scripts and documented in the README, don't change them. [cmds/verify.py](octodns_dnssec_verify/cmds/verify.py) is the `octodns-dnssec-verify` command. Everything that it prints or logs is escaped, whichever way it gets out. Whatever goes wrong with a zone is that zone's result and doesn't stop the others. What a text says about nameservers or resolvers can't be more than what's known where it's used. For what's said of every nameserver there's `<<every checked>>` and the like, explain.py fills in which ones that is. A secure verdict says that every validator validates the zone on every nameserver that was found, whatever its reasons are. Validators are taken not to use the RSASHA1 algorithms, 5 and 7. When the host has no route to any of the zone's IPv6 addresses, or IPv4 ones, those are left out of that if their nameservers have others that answered. The verdict, whatever its status is, then has `family-unreachable` as a reason that never changes its status. When the parent's servers serve the zone too, which nameservers the parent has for it can't be seen. Such a zone is never secure, and a first DS record is never ready for it. What isn't known makes it unverified, and always keeps a first DS record from being ready.
- **Non-provider nature**: This module is not a DNS provider. It doesn't manage zones, plan changes, or apply records.

## Development & Testing

- **Setup**: Run `./script/bootstrap` to create a virtual environment, install the pinned requirements, and install the pre-commit hook.
- **Tests**: Run `./script/test`. Test files live in [tests/](tests/) and are named after the source file they cover. [tests/oracle.py](tests/oracle.py) is an independent model of validating resolvers that the verdicts are compared with, don't use the package's code in it. [tests/explanations/](tests/explanations/) has the full text for some zones, change those files along with the words. A status, code or reason without a text fails the tests. What's said about DS records that the parent has describes what's wrong and never says to add, remove or replace one.
- **Explanations**: The files in [tests/explanations/](tests/explanations/) have what some zones' explanations look like as text, and the ones in [tests/output/](tests/output/) what the command prints. After changing texts, run `UPDATE_GOLDEN=1 ./script/test` to write them again, and read what changed.
- **Coverage**: Run `./script/coverage`. It requires 100% line and branch coverage and doesn't allow `# pragma: no cover`.
- **Lint and format**: Run `./script/lint` and `./script/format`.
- **Requirements**: After changing dependencies in `pyproject.toml`, run `./script/update-requirements` to regenerate `requirements.txt`.

## Key Constraints & Behaviors

- **Python version**: Targets Python `>=3.10`.
- **Network**: Tests run with sockets disabled (`pytest-socket`). Mock all DNS queries.
- **Formatting**: `black` (version `>=26.0.0,<27.0.0`) and `isort` enforce formatting.
