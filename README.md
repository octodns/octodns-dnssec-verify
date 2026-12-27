## DNSSEC verification for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) add-on that checks the DNSSEC state of your zones in live DNS and explains it in plain words. It also tells you when it's safe to publish a zone's first DS record.

### What it does

For each zone, the `octodns-dnssec-verify` command does the following:

- Finds the zone's nameservers through the parent zone, and asks every one of them directly, at every address.
- Checks the keys and signatures that they serve against the DS records in the parent zone, the way that validating resolvers do.
- Compares the keys with the ones that your DNS provider reports, if the provider supports that.
- Sums up the result as one status, with the reasons and what they mean.
- When the parent zone has no DS record yet, lists the ones to publish and tells you whether the zone is ready for them.

### What it doesn't do

- It never changes anything, neither at your DNS provider nor at your registrar.
- It doesn't tell you what to do about DS records that the parent zone already has, such as when to replace one during a key change. It only tells you what's wrong with them.

### Installation

The command needs a version of octoDNS that has the `octodns.dnssec` module. There's no release with it yet. Until there is, install both from git:

```
pip install \
  "octodns @ git+https://github.com/octodns/octodns.git@f4000541c0b97f4d6dbe5e9e8c45b9398e25c14a" \
  "octodns-dnssec-verify @ git+https://github.com/octodns/octodns-dnssec-verify.git@main"
```

To avoid unplanned upgrades, replace `main` with a specific SHA.

### Usage

Check all zones in the config that have `dnssec.enabled` set to `true`:

```
octodns-dnssec-verify --config-file config/production.yaml
```

Check specific zones, whether or not they have DNSSEC configured:

```
octodns-dnssec-verify --config-file config/production.yaml example.com. example.net.
```

The command has the following options, along with octoDNS's logging options:

| Option | Description |
|---|---|
| `--config-file` | The octoDNS config file. Required. |
| `--method` | How to find the nameservers and DS records, `resolver` or `authoritative`. See [Lookup methods](#lookup-methods). |
| `--timeout` | How many seconds asking a zone's nameservers can take. The default is 60. Whatever isn't done by then is reported as not checked. |
| `--output-format` | `text` or `json`. The default is `text`. |
| `--brief` | Only show each zone's status. |
| `--problems-only` | Only show problems, warnings, and what couldn't be checked, and the zones that have any. |

The computer that you run it on has to be able to send DNS queries to any nameserver, on port 53 over UDP and TCP.

### Enable DNSSEC safely

A DS record that doesn't match what your nameservers serve makes your zone fail for everyone who uses a validating resolver. To avoid that, publish it last:

1. Turn on signing at your DNS provider. The zone keeps working as before, because resolvers don't check signatures without a DS record.
1. Run `octodns-dnssec-verify` for the zone until it shows `First DS: go`. Until then, it lists what's in the way.
1. Publish the DS record that it lists at your registrar.
1. Run the command again until the zone's status is `Secure`. It can take a while for the parent zone to have the record.

The following is the last part of the output for a zone that's ready for step 3:

```text
First DS: go
  You can publish this DS record in the parent zone, usually through your registrar. The zone is ready for it on every nameserver.
  Once it's published, validating resolvers check the zone's signatures and refuse forged answers. From then on the zone has to stay signed, or it stops working for people who use those resolvers.
  * 57954 13 2 f37d63192a9cdcc56a762a71ac2f23dbdb9abec034ab03d4a8e43c1b3458b71e
```

The following is the start of the output for a zone with a DS record that's wrong:

```text
example.net. Broken
  Validating resolvers reject the zone's answers from every nameserver, so the zone doesn't work for people who use those resolvers.

[Problem] The chain of trust from the parent zone to the zone is broken on at least one nameserver.
  Validating resolvers treat the zone as bogus when they ask a nameserver where that's so.
  - Nameservers ns1.example-dns.com. (192.0.2.1) and ns2.example-dns.com. (192.0.2.2): no usable key matches a DS record that resolvers use.

[Problem] No DS record in the parent zone works on any nameserver.
  A DS record has to match a key that the zone's nameservers serve, and that key has to sign the zone's DNSKEY records.
  - The DS record 12345 13 2 abababababababababababababababababababababababababababababababab doesn't match any key that's served. It's for a key with key tag 12345 and algorithm 13 (ECDSA P-256), which may be an old one, or one at another DNS provider. Its key isn't served by nameservers ns1.example-dns.com. (192.0.2.1) and ns2.example-dns.com. (192.0.2.2).
...
```

At the end, the output explains the terms that it uses.

### Statuses

| Status | JSON | Meaning |
|---|---|---|
| Secure | `secure` | Validating resolvers accept the zone from every nameserver. |
| Not protected yet | `pending` | The zone is signed on at least one nameserver, but the parent zone has no DS record for it. Resolvers don't check the signatures. |
| Not protected | `insecure` | The zone isn't signed, or resolvers don't use any of its DS records. It works without DNSSEC's protection. |
| Broken | `broken` | At least some validating resolvers reject the answers from at least one nameserver. |
| Not verified | `unverified` | No failure was found, but something couldn't be checked. The reasons say what. |
| Not delegated | `undelegated` | The parent zone has no NS records for the zone. |
| Not checked | `null` | Something went wrong with checking the zone, such as a name that isn't in the config. |

### Exit statuses

| Exit status | Meaning |
|---|---|
| 0 | No zone is broken, and all of them could be checked. |
| 1 | At least one zone is broken. |
| 2 | No zone is broken, but at least one couldn't be checked, or the arguments or the config are invalid. |

Zones that are `pending`, `insecure`, `undelegated`, or `unverified` don't change the exit status.

### JSON output

`--output-format json` prints one object:

```json
{
  "zones": {
    "example.com.": {
      "error": null,
      "verdict": {
        "status": "pending",
        "reasons": [],
        "title": "Not protected yet",
        ...
      },
      "findings": [
        {
          "check": "parent-ds",
          "status": "info",
          "code": "zone-signed",
          "title": "Note",
          ...
        },
        ...
      ],
      "first_ds": {
        "go": true,
        ...
      }
    },
    ...
  },
  "glossary": {
    ...
  }
}
```

- `error`: Why the zone couldn't be checked, or `null`. If there's an error, `verdict` and `first_ds` are `null` and `findings` is empty.
- `verdict`: The zone's status, with `status`, `reasons`, `title`, `summary`, and `details`.
- `findings`: What each check found, the most severe first, with `check`, `status`, `code`, `title`, `summary`, `meaning`, and `details`. The `status` is `problem`, `warning`, `skipped`, `info`, or `ok`.
- `first_ds`: Whether the zone is ready for its first DS record, with `go`, `summary`, `meaning`, `records`, `details`, and `notes`. It's `null` if the parent zone has a DS record already, or if it isn't known which one to publish.
- `glossary`: The terms that the texts use and what they mean.

In scripts, go by `status`, `reasons`, `check`, `code`, and `go`. The texts can change. With `--brief`, zones only have `error` and `verdict`.

### Lookup methods

- `resolver`: Asks your system's resolver for the zone's delegation, DS records, and nameserver addresses. This is the default. Its answers can be cached, so recent changes at your registrar may not show up yet.
- `authoritative`: Asks the authoritative servers, starting at the root. Use it to see changes right away.

The zone's own nameservers are always asked directly.

### Limits

- **What secure means**: `Secure` is about the zone's DNSKEY and SOA records at the time of the check. The SOA record stands in for the rest of the zone. The status is for up-to-date resolvers, which don't use the algorithms with SHA-1, 5 and 7.
- **Zones on the same nameservers as their parent zone**: When the parent zone's nameservers serve your zone too, they answer for your zone instead of returning the delegation. What the parent zone has for your zone can't be seen, so its status is never `Secure` and a first DS record never gets a go. This is a limit of the check. It's common, and it isn't a sign of a problem. Compare the nameservers at your registrar with the ones in your zone yourself.
- **IPv6 or IPv4 not available**: If your computer can't reach any of the nameservers' IPv6 addresses, or any of their IPv4 addresses, those are left out as long as their nameservers answer at the other kind. The output says so. To check them too, run the command on a computer that can reach them.
- **Several DNS providers that sign the same zone**: Every nameserver is checked with the keys of the others. octoDNS doesn't coordinate keys between providers, so you have to set that up yourself.
- **Many nameservers**: All nameservers that the parent zone lists are asked. Ones that only the zone itself lists are asked up to a total of 32.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
