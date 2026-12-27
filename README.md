## DNSSEC verification for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) add-on that checks the DNSSEC state of your zones in live DNS and explains it in plain words. It also tells you when it's safe to publish a zone's first DS record.

### Terms

DNSSEC lets DNS resolvers check that a zone's answers are genuine.

- **Validating resolver**: A DNS resolver that does these checks. It returns an error for a zone that fails them.
- **Parent zone**: The zone one level up. For example, the parent zone of `example.com.` is `com.`
- **DS record**: A record in the parent zone that says that your zone is signed and which of its keys to trust. You usually publish it through your registrar.

The command's text output explains the other terms that it uses.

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

```shell
pip install \
  "octodns @ git+https://github.com/octodns/octodns.git@f4000541c0b97f4d6dbe5e9e8c45b9398e25c14a" \
  "octodns-dnssec-verify @ git+https://github.com/octodns/octodns-dnssec-verify.git@main"
```

To avoid unplanned upgrades, replace `main` with a specific SHA.

### Usage

Check all zones in the config that have `dnssec.enabled` set to `true`:

```shell
octodns-dnssec-verify --config-file config/production.yaml
```

Check specific zones, whether or not they have DNSSEC configured:

```shell
octodns-dnssec-verify --config-file config/production.yaml example.com. example.net.
```

The command has the following options, along with octoDNS's logging options:

| Option | Description |
|---|---|
| `--config-file` | The octoDNS config file. Required. |
| `--method` | How to find the nameservers and DS records, `resolver` or `authoritative`. See [Lookup methods](#lookup-methods). |
| `--timeout` | How many seconds asking a zone's nameservers can take. The default is 60. Whatever isn't done by then is reported as not checked. |
| `--output-format` | `text` or `json`. The default is `text`. You can't use `json` with `--log-stream-stdout`, because log lines would end up in the JSON. A file for `--logging-config` that logs to stdout has the same problem. |
| `--brief` | Only show each zone's status. |
| `--problems-only` | Only show zones that have problems, warnings, or something that couldn't be checked, and only those findings. |

The computer that you run it on has to be able to send DNS queries to any nameserver, on port 53 over UDP and TCP.

### Enable DNSSEC safely

If the only DS record that resolvers can use for your zone doesn't match what your nameservers serve, the zone fails for everyone who uses a validating resolver. To avoid that, publish the DS record last.

These steps are for a zone whose parent zone has no DS record yet:

1. Turn on signing at your DNS provider. The zone keeps working as before, because resolvers don't check signatures without a DS record.
1. Run `octodns-dnssec-verify` for the zone until it shows `First DS: go`. Until then, it lists what's in the way. This needs a DNS provider that reports the zone's keys to octoDNS. If octoDNS gets no keys from the provider and knows of nothing at the provider that's in the way, the output has no `First DS` section. The status is then `Not protected yet` if the nameservers serve the zone signed, `Not protected` if they still serve it unsigned, and `Not verified` if none of them gave usable answers or the zone's delegation couldn't be looked up. A zone without a delegation is `Not delegated`. If octoDNS knows of something, such as that the provider is still changing how it signs the zone, the output has `First DS: no go` with the reason. Some zones never get a go, such as ones on the same nameservers as their parent zone and ones that several DNS providers sign. See [Limits](#limits).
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
  Validating resolvers treat the zone as bogus when they ask one of the nameservers listed here.
  - Nameservers ns1.example-dns.com. (192.0.2.1) and ns2.example-dns.com. (192.0.2.2): no usable key matches a DS record that resolvers use.

[Problem] No DS record in the parent zone works on any nameserver.
  A DS record has to match a key that the zone's nameservers serve, and that key has to sign the zone's DNSKEY records.
  - The DS record 12345 13 2 abababababababababababababababababababababababababababababababab doesn't work on any nameserver. It's for a key with key tag 12345 and algorithm 13 (ECDSA P-256), which may be an old one, or one at another DNS provider. Its key isn't served by nameservers ns1.example-dns.com. (192.0.2.1) and ns2.example-dns.com. (192.0.2.2).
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
| Not verified | `unverified` | No nameserver fails on its own, but something couldn't be checked, or resolvers may fail when they combine answers from different nameservers. The reasons say what. |
| Not delegated | `undelegated` | The parent zone has no NS records for the zone. |
| Not checked | `null` | Something went wrong with checking the zone, such as a name that isn't in the config. |

### Exit statuses

| Exit status | Meaning |
|---|---|
| 0 | No zone is broken, and none failed to be checked. |
| 1 | At least one zone is broken. |
| 2 | No zone was found to be broken, but at least one couldn't be checked, the arguments or the config are invalid, or the output couldn't be written. |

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
- `first_ds`: Whether the zone is ready for its first DS record, with `go`, `reasons`, `summary`, `meaning`, `records`, `details`, and `notes`. It's `null` if the parent zone has a DS record already. It's also `null` if octoDNS gets no DS record from your DNS provider and knows of nothing at the provider that's in the way of one. If it does know of something, such as that the provider isn't signing the zone, `go` is `false` and `details` says what, even without any keys.
- `glossary`: The terms that the texts use and what they mean.

Zones are listed by their IDNA-encoded names. A name that isn't in the config is listed the way you gave it. If a source lists something that isn't text, its key has the type too, such as `None (NoneType)`, and a number if there's already a key like that. All names and texts are escaped so that they're safe to print: a control character becomes a backslash and its decimal code, such as `\027`, and a backslash in a zone name or an error is doubled.

In scripts, go by `status`, `reasons`, `check`, `code`, and `go`. The texts can change. With `--brief`, zones only have `error` and `verdict`.

`reasons` has any of the following: `algorithm-not-signed`, `check-limit`, `delegation-unknown`, `dnskey-signature`, `ds-digest-type`, `ds-unknown`, `ds-without-delegation`, `fails-on-all`, `fails-on-some`, `family-unreachable`, `incomplete`, `keys-not-shared`, `nameservers-signed`, `no-ds`, `no-matching-key`, `no-usable-ds`, `not-answered`, `shared-delegation`, `signature-algorithm`, `signature-unverifiable`, `signature-validity`, `soa-signature`, `strongest-fails`, `unusable-ds`.

`check` and `code` have the following values:

| `check` | What it's about | `code` |
|---|---|---|
| `parent-ds` | The DS records that the parent zone has. | `found`, `lookup-failed`, `none`, `zone-signed` |
| `parent-ds-digest` | The digest types of the DS records. | `suitable`, `unsuitable` |
| `parent-ds-keys` | Whether each DS record leads to a key that signs the zone's DNSKEY records. | `all-work`, `cant-tell`, `no-sep`, `none-usable`, `none-work`, `some-dont-work`, `some-undecided` |
| `delegation` | Whether the parent zone and the zone itself list the same nameservers. | `ds-without-delegation`, `lookup-failed`, `matches`, `mismatch`, `no-apex-ns`, `not-delegated`, `shared` |
| `nameservers-answer` | Whether the nameservers answer, at every address. | `addresses-unchecked`, `all-answered`, `family-unreachable`, `none-answered`, `not-delegated`, `some-failed`, `some-unchecked` |
| `nameservers-signed` | Whether each nameserver serves the zone signed. | `all-signed`, `none-signed`, `not-delegated`, `some-signed` |
| `chain` | Whether resolvers can get from the DS records to the zone's records. | `cant-tell`, `fails`, `fails-strongest`, `none-usable`, `not-delegated`, `validates` |
| `dnskey-signature` | The signature over the DNSKEY records. | `cant-tell`, `invalid`, `valid` |
| `soa-signature` | The signature over the SOA record. | `cant-tell`, `invalid`, `valid` |
| `signature-algorithm` | Whether resolvers use the algorithms that the records are signed with. | `forbidden-algorithm`, `unsupported-algorithm` |
| `signature-validity` | When the signatures expire. | `cant-tell`, `current`, `expires-soon`, `leftover`, `not-current`, `some-current` |
| `dnskey-provider` | Whether the nameservers serve the keys that your DNS provider reports. | `cant-compare`, `cant-tell`, `different`, `keys-not-reported`, `same` |
| `dnskey-consistent` | Whether all nameservers serve the same keys. | `different`, `same` |
| `dnskey-unusable` | Keys that are malformed. | `unusable-keys` |

The `reasons` of `first_ds` are empty when `go` is `true`. Otherwise, they're any of the following. When there's no DS record to check, they include what's in the way of the one that's closest to working:

| `reasons` | What's in the way |
|---|---|
| `algorithm-not-signed` | A nameserver's SOA record has no good signature with the DS record's algorithm, or that signature can't be verified with the keys that another nameserver serves. |
| `check-limit` | A nameserver serves too many keys or signatures to check them all. |
| `delegation-unknown` | The delegation couldn't be looked up. |
| `dnskey-signature` | The key that the DS record is for isn't known to have a good signature over every nameserver's DNSKEY records. |
| `ds-unknown` | It isn't known whether the parent zone already has a DS record. |
| `expires-soon` | A signature that the DS record depends on expires soon. |
| `forbidden-algorithm` | The key's algorithm uses SHA-1. |
| `in-progress` | Your DNS provider is still changing how it signs the zone. |
| `incomplete` | Not every nameserver was fully checked. |
| `keys-not-in-use` | Your DNS provider reports no key that's in use for signing everywhere. |
| `keys-not-shared` | A nameserver's signatures can't be checked with the keys that another one serves. |
| `keys-without-ds` | Your DNS provider reports no key that octoDNS has a DS record for. |
| `no-matching-key` | On a nameserver, no usable key matches the DS record, or the matching key doesn't sign the DNSKEY records. |
| `not-answered` | A nameserver didn't give enough answers. |
| `not-delegated` | The parent zone has no NS records for the zone. |
| `not-ready` | Your DNS provider isn't ready for another reason. |
| `not-signing` | Your DNS provider doesn't sign the zone. |
| `provider-lookup-failed` | The zone's DNSSEC state couldn't be looked up at your DNS provider. |
| `several-signers` | More than one DNS provider can sign the zone. |
| `sha1-digest` | The DS record has a SHA-1 digest. |
| `shared-delegation` | Nameservers of the parent zone serve the zone too, so the delegation can't be seen. |
| `signature-algorithm` | Some records are only signed with an algorithm that up-to-date resolvers don't use. |
| `signature-unverifiable` | A signature can't be checked on this computer. |
| `signature-validity` | Not every signature that a DS record would depend on is known to be valid now and for a while. |
| `signing-unknown` | Your DNS provider doesn't tell whether it signs the zone. |
| `soa-signature` | The zone's SOA record isn't known to be signed correctly on every nameserver. |
| `unknown-digest-type` | The DS record's digest type can't be checked on this computer. |
| `unsigned` | A nameserver doesn't serve the zone signed. |
| `unsupported-algorithm` | Resolvers aren't expected to support the key's algorithm. |
| `withdrawing` | Your DNS provider has asked the parent zone to withdraw the zone's DS records. |

### Lookup methods

- `resolver`: Your system's resolver finds the parent zone's nameservers. The command then asks the ones that the resolver found directly for the delegation. The DS records and the nameservers' addresses come from the resolver, which can have them cached. A DS record that you just published or removed may not show up yet. This is the default.
- `authoritative`: Finds all of these by asking authoritative servers, starting at the root. Use it to see changes right away.

The zone's own nameservers are always asked directly.

### Limits

- **What secure means**: `Secure` is about the zone's DNSKEY and SOA records at the time of the check. The SOA record stands in for the rest of the zone. The status is for up-to-date resolvers, which don't use algorithms 5 and 7, because those use SHA-1.
- **Zones on the same nameservers as their parent zone**: When the parent zone's nameservers serve your zone too, they answer for your zone instead of returning the delegation. Which nameservers the parent zone has for your zone can't be seen, so your zone's status is never `Secure` and a first DS record never gets a go. This is a limit of the check. It's common, and it isn't a sign of a problem. Compare the nameservers at your registrar with the ones in your zone yourself.
- **IPv6 or IPv4 not available**: If your computer has no route to any of the nameservers' IPv6 addresses, those of nameservers that answered every query at an IPv4 address are left out of the result. The same goes for IPv4. The output says so, except with `--brief`. To check those addresses too, run the command on a computer that can reach them. An address that has a route but doesn't answer in time isn't left out, and can leave the zone `Not verified`.
- **Several DNS providers that can sign the same zone**: A first DS record never gets a go when octoDNS manages the zone's signing at more than one DNS provider, because octoDNS doesn't coordinate keys between them. Its own `octodns-dnssec` command has no DS record to publish for such a zone either. If only one of them signs the zone, name that one in the zone's `dnssec.targets`. The zone's nameservers and keys are checked all the same.
- **Nameservers that serve different keys**: For a go, each DS record has to work on every nameserver, and resolvers have to be able to check each nameserver's signatures with the keys from any of the others. An extra key that only one nameserver serves and that signs nothing isn't in the way, although the `dnskey-consistent` check says `different`. Nameservers that each sign with their own keys, without serving the others', never get a go.
- **Many nameservers**: All nameservers that the parent zone lists are asked. Ones that only the zone itself lists are asked up to a total of 32.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
