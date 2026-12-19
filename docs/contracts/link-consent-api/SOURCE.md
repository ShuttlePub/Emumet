# Source of this copy

`README.md` and `examples/E1.json` … `E11.json` are a byte-for-byte copy of the host repository's
contract (`ShuttlePub/host`, `intents/emumet/contracts/link-consent-api/`), last changed in host commit
`b925b27dc36cbe0397e7cbd7df9780d7fdc6b449` ("contracts: link-consent-api switch-account flow (D121), E11":
README and `examples/E11.json`; `examples/E3.json` last changed in
`f0709ed8564101e08d538d8fcf896bc3e2828a2f`, "Add include_private to skip consent example"). Host
`origin/main` was `c637bf0fea11a9a6a9378501d646667f77b3bd54` when this copy was synced; first copied at
`da10de505684d1d5df8cf4c57c628d69ded218c9`. The host copy is the source of truth; this copy is what
the U1 and U7A tests read (`server/src/route/oauth2/link_consent_tests.rs`).

Check (from a checkout of both repositories):

```sh
diff -r <host>/intents/emumet/contracts/link-consent-api docs/contracts/link-consent-api
```

The only file here that is not in the host directory is this `SOURCE.md`.
