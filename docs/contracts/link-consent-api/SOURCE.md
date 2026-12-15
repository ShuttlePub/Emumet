# Source of this copy

`README.md` and `examples/E1.json` … `E10.json` are a byte-for-byte copy of the host repository's
contract (`ShuttlePub/host`, `intents/emumet/contracts/link-consent-api/`), last changed in host commit
`308cc17d86e7eaf1832d3075763a600a159efd95` (":memo: Clarify link consent auth and E9 redirect": README only,
the examples are unchanged since `14df61f7baeabae751479b97dec787af7a71775c`). Host `origin/main` was
`308cc17d86e7eaf1832d3075763a600a159efd95` when this copy was synced; first copied at
`da10de505684d1d5df8cf4c57c628d69ded218c9`. The host copy is the source of truth; this copy is what
the U1 tests read (`server/src/route/oauth2/link_consent_tests.rs`).

Check (from a checkout of both repositories):

```sh
diff -r <host>/intents/emumet/contracts/link-consent-api docs/contracts/link-consent-api
```

The only file here that is not in the host directory is this `SOURCE.md`.
