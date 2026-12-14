# Source of this copy

`README.md` and `examples/E1.json` … `E10.json` are a byte-for-byte copy of the host repository's
contract (`ShuttlePub/host`, `intents/emumet/contracts/link-consent-api/`), last changed in host commit
`14df61f7baeabae751479b97dec787af7a71775c` (unchanged up to host `origin/main` `ec7a10f8c528669dc624d4a493fbdc03e2b1bc3b`, checked at the R1 fix; first
copied at `da10de505684d1d5df8cf4c57c628d69ded218c9`). The host copy is the source of truth; this copy is what
the U1 tests read (`server/src/route/oauth2/link_consent_tests.rs`).

Check (from a checkout of both repositories):

```sh
diff -r <host>/intents/emumet/contracts/link-consent-api docs/contracts/link-consent-api
```

The only file here that is not in the host directory is this `SOURCE.md`.
