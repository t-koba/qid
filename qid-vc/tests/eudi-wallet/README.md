# qid EUDI-wallet interop harness (test-only)

Test-only EUDI wallet harness for exercising qid-vc's bounded OID4VP flow
with separately maintained EUDI JVM libraries. This describes the harness, not
proof of interoperability: only a passing exact-head CI test is evidence. The
harness is never a qid runtime dependency and ships no credentials, keys, or
claims.

## Pinned wallet release

- `eu.europa.ec.eudi:eudi-lib-jvm-openid4vp-kt:1.0.0` (Apache-2.0)
- `eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt:1.0.0` (Apache-2.0)
- Sources: `https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-openid4vp-kt`
  (tag `v1.0.0`) and
  `https://github.com/eu-digital-identity-wallet/eudi-lib-jvm-sdjwt-kt`
  (tag `v1.0.0`).
- License: Apache License 2.0 for both libraries; this harness only links
  them as a test peer.

The Kotlin entry point (`src/main/kotlin/qid/eudiwallet/Main.kt`) uses only
the v1.0.0 APIs named in those sources:

- `OpenId4Vp.overRedirects(config, httpClient).resolveRequestUri(deepLink)`
  returning `Resolution`, handled as `Resolution.Invalid` /
  `Resolution.Success.requestObject`, followed by
  `dispatch(request, consensus, null)` with the accepted `direct_post`
  outcome asserted (no response-encryption parameters are requested);
- `OpenId4VPConfig` with `vpFormatsSupported` (dc+sd-jwt ES256) and
  `supportedClientIdPrefixes` containing
  `SupportedClientIdPrefix.X509SanDns { chain -> ... }`, where the callback
  receives untrusted x5c, validates the leaf/intermediate path with PKIX,
  and pins the exact ephemeral test root DER;
- Resolved request shape from upstream `Example.kt`:
  `request.query.credentials.value`, `credential.format.value`,
  `credential.id`, `request.client.id.clientId`, and `request.nonce`;
- DCQL paths as `eu.europa.ec.eudi.openid4vp.dcql.ClaimPath`, mapped to the
  EUDI SD-JWT `eu.europa.ec.eudi.sdjwt.vc.ClaimPath` set with exactly the
  `email` path required;
- SD-JWT holder presentation parsed with
  `DefaultSdJwtOps.unverifiedIssuanceFrom(...)`, then selectively disclosed
  and serialized in `DefaultSdJwtOps` scope with `issued.present(claimPaths)`
  and `presentation.serializeWithKeyBinding(kbJwt)`; the holder-binding JWT
  is built by the v1.0.0 Nimbus adapter
  `NimbusSdJwtOps.kbJwtIssuer(ECDSASigner(holderKey), JWSAlgorithm.ES256,
  holderKey.toPublicJWK()) { issueTime(...); audience(...);
  claim(RFC9901.CLAIM_NONCE, nonce) }`;
- `Consensus.PositiveConsensus` taking one `VerifiablePresentations` value
  mapping `QueryId` to presentations
  (`VerifiablePresentation.Generic(...)`).

The EUDI OpenID4VP library resolves and validates the signed `request_uri`
Request Object, `x509_san_dns`/JAR, and DCQL, and dispatches its own
`direct_post`. This harness never hand-parses the JAR and never manually
builds the authorization response. It parses the DCQL query from the EUDI
resolved request, requires exactly one `dc+sd-jwt` credential with only the
`email` claim path, selectively discloses with the EUDI SD-JWT
implementation, key-binds to the EUDI-resolved audience/nonce, dispatches,
and asserts the accepted outcome.

## Transport mapping (test-only)

The harness uses a Ktor `HttpSend` adapter that rewrites only the two known
HTTPS URLs to the Rust test's loopback listener:

- the exact HTTPS qid `request_uri` to `http://127.0.0.1:<port>` preserving
  path and query;
- the exact HTTPS verifier `response_uri` (`/direct_post`) to
  `http://127.0.0.1:<port>/vc/v1/verifier/response`.

Signed HTTPS URLs and `x509_san_dns` host/SAN checks are preserved; any other
host or path is rejected. No trust-all TLS manager is installed: loopback is
plain HTTP and the JAR is validated through its `x5c` chain (PKIX to the
pinned root), not transport TLS.

## Input

The Rust test (`tests/oid4vp_eudi_interop.rs`) writes one temporary JSON
file with only ephemeral test data and passes its path as the single process
argument. Fields: `deepLink`, `credential` (real qid-issued `dc+sd-jwt`),
`holderPrivateJwk` (ephemeral P-256 private JWK with `d`), `trustedRootDer`
(base64 STANDARD DER of the ephemeral test root), `requestUri`,
`responseUri`, and `loopbackBase` (`http://127.0.0.1:<port>`). The harness
never logs keys, credentials, or claims. Rust reports only fixed harness
messages or JVM launch/linkage categories, never raw process output.

## Build

Linux CI installs Gradle `9.8.0` and verifies its distribution against the
pinned SHA-256 in `.github/workflows/test.yml`. Exact dependency versions in
`build.gradle.kts` align with the v1.0.0 source catalogs (Kotlin `2.4.20`,
Ktor `3.6.0`, kotlinx-serialization `1.11.0`, coroutines `1.11.0`, Nimbus
JOSE+JWT `10.9.1`, Nimbus OAuth2 SDK `11.37`); dynamic and changing module
versions are rejected. With Gradle `9.8.0`, build the thin test jar using
`gradle -p qid-vc/tests/eudi-wallet walletJar --no-daemon`. Keep
`build/libs/eudi-wallet.jar` together with its sibling `runtime/` directory:
`java -jar` uses the manifest class path to load the original dependency
jars, preserving service descriptors and signatures.

Linux CI runs the
ignored Rust test explicitly; see
`.github/workflows/test.yml` (`oid4vp-eudi-wallet` job) and
`scripts/check-rust-test-selection.sh`. Java/Gradle are absent from some
dev hosts, so Kotlin compilation is established by that CI job, not claimed
locally.
