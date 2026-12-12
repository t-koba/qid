package qid.eudiwallet

// Test-only EUDI OID4VP wallet harness (never a qid runtime dependency).
// Pinned Apache-2.0 v1.0.0 releases:
//   eu.europa.ec.eudi:eudi-lib-jvm-openid4vp-kt
//   eu.europa.ec.eudi:eudi-lib-jvm-sdjwt-kt
// The OpenID4VP library resolves/validates the signed request_uri JAR,
// x509_san_dns and DCQL, and dispatches its own direct_post. This file never
// hand-parses the JAR or manually builds the authorization response.

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.ECKey
import eu.europa.ec.eudi.openid4vp.Consensus
import eu.europa.ec.eudi.openid4vp.DispatchOutcome
import eu.europa.ec.eudi.openid4vp.OpenId4VPConfig
import eu.europa.ec.eudi.openid4vp.OpenId4Vp
import eu.europa.ec.eudi.openid4vp.Resolution
import eu.europa.ec.eudi.openid4vp.ResponseMode
import eu.europa.ec.eudi.openid4vp.SupportedClientIdPrefix
import eu.europa.ec.eudi.openid4vp.VerifiablePresentation
import eu.europa.ec.eudi.openid4vp.VerifiablePresentations
import eu.europa.ec.eudi.openid4vp.VpFormatsSupported
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPath as DcqlClaimPath
import eu.europa.ec.eudi.openid4vp.dcql.ClaimPathElement as DcqlClaimPathElement
import eu.europa.ec.eudi.openid4vp.dcql.metaSdJwtVc
import eu.europa.ec.eudi.sdjwt.DefaultSdJwtOps
import eu.europa.ec.eudi.sdjwt.NimbusSdJwtOps
import eu.europa.ec.eudi.sdjwt.RFC9901
import eu.europa.ec.eudi.sdjwt.vc.ClaimPath as SdJwtClaimPath
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.HttpSend
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.plugin
import io.ktor.client.request.url
import io.ktor.http.HttpMethod
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.encodedPath
import io.ktor.serialization.kotlinx.json.json
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Date

private const val EXPECTED_VCT = "https://id.example.com/vc/v1/types/qid_identity/v1"

private class ReportedFailure : IllegalStateException()

private fun fail(message: String): Nothing {
    // Sanitized: never echo keys, credentials, claims, or URLs with secrets.
    System.err.println("eudi-wallet: $message")
    throw ReportedFailure()
}

private data class WalletInput(
    val deepLink: String,
    val credential: String,
    val holderPrivateJwkJson: String,
    val trustedRootDerBase64: String,
    val requestUri: String,
    val responseUri: String,
    val loopbackBase: String,
)

private fun readInput(path: String): WalletInput {
    val root = Json.parseToJsonElement(File(path).readText()).jsonObject
    fun str(name: String): String =
        root[name]?.jsonPrimitive?.content ?: fail("input is malformed")
    val holderJwk = root["holderPrivateJwk"] ?: fail("input is malformed")
    return WalletInput(
        deepLink = str("deepLink"),
        credential = str("credential"),
        holderPrivateJwkJson = holderJwk.toString(),
        trustedRootDerBase64 = str("trustedRootDer"),
        requestUri = str("requestUri"),
        responseUri = str("responseUri"),
        loopbackBase = str("loopbackBase"),
    )
}

private fun parsePinnedRoot(derBase64: String): X509Certificate {
    val der = try {
        Base64.getDecoder().decode(derBase64)
    } catch (_: IllegalArgumentException) {
        fail("pinned root is malformed")
    }
    return try {
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
    } catch (_: Exception) {
        fail("pinned root is malformed")
    }
}

// The EUDI x509_san_dns trust callback receives untrusted x5c. Validate its
// leaf/intermediate path with PKIX and pin the exact ephemeral test root DER.
private fun chainPinsRoot(chain: List<X509Certificate>, pinned: X509Certificate): Boolean {
    if (chain.size < 2) return false
    return try {
        if (!chain.last().encoded.contentEquals(pinned.encoded)) return false
        val certPath = CertificateFactory.getInstance("X.509").generateCertPath(chain.dropLast(1))
        val params = PKIXParameters(setOf(TrustAnchor(pinned, null))).apply {
            isRevocationEnabled = false
        }
        CertPathValidator.getInstance("PKIX").validate(certPath, params)
        true
    } catch (_: Exception) {
        false
    }
}

/**
 * Test-only transport adapter. Only the exact signed qid request URI and
 * verifier response URI are rewritten to the Rust loopback listener. This
 * preserves the signed HTTPS URLs and x509 host/SAN validation while avoiding
 * external network/TLS; unexpected methods, hosts, and paths fail closed.
 */
private fun loopbackClient(
    requestUri: String,
    responseUri: String,
    loopbackBase: String,
): HttpClient {
    val requestUrl = Url(requestUri)
    val responseUrl = Url(responseUri)
    val loopback = Url(loopbackBase)
    if (requestUrl.protocol != URLProtocol.HTTPS ||
        requestUrl.host != "id.example.com" ||
        !requestUrl.encodedPath.startsWith("/vc/v1/verifier/request/") ||
        responseUrl.protocol != URLProtocol.HTTPS ||
        responseUrl.host != "verifier.example.com" ||
        responseUrl.encodedPath != "/direct_post" ||
        loopback.protocol != URLProtocol.HTTP ||
        loopback.host != "127.0.0.1" ||
        loopback.port <= 0 ||
        loopback.encodedPath !in setOf("", "/")
    ) {
        fail("loopback mapping is malformed")
    }

    val requestReference = requestUrl.toString()
    val responseReference = responseUrl.toString()
    val client = HttpClient(CIO) {
        followRedirects = false
        install(ContentNegotiation) {
            json(Json { ignoreUnknownKeys = true })
        }
    }
    client.plugin(HttpSend).intercept { request ->
        when (request.url.toString()) {
            requestReference -> {
                if (request.method != HttpMethod.Get) fail("wallet refuses unexpected request method")
                request.url {
                    protocol = loopback.protocol
                    host = loopback.host
                    port = loopback.port
                }
            }
            responseReference -> {
                if (request.method != HttpMethod.Post) fail("wallet refuses unexpected response method")
                request.url {
                    protocol = loopback.protocol
                    host = loopback.host
                    port = loopback.port
                    encodedPath = "/vc/v1/verifier/response"
                    parameters.clear()
                }
            }
            else -> fail("wallet refuses unexpected host or path")
        }
        execute(request)
    }
    return client
}

private fun walletConfig(pinnedRoot: X509Certificate) =
    OpenId4VPConfig(
        vpFormatsSupported = VpFormatsSupported(
            sdJwtVc = VpFormatsSupported.SdJwtVc.HAIP,
        ),
        supportedClientIdPrefixes = listOf(
            SupportedClientIdPrefix.X509SanDns { chain: List<X509Certificate> ->
                chainPinsRoot(chain, pinnedRoot)
            },
        ),
    )

private suspend fun runWallet(input: WalletInput, config: OpenId4VPConfig, httpClient: HttpClient) {
    val wallet = OpenId4Vp.overRedirects(config, httpClient)
    val resolution = try {
        wallet.resolveRequestUri(input.deepLink)
    } catch (_: Exception) {
        fail("request resolution failed")
    }
    val request = when (resolution) {
        is Resolution.Invalid -> fail("request is invalid")
        is Resolution.Success -> resolution.requestObject
    }
    if (request.responseMode !is ResponseMode.DirectPost) fail("response mode is unexpected")

    // DCQL comes from the EUDI-resolved request, not hand-parsed JAR bytes.
    // Require one qid SD-JWT VC query for email and the expected VCT.
    val credentialQuery = request.query.credentials.value.singleOrNull()
        ?: fail("dcql query is unexpected")
    if (credentialQuery.id.value != "qid_identity" || credentialQuery.format.value != "dc+sd-jwt") {
        fail("dcql query is unexpected")
    }
    if (credentialQuery.requireCryptographicHolderBindingOrDefault.not()) {
        fail("dcql holder binding is not required")
    }
    if (credentialQuery.metaSdJwtVc?.vctValues != listOf(EXPECTED_VCT)) {
        fail("dcql vct is unexpected")
    }
    val claimQueries = credentialQuery.claims ?: fail("dcql claims are missing")
    if (claimQueries.size != 1) fail("dcql query is unexpected")
    val dcqlPath: DcqlClaimPath = claimQueries.single().path
    val claimElement = dcqlPath.value.singleOrNull() as? DcqlClaimPathElement.Claim
        ?: fail("dcql query is unexpected")
    if (claimElement.name != "email") fail("dcql query is unexpected")
    val claimPaths = setOf(SdJwtClaimPath.claim(claimElement.name))
    val audience = request.client.id.clientId
    val nonce = request.nonce
    if (audience.isEmpty() || nonce.isEmpty()) fail("request is malformed")

    // Use EUDI SD-JWT parsing, selective presentation, and key binding for the
    // real qid-issued credential. No claim values are logged.
    val holderKey = try {
        ECKey.parse(input.holderPrivateJwkJson)
    } catch (_: Exception) {
        fail("holder key is malformed")
    }
    val issued = try {
        with(DefaultSdJwtOps) { unverifiedIssuanceFrom(input.credential).getOrThrow() }
    } catch (_: Exception) {
        fail("credential is malformed")
    }
    val presentation = with(DefaultSdJwtOps) {
        issued.present(claimPaths)
    } ?: fail("credential cannot satisfy dcql query")
    val keyBindingJwt = with(NimbusSdJwtOps) {
        kbJwtIssuer(ECDSASigner(holderKey), JWSAlgorithm.ES256, holderKey.toPublicJWK()) {
            issueTime(Date.from(Instant.now()))
            audience(audience)
            claim(RFC9901.CLAIM_NONCE, nonce)
        }
    }
    val serializedPresentation = try {
        with(DefaultSdJwtOps) {
            presentation.serializeWithKeyBinding(keyBindingJwt).getOrThrow()
        }
    } catch (_: Exception) {
        fail("presentation binding failed")
    }

    val consensus = Consensus.PositiveConsensus(
        VerifiablePresentations(
            mapOf(credentialQuery.id to listOf(VerifiablePresentation.Generic(serializedPresentation))),
        ),
    )
    val outcome = try {
        wallet.dispatch(request, consensus, null)
    } catch (_: Exception) {
        fail("direct_post dispatch failed")
    }
    when (outcome) {
        is DispatchOutcome.VerifierResponse.Accepted -> Unit
        is DispatchOutcome.VerifierResponse.Rejected -> fail("direct_post was rejected")
        is DispatchOutcome.RedirectURI -> fail("direct_post did not return a posted outcome")
    }
}

private fun startup(args: Array<String>): WalletInput {
    if (args.size != 1) fail("usage: eudi-wallet <input-json>")
    val input = try {
        readInput(args[0])
    } catch (_: Exception) {
        fail("input is malformed")
    }
    if (!input.deepLink.startsWith("openid4vp://") ||
        !input.credential.contains("~") ||
        !input.loopbackBase.startsWith("http://127.0.0.1:")
    ) {
        fail("input is malformed")
    }

    return input
}

fun main(args: Array<String>) {
    var failure = "startup failed"
    try {
        val input = startup(args)
        val pinnedRoot = parsePinnedRoot(input.trustedRootDerBase64)
        failure = "client initialization failed"
        val httpClient = loopbackClient(input.requestUri, input.responseUri, input.loopbackBase)
        try {
            failure = "configuration failed"
            val config = walletConfig(pinnedRoot)
            failure = "wallet execution failed"
            runBlocking { runWallet(input, config, httpClient) }
        } finally {
            httpClient.close()
        }
        println("eudi-wallet: dispatch accepted")
        return
    } catch (_: ReportedFailure) {
        // fail() already reported the specific reason.
    } catch (_: LinkageError) {
        System.err.println("eudi-wallet: JVM linkage failed")
    } catch (_: Throwable) {
        System.err.println("eudi-wallet: $failure")
    }
    kotlin.system.exitProcess(1)
}
