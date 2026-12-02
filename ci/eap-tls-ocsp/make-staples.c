// Generate signed, matching fresh and expired OCSP fixtures with OpenSSL.
#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static int write_response(X509 *ca, EVP_PKEY *signer, X509 *leaf,
                          time_t produced, const char *path)
{
    OCSP_CERTID *id = OCSP_cert_to_id(EVP_sha1(), leaf, ca);
    OCSP_BASICRESP *basic = OCSP_BASICRESP_new();
    ASN1_TIME *this_update = ASN1_TIME_adj(NULL, produced, 0, -60);
    ASN1_TIME *next_update = ASN1_TIME_adj(NULL, produced, 0, 1800);
    OCSP_RESPONSE *response = NULL;
    BIO *out = NULL;
    int ok = 0;

    if (id && basic && this_update && next_update &&
        OCSP_basic_add1_status(basic, id, V_OCSP_CERTSTATUS_GOOD, 0,
                               NULL, this_update, next_update) &&
        // Set the owned ASN.1 field before signing, so the expired response
        // has consistent historical times. OCSP_NOTIME preserves the field.
        ASN1_GENERALIZEDTIME_set(
            (ASN1_GENERALIZEDTIME *)OCSP_resp_get0_produced_at(basic), produced) &&
        OCSP_basic_sign(basic, ca, signer, EVP_sha256(), NULL, OCSP_NOTIME)) {
        response = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, basic);
        out = BIO_new_file(path, "wb");
        ok = response && out && i2d_OCSP_RESPONSE_bio(out, response) && BIO_flush(out);
    }
    BIO_free(out);
    OCSP_RESPONSE_free(response);
    ASN1_TIME_free(next_update);
    ASN1_TIME_free(this_update);
    OCSP_BASICRESP_free(basic);
    OCSP_CERTID_free(id);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 6) {
        fprintf(stderr, "usage: %s CA.pem CA-key.pem leaf.pem fresh.der expired.der\n", argv[0]);
        return EXIT_FAILURE;
    }
    BIO *ca_file = BIO_new_file(argv[1], "rb");
    BIO *key_file = BIO_new_file(argv[2], "rb");
    BIO *leaf_file = BIO_new_file(argv[3], "rb");
    X509 *ca = ca_file ? PEM_read_bio_X509(ca_file, NULL, NULL, NULL) : NULL;
    EVP_PKEY *key = key_file ? PEM_read_bio_PrivateKey(key_file, NULL, NULL, NULL) : NULL;
    X509 *leaf = leaf_file ? PEM_read_bio_X509(leaf_file, NULL, NULL, NULL) : NULL;
    time_t now = time(NULL);
    int ok = ca && key && leaf && now != (time_t)-1 &&
        write_response(ca, key, leaf, now, argv[4]) &&
        write_response(ca, key, leaf, now - 3600, argv[5]);
    if (!ok) {
        fputs("failed to generate OCSP fixtures\n", stderr);
        ERR_print_errors_fp(stderr);
    }
    X509_free(leaf);
    EVP_PKEY_free(key);
    X509_free(ca);
    BIO_free(leaf_file);
    BIO_free(key_file);
    BIO_free(ca_file);
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
