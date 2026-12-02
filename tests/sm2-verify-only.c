/* SM2 digest and raw signature verification with the optional APIs disabled. */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/sm2.h>

#include <stdio.h>
#include <string.h>

#if !defined(HAVE_ECC_VERIFY) || !defined(NO_ASN) || !defined(NO_CODING) || \
    defined(HAVE_ECC_SIGN) || defined(HAVE_ECC_KEY_EXPORT) || \
    defined(HAVE_ECC_DHE) || defined(WOLFSSL_HAVE_SP_ECC) || \
    defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SMALL_STACK)
    #error Expected a verify-only build exercising generic SM2 verification
#endif

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "Line %d: %s failed\n", __LINE__, #expr); \
        goto done; \
    } \
} while (0)

int main(void)
{
    /* SM2/SM3 "message digest" test vector for sm2p256v1. */
    static const char qx[] =
        "09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020";
    static const char qy[] =
        "CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13";
    static const char rHex[] =
        "F5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3";
    static const char sHex[] =
        "B1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA";
    static const byte id[] = "1234567812345678";
    static const byte msg[] = "message digest";
    static const byte expected[] = {
        0xf0, 0xb4, 0x3e, 0x94, 0xba, 0x45, 0xac, 0xca,
        0xac, 0xe6, 0x92, 0xed, 0x53, 0x43, 0x82, 0xeb,
        0x17, 0xe6, 0xab, 0x5a, 0x19, 0xce, 0x7b, 0x31,
        0xf4, 0x48, 0x6f, 0xdf, 0xc0, 0xd2, 0x86, 0x40
    };
    static const byte privateScalar[] = { 1 };
    byte digest[sizeof(expected)];
    ecc_key key;
    mp_int r = { 0 };
    mp_int s = { 0 };
    int idx;
    int err;
    int verified = 0;
    int status = 1;

    if (wc_ecc_init(&key) != 0) {
        return 1;
    }
    CHECK(mp_init_multi(&r, &s, NULL, NULL, NULL, NULL) == MP_OKAY);
    CHECK(wc_ecc_import_raw(&key, qx, qy, NULL, "SM2P256V1") == 0);

    idx = key.idx;
    key.idx = -2;
    err = wc_ecc_sm2_create_digest(id, sizeof(id) - 1, msg, sizeof(msg) - 1,
        WC_HASH_TYPE_SM3, digest, sizeof(digest), &key);
    key.idx = idx;
    CHECK(err == ECC_BAD_ARG_E);

    CHECK(wc_ecc_sm2_create_digest(id, sizeof(id) - 1, msg, sizeof(msg) - 1,
        WC_HASH_TYPE_SM3, digest, sizeof(digest), &key) == 0);
    CHECK(memcmp(digest, expected, sizeof(expected)) == 0);

    CHECK(mp_read_radix(&r, rHex, MP_RADIX_HEX) == MP_OKAY);
    CHECK(mp_read_radix(&s, sHex, MP_RADIX_HEX) == MP_OKAY);
    CHECK(wc_ecc_sm2_verify_hash_ex(&r, &s, digest, sizeof(digest), &verified,
        &key) == MP_OKAY);
    CHECK(verified == 1);

    CHECK(wc_ecc_sm2_verify_hash_ex(&r, &s, NULL, sizeof(digest), &verified,
        &key) == BAD_FUNC_ARG);

    /* A scalar of one is in range, even when the signature does not match. */
    CHECK(mp_set(&r, 1) == MP_OKAY);
    CHECK(wc_ecc_sm2_verify_hash_ex(&r, &s, digest, sizeof(digest), &verified,
        &key) == MP_OKAY);
    CHECK(verified == 0);

    CHECK(mp_read_radix(&r, rHex, MP_RADIX_HEX) == MP_OKAY);
    CHECK(mp_set(&s, 1) == MP_OKAY);
    CHECK(wc_ecc_sm2_verify_hash_ex(&r, &s, digest, sizeof(digest), &verified,
        &key) == MP_OKAY);
    CHECK(verified == 0);

    CHECK(mp_set(&r, 0) == MP_OKAY);
    CHECK(mp_set(&s, 0) == MP_OKAY);
    CHECK(wc_ecc_sm2_verify_hash_ex(&r, &s, digest, sizeof(digest), &verified,
        &key) == MP_VAL);
    CHECK(verified == 0);

    CHECK(wc_ecc_import_private_key_ex(privateScalar, sizeof(privateScalar),
        NULL, 0, &key, ECC_SM2P256V1) == 0);
    CHECK(key.type == ECC_PRIVATEKEY_ONLY);
    CHECK(wc_ecc_sm2_create_digest(id, sizeof(id) - 1, msg, sizeof(msg) - 1,
        WC_HASH_TYPE_SM3, digest, sizeof(digest), &key) == BAD_FUNC_ARG);
    status = 0;

done:
    mp_free(&s);
    mp_free(&r);
    wc_ecc_free(&key);
    return status;
}
