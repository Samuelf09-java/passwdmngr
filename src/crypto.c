#include "crypto.h"
#include "storage.h"
#include "util.h"
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <sodium.h>
#include <string.h>

bool verify_account(const char *uname, const char *passwd) {

    uint8_t *uname_hash = sha_256_hash((uint8_t *)uname, strlen(uname));

    if (!uname_hash) {
        util_log(LOG_ERROR, "Failed to hash username");
        return false;
    }

    for (int i = 0; i < num_accounts; i++)
        if (!memcmp(accounts[i].uname_hash, uname_hash, HASH_LEN)) {
            free(uname_hash);
            return verify_pwhash(accounts[i].passwd_hash, (char *)passwd);
        }

    // invalid uname
    free(uname_hash);
    return false;
}

bool verify_pwhash(uint8_t *hash, char *passwd) {
    uint8_t *new_hash = ec_malloc(HASH_LEN + SALT_LEN);
    if (!hash_pw_with_salt(passwd, new_hash, HASH_LEN + SALT_LEN, hash)) {
        util_log(LOG_ERROR, "Failed to hash provided password");
        return false;
    }

    return !memcmp(hash, new_hash, HASH_LEN + SALT_LEN);
}

bool hash_pw_with_salt(const char *passwd, uint8_t *out, size_t out_len, uint8_t *salt) {

    if (out_len != HASH_LEN + SALT_LEN) {
        util_log(LOG_ERROR, "Output buffer too small for password hash + salt");
        return false;
    }

    if (crypto_pwhash(out + 16, HASH_LEN, passwd, strlen(passwd), salt, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_DEFAULT)) {
        util_log(LOG_ERROR, "Failed to hash password with crypto_pwhash");
        return false;
    }

    memcpy(out, salt, SALT_LEN);
    return true;
}

// generates new salt
bool hash_pw(const char *passwd, uint8_t *out, size_t out_len) {

    uint8_t salt[SALT_LEN];
    randombytes_buf(salt, SALT_LEN);

    return hash_pw_with_salt(passwd, out, out_len, salt);
}

char *hash_uname(const char *uname) {
    uint8_t *hash_bin = sha_256_hash((uint8_t *)uname, strlen(uname));

    char *uname_hash = ec_malloc(65);
    if (!uname_hash)
        return NULL;
    for (int i = 0; i < 32; i++)
        sprintf(&uname_hash[i * 2], "%02x", hash_bin[i]);

    uname_hash[64] = '\0';
    return uname_hash;
}

uint8_t *sha_256_hash(uint8_t *data, size_t len) {
    uint8_t *hash_buf = ec_malloc(crypto_hash_sha256_BYTES);
    if (!hash_buf)
        return NULL;

    crypto_hash_sha256(hash_buf, data, len);
    return hash_buf;
}

// DEPRECATED
bool derive_vault_key(const char *passwd, const uint8_t *salt, uint8_t *key_out, size_t key_len) {
    if (key_len != 32)
        return false;

    /*
     * Because both the password hash in accounts.bin and the encryption key for the vault
     * are generated in the same way, we add an extra char to the password used here to ensure
     * the vault key can never be accidentally stored in accounts.bin due to a salt collision,
     * however unlikely this may be.
     */

    char *enc_passwd = ec_malloc(strlen(passwd) + 2);
    strcpy(enc_passwd, passwd);
    enc_passwd[strlen(passwd)]     = 'e';
    enc_passwd[strlen(passwd) + 1] = 0;

    bool res =
        !crypto_pwhash(key_out, key_len, enc_passwd, strlen(enc_passwd), salt, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                       crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_DEFAULT);
    wipe_mem(enc_passwd, strlen(enc_passwd));
    return res;
}

int auth_get_public_key(EVP_PKEY *keypair, uint8_t **auth_pk) {
    size_t pk_len = AUTH_PK_LEN;

    *auth_pk = ec_malloc(AUTH_PK_LEN);

    if (EVP_PKEY_get_octet_string_param(keypair, OSSL_PKEY_PARAM_PUB_KEY, *auth_pk, AUTH_PK_LEN, &pk_len) != 1)
        return 0;

    return pk_len == AUTH_PK_LEN;
}

static EVP_PKEY *auth_keypair_from_seed(uint8_t *seed) {
    EVP_PKEY_CTX *ctx     = NULL;
    EVP_PKEY     *keypair = NULL;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-87", NULL);

    if (!ctx)
        goto error;

    if (EVP_PKEY_keygen_init(ctx) != 1)
        goto error;

    OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, 32), OSSL_PARAM_END};

    if (EVP_PKEY_CTX_set_params(ctx, params) != 1)
        goto error;

    if (EVP_PKEY_generate(ctx, &keypair) != 1)
        goto error;

    EVP_PKEY_CTX_free(ctx);
    return keypair;

error:
    EVP_PKEY_free(keypair);
    EVP_PKEY_CTX_free(ctx);
    return NULL;
}

// Expects allocated buffers
int passwd_to_keys(const char *password, uint8_t **salt, int salt_len, uint64_t *auth_seed_id, uint8_t *vault_key,
                   EVP_PKEY **auth_keypair) {

    if (!password || !salt || salt_len != SALT_LEN || !vault_key || !auth_keypair || !auth_seed_id || *auth_seed_id < 2)
        return -1;

    if (!*salt) {
        *salt = ec_malloc(SALT_LEN);
        randombytes_buf(*salt, SALT_LEN);
    }

    if (!*auth_seed_id) { // 0 == NULL, autofill
        randombytes_buf(auth_seed_id, sizeof(uint64_t));
        if (*auth_seed_id < 2)
            *auth_seed_id += 2;
    }

    char *e_pass = ec_malloc(strlen(password) + 3 + 1);
    sprintf(e_pass, "%s-mk", password); // fixed salt so key != password hash

    uint8_t mkey[crypto_kdf_KEYBYTES];

    if (crypto_pwhash(mkey, sizeof mkey, e_pass, strlen(e_pass), *salt, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_DEFAULT)) {
        free(e_pass);
        return -2; // OOM
    }

    free(e_pass);

    uint8_t auth_seed[crypto_sign_SEEDBYTES];

    crypto_kdf_derive_from_key(vault_key, HASH_LEN, 1, "vault-key", mkey);
    crypto_kdf_derive_from_key(auth_seed, sizeof(auth_seed), *auth_seed_id, "auth-seed", mkey);

    *auth_keypair = auth_keypair_from_seed(auth_seed);

    sodium_memzero(mkey, sizeof(mkey));
    sodium_memzero(auth_seed, sizeof(auth_seed));

    return 0;
}

int load_keys(KeyRing *keys, const char *passwd, const uint8_t *salt, const uint64_t auth_seed_id) {
    int res = passwd_to_keys(passwd, (uint8_t **)&salt, SALT_LEN, (uint64_t *)&auth_seed_id, keys->vault_key,
                             &keys->auth_keys);
    if (!res)
        keys->set = 1;
    return res;
}

int auth_sign_challenge(EVP_PKEY *keypair, const uint8_t *challenge, uint8_t signature[SIGNATURE_LEN]) {
    EVP_PKEY_CTX *ctx     = NULL;
    size_t        sig_len = SIGNATURE_LEN;
    int           success = 0;

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, keypair, NULL);

    if (!ctx)
        goto cleanup;

    if (EVP_PKEY_sign_message_init(ctx, NULL, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_PKEY_sign(ctx, signature, &sig_len, challenge, 32) != 1) {
        goto cleanup;
    }

    success = (sig_len == SIGNATURE_LEN);

cleanup:
    EVP_PKEY_CTX_free(ctx);
    return success;
}

char *gen_passwd(int len, char *special, bool digits, bool uppers, bool lowers) {

    if (len <= 0) {
        util_log(LOG_ERROR, "Invalid password length in gen_passwd!");
        return NULL;
    }

    int spec_len  = strlen(special);
    int num_chars = spec_len;
    if (digits)
        num_chars += 10;
    if (uppers)
        num_chars += 26;
    if (lowers)
        num_chars += 26;
    if (!num_chars) {
        util_log(LOG_ERROR, "No characters to generate password with!");
        return NULL;
    }

    char *out = ec_malloc(len + 1);

    for (int i = 0; i < len; i++) {
        int rand_num = randombytes_uniform(num_chars);

        if (rand_num < spec_len) {
            out[i] = special[rand_num];
            continue;
        }

        rand_num -= spec_len;

        if (digits) {
            if (rand_num < 10) {
                out[i] = 0x30 + rand_num;
                continue;
            } else
                rand_num -= 10;
        }

        if (uppers) {
            if (rand_num < 26) {
                out[i] = 0x41 + rand_num;
                continue;
            } else
                rand_num -= 26;
        }

        if (lowers) {
            if (rand_num < 26) {
                out[i] = 0x61 + rand_num;
                continue;
            } else {
                util_log(LOG_ERROR, "rand_num is greater than num_chars! (bug)");
                free(out);
                return NULL;
            }
        }
    }

    out[len] = 0;
    return out;
}

int aes_gcm_encrypt(uint8_t *plaintext, int plaintext_len, uint8_t *key, uint8_t *iv, int iv_len, uint8_t *ciphertext,
                    uint8_t *tag) {
    if (plaintext_len < 0 || iv_len != crypto_aead_aes256gcm_NPUBBYTES)
        return -1;

    unsigned long long tag_len = 0;

    int ret = crypto_aead_aes256gcm_encrypt_detached(ciphertext, tag, &tag_len, plaintext,
                                                     (unsigned long long)plaintext_len, NULL, 0, NULL, iv, key);

    if (ret != 0 || tag_len != crypto_aead_aes256gcm_ABYTES)
        return -1;

    return plaintext_len;
}

int aes_gcm_decrypt(uint8_t *ciphertext, int ciphertext_len, uint8_t *key, uint8_t *iv, int iv_len, uint8_t *tag,
                    uint8_t *plaintext) {
    X(iv_len);
    unsigned long long plaintext_len;
    uint8_t           *combined = ec_malloc(ciphertext_len + crypto_aead_aes256gcm_ABYTES);

    // libsodium expects tag appended to ciphertext
    memcpy(combined, ciphertext, ciphertext_len);
    memcpy(combined + ciphertext_len, tag, crypto_aead_aes256gcm_ABYTES);

    int result = crypto_aead_aes256gcm_decrypt(plaintext, &plaintext_len, NULL, combined,
                                               ciphertext_len + crypto_aead_aes256gcm_ABYTES, NULL, 0, iv, key);

    free(combined);

    if (result != 0)
        return -1; // authentication failed
    return (int)plaintext_len;
}