#ifndef DATATYPES_H
#define DATATYPES_H

#ifndef HASH_LEN
#define HASH_LEN 32
#endif
#ifndef SALT_LEN
#define SALT_LEN 16
#endif
#ifndef NONCE_LEN
#define NONCE_LEN 12
#endif
#ifndef TAG_LEN
#define TAG_LEN 16
#endif

#define MAX_UNAME_LEN 24
#define MAX_PASSWD_LEN 36

#ifndef AES_KEY_LEN
#define AES_KEY_LEN 32
#endif
#ifndef AUTH_PK_LEN
#define AUTH_PK_LEN 32
#endif
#ifndef AUTH_SK_LEN
#define AUTH_SK_LEN 64
#endif

// encrypted token length
#define E_TOKEN_LEN (32 + NONCE_LEN + TAG_LEN)

#ifndef RK_LEN
#define RK_LEN AES_KEY_LEN
#endif

typedef struct __attribute__((packed)) KeyRing {
    uint8_t vault_key[AES_KEY_LEN];
    uint8_t auth_pk[AUTH_PK_LEN];
    uint8_t auth_sk[AUTH_SK_LEN];
    uint8_t set;
} KeyRing;

typedef struct __attribute__((packed)) AccountHeader {
    char     magic[6];
    uint32_t version;
    uint8_t  hash[HASH_LEN];
    uint32_t num_accounts;
} AccountHeader;

typedef struct __attribute__((packed)) Account {
    uint8_t  uname_hash[HASH_LEN];
    uint8_t  passwd_hash[HASH_LEN + SALT_LEN];
    uint8_t  recovery_key[RK_LEN];
    uint64_t auth_seed_id;
    uint8_t  salt[SALT_LEN];
    uint8_t  e_token[E_TOKEN_LEN];
    int64_t  server_last_modified;
    uint16_t email_len;
    char    *email;
} Account;

#define ACCOUNT_SIZE (sizeof(Account) - sizeof(uint16_t) - sizeof(char *))

typedef struct ServerEntry {
    char    *ip;
    uint16_t port;
    int      selected;
    char    *ca;
} ServerEntry;

// contains settings for preferences.json
typedef struct UserPref {
    char *uname_hash;
} UserPref;

typedef struct PasswdEntry {
    int   id;
    char *service;
    char *username;
    char *password;
    char *notes;
} PasswdEntry;

typedef struct __attribute__((packed)) VaultHeader {
    char     magic[6];
    uint32_t version;
    uint8_t  hash[HASH_LEN];
    uint64_t timestamp;
    uint32_t num_entries;
    uint32_t ciphertext_len;
    uint8_t  salt[SALT_LEN];
    uint8_t  nonce[NONCE_LEN];
    uint8_t  tag[TAG_LEN];
} VaultHeader;

#define HEADER_LEN sizeof(VaultHeader)

#endif