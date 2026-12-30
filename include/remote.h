#pragma once

#ifndef NO_CLOUD

#include "datatypes.h"
#include <stdint.h>
#include <time.h>

typedef enum JobType {
    AUTH_JOB,
    SYNC_ACCOUNT_INFO_JOB,
    FIN_SYNC_ACCOUNT_JOB,
    CREATE_ACC_JOB,
    FIN_CREATE_ACC_JOB,
    UPDATE_ACC_JOB,
    FIN_UPDATE_ACC_JOB,
    DELETE_ACC_JOB,
    REQ_CODE_RESEND_JOB,
    SYNC_VAULT_JOB,
} JobType;

#define E_JOBQUEUEFULL -100
#define E_AUTHFAILED -20

typedef void(sync_job_completion_cb)(const int, const char *, void *);

typedef struct SyncJob {
    JobType type;
    /*
    TODO: possibly replace void ptr with type-tagged union, like:

    enum Type {
        TYPE_INT,
        TYPE_FLOAT
    };

    struct Value {
        enum Type type;
        union {
            int i;
            float f;
        };
    };
    */
    void                   *args;
    sync_job_completion_cb *on_completion;
} SyncJob;

typedef struct AuthArgs {
    char     *email;
    EVP_PKEY *auth_keys;
} AuthArgs;

typedef struct SyncAccInfoArgs {
    char  *email;
    time_t tmstmp;

    // for later use; not touched by jobs
    char    *uname;
    char    *passwd;
    Account *acc;
} SyncAccInfoArgs;

typedef struct SyncAccInfoRet {
    uint8_t *salt;
    uint8_t *rk;
    uint64_t auth_seed_id;
    time_t   tmstmp;

    // passthru
    char    *email;
    char    *uname;
    char    *passwd;
    Account *acc;
} SyncAccInfoRet;

typedef struct FinSyncAccArgs {
    char     *email;
    EVP_PKEY *auth_keys;
    time_t    tmstmp;

    // passthru
    Account *acc;
} FinSyncAccArgs;

typedef struct FinSyncAccRet {
    time_t   tmstmp;
    uint8_t *uname_hash;
    uint8_t *passwd_hash;
    uint8_t *salt;
    uint8_t *auth_pk;

    // passthru
    Account *acc;
} FinSyncAccRet;

typedef struct CreateAccArgs {
    char    *email;
    uint8_t *username_hash; // all fields except these hashes are owned by accounts array; job thread does not free them
    uint8_t *password_hash;
    uint8_t *auth_pk;
    uint8_t *rk;
    uint8_t *salt;
    uint64_t auth_seed_id;
} CreateAccArgs;

typedef struct CreateAccRet {
    char          *token_b64;
    time_t         tmstmp;
    CreateAccArgs *retry_args; // sent only on certain failures, so the request can be retried
} CreateAccRet;

typedef struct FinCreateAccArgs {
    char *email;
    int   code;
} FinCreateAccArgs;

typedef struct FinCreateAccRet {
    char             *token_b64;
    time_t            last_modified;
    FinCreateAccArgs *retry_args;
} FinCreateAccRet;

typedef struct UpdateAccArgs {
    char     *old_email;
    EVP_PKEY *auth_keys;

    // new fields (NULL if unchanged)
    // NOTE: auth_pk & auth_seed_id MUST be changed on every account update
    char    *email;
    uint8_t *username_hash;
    uint8_t *password_hash;
    uint8_t *auth_pk;
    uint8_t *rk;
    uint8_t *salt;
    uint64_t auth_seed_id;
} UpdateAccArgs;

typedef struct UpdateAccRet {
    time_t         last_modified;
    UpdateAccArgs *retry_args;
} UpdateAccRet;

typedef struct FinUpdateAccArgs {
    char     *old_email;
    EVP_PKEY *auth_keys;
    char     *email;
    int       code;
} FinUpdateAccArgs;

typedef struct FinUpdateAccRet {
    time_t            last_modified;
    FinUpdateAccArgs *retry_args;
} FinUpdateAccRet;

typedef struct DeleteAccArgs {
    char     *email;
    EVP_PKEY *auth_keys;
} DeleteAccArgs;

typedef struct ResendCodeArgs {
    char     *email;
    int       mode;
    char     *old_email;  // NULL for CREATEACC
    EVP_PKEY *auth_keys;  // -
    void     *retry_args; // CreateAccArgs or UpdateAccArgs
} ResendCodeArgs;

// 'mode' argument to remote_request_code_resend
#define CREATEACC_RESEND 0
#define UPDATEACC_RESEND 1

int  pwmngr_connect(const char *server_ip, uint16_t port, char *crt_path);
void pwmngr_disconnect();

// implementation of base64 using openssl, to avoid depending on glib (for android compatibility)
char    *b64_encode(const uint8_t *input, int input_len);
uint8_t *b64_decode(const char *input, int *out_len);

int remote_get_server_info(char **version, char **info, int *smtp);
int remote_create_account(char *email, uint8_t *username_hash, uint8_t *password_hash, uint8_t *auth_pk, uint8_t *rk,
                          uint8_t *salt, uint64_t auth_seed_id, time_t *timestamp, char **token_out);
int remote_update_account(char *current_email, char *token_b64, char *email, uint8_t *username_hash,
                          uint8_t *password_hash, uint8_t *auth_pk, uint8_t *recovery_key, uint8_t *salt,
                          uint64_t auth_seed_id, time_t *last_modified);
int remote_request_code_resend(char *email, int mode, char *old_email, char *token_b64);
int remote_finish_create_account(int verification_code, char *email, time_t *timestamp, char **token_out);
int remote_finish_update_account(int verification_code, char *email, char *old_email, char *token_b64,
                                 time_t *timestamp);
int remote_auth(char *email, EVP_PKEY *auth_keys, char **token_out);
int remote_invalidate_tokens(char *email, char *token_b64);
int remote_get_account_info(char *email, time_t *last_known_timestamp, uint8_t **salt, uint64_t *auth_seed_id,
                            uint8_t **rk);
int remote_import_account(char *email, char *token_b64, time_t *last_known_timestamp, uint8_t **uname_hash,
                          uint8_t **passwd_hash, uint8_t **salt, uint8_t **auth_pk, uint64_t *auth_seed_id);
int remote_delete_account(char *email, char *token_b64);
int remote_get_vault(char *email, char *token_b64, time_t last_known_timestamp, int force, uint8_t **vault_buf,
                     int *vault_len);
int remote_push_vault(char *email, char *token_b64, uint8_t *vault_buf, int vault_len);

int remote_sync_account(Account *acc, KeyRing *keys, char *passwd);

void remote_add_job(SyncJob *job);

void *cloud_thread(void *arg);

#endif