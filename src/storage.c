#include "server.h"

#include "cJSON.h"
#include "crypto.h"
#include "main.h"
#include "remote.h"
#include "storage.h"
#include "ui/login_window.h"
#include "util.h"
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int          num_accounts;
Account     *accounts = NULL;
PasswdEntry *entries  = NULL;

ServerEntry *server_entries = NULL;
int          num_servers    = 0;

KeyRing keys = {{0}, 0, 0};

char *username    = NULL;
int   num_entries = 0;

#ifndef NO_CLOUD
char *token_b64 = NULL;
#endif

UserPref *curr_prefs = NULL;

static int compare_entries_by_service(const void *a, const void *b) { // Sort alphabetically by service
    const PasswdEntry *ea = a;
    const PasswdEntry *eb = b;
    return strcasecmp(ea->service, eb->service);
}

static Account *get_account(const char *uname) {

    uint8_t *uname_hash = sha_256_hash((uint8_t *)uname, strlen(uname));
    if (!uname_hash) {
        util_log(LOG_ERROR, "Failed to hash uname!");
        return NULL;
    }

    for (int i = 0; i < num_accounts; i++)
        if (!memcmp(accounts[i].uname_hash, uname_hash, UNAME_HASH_LEN)) {
            free(uname_hash);
            return &accounts[i];
        }

    free(uname_hash);
    return NULL;
}

#ifndef NO_CLOUD

int load_servers() {

    if (server_entries) {
        util_log(LOG_WARN, "server_entries already loaded! Overwriting...");
        free_servers();
    }

    char *servers_path = util_get_servers_file();
    if (!util_check_ptr(servers_path, "Failed to build path to servers.json"))
        return -1;

    FILE *fp = fopen(servers_path, "r");
    free(servers_path);
    if (!fp) {
        util_log(LOG_ERROR, "Failed to read servers file!");
        return -2;
    }

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    char *servers_j  = ec_malloc(fsize + 1);
    servers_j[fsize] = 0;
    ec_fread(servers_j, 1, fsize, fp);
    fclose(fp);

    cJSON *root = NULL;

    if (!(root = cJSON_Parse(servers_j))) {
        util_log(LOG_ERROR, "Failed to parse servers.json");
        free(servers_j);
        return -2;
    }

    free(servers_j);

    cJSON *servers_array = cJSON_GetObjectItem(root, "servers");
    if (!util_check_ptr(servers_array, "servers.json missing 'servers' array")) {
        cJSON_Delete(root);
        return -3;
    }

    num_servers    = cJSON_GetArraySize(servers_array);
    server_entries = ec_malloc(sizeof(ServerEntry) * num_servers);

    int num_selected = 0;

    for (int i = 0; i < num_servers; i++) {
        cJSON *entry      = cJSON_GetArrayItem(servers_array, i);
        cJSON *ip_j       = cJSON_GetObjectItem(entry, "ip");
        cJSON *port_j     = cJSON_GetObjectItem(entry, "port");
        cJSON *selected_j = cJSON_GetObjectItem(entry, "selected");
        cJSON *ca_j       = cJSON_GetObjectItem(entry, "ca");

        if (!ip_j || !port_j || !selected_j || !ca_j || !cJSON_IsString(ip_j) || !cJSON_IsNumber(port_j) ||
            !cJSON_IsBool(selected_j) || !cJSON_IsString(ca_j) || (uint32_t)port_j->valuedouble > UINT16_MAX) {
            util_log(LOG_ERROR, "Invalid fields in servers.json!");
            return -4;
        }

        server_entries[i].ip       = strdup(ip_j->valuestring);
        server_entries[i].port     = (uint16_t)port_j->valuedouble;
        server_entries[i].selected = (int)(cJSON_IsTrue(selected_j));
        server_entries[i].ca       = strdup(ca_j->valuestring);

        if (server_entries[i].selected)
            num_selected++;

        util_log(LOG_DEBUG, "Got server with ip %s:%d; selected: %s; ca: %s", server_entries[i].ip,
                 server_entries[i].port, server_entries[i].selected ? "true" : "false", server_entries[i].ca);
    }

    cJSON_Delete(root);

    if (num_selected > 1) {
        util_log(LOG_ERROR, "More than one server selected!");
        return -5;
    }

    return num_servers;
}

bool init_servers() {

    char *servers_path = util_get_servers_file();

    cJSON *root = cJSON_CreateObject();
    cJSON_AddArrayToObject(root, "servers");

    char *servers_json = cJSON_Print(root);
    cJSON_Delete(root);

    FILE *fp = fopen(servers_path, "w");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open/create servers file at %s!", servers_path);
        free(servers_path);
        return false;
    }
    free(servers_path);
    fwrite(servers_json, 1, strlen(servers_json), fp);
    fclose(fp);

    return true;
}

bool save_servers() {

    cJSON *root = cJSON_CreateObject();
    cJSON_AddArrayToObject(root, "servers");

    for (int i = 0; i < num_servers; i++) {
        cJSON *entry = cJSON_CreateObject();
        cJSON_AddStringToObject(entry, "ip", server_entries[i].ip);
        cJSON_AddNumberToObject(entry, "port", server_entries[i].port);
        cJSON_AddStringToObject(entry, "ca", server_entries[i].ca);
        cJSON_AddBoolToObject(entry, "selected", server_entries[i].selected);
        cJSON_AddItemToArray(cJSON_GetObjectItem(root, "servers"), entry);
    }

    char *json = cJSON_Print(root);
    cJSON_Delete(root);

    char *servers_path = util_get_servers_file();

    FILE *fp = fopen(servers_path, "w");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open/create servers file at %s!", servers_path);
        free(servers_path);
        return false;
    }
    free(servers_path);
    fwrite(json, 1, strlen(json), fp);
    fclose(fp);

    return true;
}

void free_servers() {
    if (!server_entries)
        return;

    for (int i = 0; i < num_servers; i++) {
        free(server_entries[i].ip);
        free(server_entries[i].ca);
    }

    free(server_entries);
    server_entries = NULL;
    num_servers    = 0;
}

int storage_add_server(ServerEntry *e) {

    server_entries = ec_realloc(server_entries, (num_servers + 1) * sizeof(ServerEntry));
    if (!server_entries) {
        util_log(LOG_FATAL, "Failed to realloc server_entries array!");
        return -1;
    }

    server_entries[num_servers++] = *e;

    // transfer ownership
    e->ip = strdup(e->ip);
    e->ca = strdup(e->ca);

    return save_servers() ? 0 : -2;
}

int storage_remove_server(int idx) {

    if (idx >= num_servers || idx < 0)
        return -1; // out-of-bounds access

    free(server_entries[idx].ip);
    free(server_entries[idx].ca);

    for (int i = idx; i < num_servers - 1; i++)
        server_entries[i] = server_entries[i + 1];

    server_entries = ec_realloc(server_entries, --num_servers * sizeof(ServerEntry));
    if (!server_entries) {
        util_log(LOG_FATAL, "Failed to realloc servers array!");
        return -2;
    }

    return 0;
}

int try_pwmngr_connect() {

    int timeout    = 1;
    int server_idx = -1;

    for (int i = 0; i < num_servers; i++) {

        if (server_entries[i].selected) {
            server_idx = i;
            break;
        }
    }

    if (server_idx < 0) {
        util_log(LOG_ERROR, "No server selected!");
        return false;
    }

retry_connect:

    if (pwmngr_connect(server_entries[server_idx].ip, server_entries[server_idx].port, server_entries[server_idx].ca)) {
        util_log(LOG_WARN, "Failed to connect to server at %s:%d using the certificate at %s!",
                 server_entries[server_idx].ip, server_entries[server_idx].port, server_entries[server_idx].ca);
    } else
        return true;

    if (timeout <= 8) {
        util_log(LOG_WARN, "Connection attempt failed; retrying in %d seconds!", timeout);
        sleep(timeout);
        timeout *= 2;
        goto retry_connect;
    }

    return false;
}

#endif

static void free_accounts() {
    if (!accounts)
        return;
    for (int i = 0; i < num_accounts; i++)
        if (accounts[i].email)
            free(accounts[i].email);
    free(accounts);
    accounts = NULL;
}

bool load_accounts() {

    char *accounts_path = util_get_accounts_file();
    FILE *fp            = fopen(accounts_path, "rb");

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (fsize < (int64_t)sizeof(AccountHeader)) {
        util_log(LOG_ERROR, "accounts.bin is too small to contain a valid header!");
        fclose(fp);
        return false;
    }

    uint8_t *accounts_buf = ec_malloc(fsize);
    ec_fread(accounts_buf, 1, fsize, fp);
    fclose(fp);

    AccountHeader *hdr = (AccountHeader *)accounts_buf;

    int64_t min_size = sizeof(AccountHeader) + hdr->num_accounts * (sizeof(Account) - sizeof(char *));

    if (fsize < min_size) {
        util_log(LOG_ERROR, "accounts.bin truncated or corrupted");
        free(accounts_buf);
        return false;
    }

    if (memcmp(hdr->magic, ACCOUNTS_MAGIC, 6)) { // invalid magic
        util_log(LOG_FATAL, "Invalid file format! (wrong magic bytes)");
        free(accounts_buf);
        return false;
    }

    if (hdr->version != ACCOUNTS_SCHEMA_VERSION) {
        util_log(LOG_FATAL, "Invalid file format! (wrong version)");
        free(accounts_buf);
        return false;
    }

    uint8_t *hash = sha_256_hash(accounts_buf + 10 + HASH_LEN, fsize - 10 - HASH_LEN);
    if (!util_check_ptr(hash, "Failed to hash accounts data!")) {
        free(accounts_buf);
        return false;
    }

    if (memcmp(hdr->hash, hash, HASH_LEN)) {
        util_log(LOG_FATAL, "Could not verify accounts.bin integrity; hashes do not match!");
        free(hash);
        free(accounts_buf);
        return false;
    }

    free(hash);

    num_accounts = hdr->num_accounts;
    accounts     = ec_calloc(num_accounts, sizeof(Account));
    int i        = 0;

    for (uint8_t *p = accounts_buf + sizeof(AccountHeader);
         p < accounts_buf + sizeof(AccountHeader) + num_accounts * ACCOUNT_SIZE; p += ACCOUNT_SIZE)
        memcpy(&accounts[i++], p, ACCOUNT_SIZE);

    uint8_t *email_start = accounts_buf + sizeof(AccountHeader) + (ACCOUNT_SIZE * num_accounts);

    int bytes_read     = 0;
    int remaining_size = fsize - (sizeof(AccountHeader) + (ACCOUNT_SIZE * num_accounts));

    for (int j = 0; j < num_accounts; j++) {
        if (remaining_size < (int64_t)sizeof(uint16_t)) {
            util_log(LOG_FATAL, "Invalid email structure in accounts_buf! (not enough space for email_len)");
            free_accounts();
            return false;
        }
        memcpy(&accounts[j].email_len, email_start + bytes_read, sizeof(uint16_t));
        bytes_read += sizeof(uint16_t);
        remaining_size -= sizeof(uint16_t);

        if (remaining_size < accounts[j].email_len) {
            util_log(LOG_FATAL, "Invalid email structure in accounts_buf! (not enough space for email)");
            free_accounts();
            return false;
        }
        accounts[j].email = ec_malloc(accounts[j].email_len + 1);
        memcpy(accounts[j].email, email_start + bytes_read, accounts[j].email_len);
        accounts[j].email[accounts[j].email_len] = 0;
        bytes_read += accounts[j].email_len;
        remaining_size -= accounts[j].email_len;
    }

    free(accounts_buf);

    return true;
}

bool init_accounts() {

    AccountHeader *hdr = ec_calloc(1, sizeof(AccountHeader));
    memcpy(hdr->magic, ACCOUNTS_MAGIC, 6);
    hdr->version      = ACCOUNTS_SCHEMA_VERSION;
    hdr->num_accounts = 0;

    uint8_t *hash = sha_256_hash((uint8_t *)((uint8_t *)hdr + 10 + HASH_LEN), sizeof(AccountHeader) - 10 - HASH_LEN);
    if (!util_check_ptr(hash, "Failed to hash accounts header")) {
        free(hdr);
        return false;
    }

    memcpy(hdr->hash, hash, HASH_LEN);

    char *accounts_path = util_get_accounts_file();

    FILE *fp = fopen(accounts_path, "wb");
    if (!util_check_ptr(fp, "Failed to open accounts file")) {
        free(hdr);
        free(accounts_path);
        return false;
    }

    fwrite(hdr, 1, sizeof(AccountHeader), fp);
    fclose(fp);
    return true;
}

void init_pref_json(char *pref_path) {

    cJSON *root = cJSON_CreateObject();
    cJSON_AddArrayToObject(root, "preferences");

    char *pref_json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    FILE *fp = fopen(pref_path, "w");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open/create preferences file at %s!", pref_path);
        return;
    }
    fwrite(pref_json, 1, strlen(pref_json), fp);
    fclose(fp);
}

bool save_accounts() {

    AccountHeader *hdr = ec_calloc(1, sizeof(AccountHeader));
    memcpy(hdr->magic, ACCOUNTS_MAGIC, strlen(ACCOUNTS_MAGIC));
    hdr->version      = ACCOUNTS_SCHEMA_VERSION;
    hdr->num_accounts = num_accounts;

    int      email_space = (sizeof(uint16_t) + 25) * num_accounts;
    int      write_len   = sizeof(AccountHeader);
    uint8_t *write_buf   = ec_realloc(hdr, sizeof(AccountHeader) + (ACCOUNT_SIZE * num_accounts) + email_space);
    hdr                  = (AccountHeader *)write_buf;

    uint8_t *accounts_buf = write_buf + write_len;
    int      it           = 0;
    for (uint8_t *p = accounts_buf; p < accounts_buf + num_accounts * ACCOUNT_SIZE; p += ACCOUNT_SIZE)
        memcpy(p, &accounts[it++], ACCOUNT_SIZE);

    write_len += ACCOUNT_SIZE * num_accounts;
    int written_email_len = 0;

    for (int i = 0; i < num_accounts; i++) {
        if (email_space < (int64_t)(sizeof(uint16_t) + accounts[i].email_len)) {
            // allocate space for ~ten more emails
            email_space += ((sizeof(uint16_t) + 25)) * 10;
            write_buf = ec_realloc(write_buf, write_len + email_space);
        }

        memcpy(write_buf + write_len + written_email_len, &accounts[i].email_len, sizeof(uint16_t));
        written_email_len += sizeof(uint16_t);

        memcpy(write_buf + write_len + written_email_len, accounts[i].email, accounts[i].email_len);
        written_email_len += accounts[i].email_len;
    }

    write_len += written_email_len;

    uint8_t *hash = sha_256_hash(write_buf + 10 + HASH_LEN, write_len - 10 - HASH_LEN);
    if (hash) {
        memcpy(hdr->hash, hash, HASH_LEN);
        free(hash);
    } else {
        util_log(LOG_ERROR, "Failed to hash accounts data! (OOM)");
        return false;
    }

    char *accounts_path = util_get_accounts_file();
    FILE *fp            = fopen(accounts_path, "wb");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open accounts file to save data!");
        free(write_buf);
        return false;
    }

    fwrite(write_buf, 1, write_len, fp);
    util_log(LOG_DEBUG, "Wrote %d bytes to accounts.bin", write_len);
    fclose(fp);

    free(write_buf);

    return true;
}

#ifndef NO_CLOUD

bool save_token() {

    if (!token_b64 || !username)
        return false;

    Account *acc = get_account(username);
    if (!acc) {
        util_log(LOG_ERROR, "Failed to get account from global username!");
        return false;
    }

    gsize    token_len;
    uint8_t *token = g_base64_decode(token_b64, &token_len);
    if (!token || token_len != TOKEN_LEN) {
        if (token)
            g_free(token);
        util_log(LOG_ERROR, "Failed to decode base64 token! (OOM/invalid length)");
        return false;
    }

    uint8_t tag[TAG_LEN];
    uint8_t e_token[TOKEN_LEN];
    uint8_t nonce[NONCE_LEN];
    randombytes_buf(nonce, NONCE_LEN);
    int e_token_len = aes_gcm_encrypt(token, TOKEN_LEN, keys.vault_key, nonce, NONCE_LEN, e_token, tag);
    sodium_memzero(token, TOKEN_LEN);
    g_free(token);

    if (e_token_len != TOKEN_LEN) {
        util_log(LOG_ERROR, "Failed to encrypt token for storage!");
        return false;
    }

    memcpy(acc->e_token, nonce, NONCE_LEN);
    memcpy(acc->e_token + NONCE_LEN, tag, TAG_LEN);
    memcpy(acc->e_token + NONCE_LEN + TAG_LEN, e_token, TOKEN_LEN);

    if (!save_accounts()) {
        util_log(LOG_ERROR, "Failed to save new token to accounts file!");
        return false;
    }

    return true;
}

#endif

int storage_read_prefs(UserPref **prefs) {

    char *prefs_path = util_get_prefs_file();
    if (!util_check_ptr(prefs_path, "Failed to build path to preferences.json"))
        return -1;

    FILE *fp = fopen(prefs_path, "r");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to read preferences file!");
        return -4;
    }

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    char *prefs_json = ec_malloc(fsize);
    ec_fread(prefs_json, 1, fsize, fp);
    fclose(fp);

    cJSON *root = NULL;

    if (!(root = cJSON_Parse(prefs_json))) {
        util_log(LOG_ERROR, "Failed to parse preferences.json");
        free(prefs_json);
        return -2;
    }

    free(prefs_json);

    cJSON *prefs_array = cJSON_GetObjectItem(root, "preferences");
    if (!util_check_ptr(prefs_array, "preferences.json missing 'preferences' array")) {
        cJSON_Delete(root);
        return -3;
    }

    int num_prefs = cJSON_GetArraySize(prefs_array);
    *prefs        = ec_malloc(sizeof(UserPref) * num_prefs);

    for (int i = 0; i < num_prefs; i++) {
        cJSON *entry = cJSON_GetArrayItem(prefs_array, i);

        const char *uname_hash = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "uname_hash"));

        (*prefs)[i].uname_hash = strdup(uname_hash);
    }

    cJSON_Delete(root);
    return num_prefs;
}

bool storage_save_prefs(UserPref *prefs, int num_prefs) {
    cJSON *root        = cJSON_CreateObject();
    cJSON *prefs_array = cJSON_AddArrayToObject(root, "preferences");

    for (int i = 0; i < num_prefs; i++) {
        cJSON *obj = cJSON_CreateObject();
        cJSON_AddStringToObject(obj, "uname_hash", prefs[i].uname_hash);
        cJSON_AddItemToArray(prefs_array, obj);
    }

    char *prefs_json = cJSON_Print(root);
    cJSON_Delete(root);

    char *prefs_path = util_get_prefs_file();
    if (!util_check_ptr(prefs_path, "Failed to build path to preferences.json")) {
        free(prefs_json);
        return false;
    }

    FILE *fp = fopen(prefs_path, "w");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open preferences file at %s!", prefs_path);
        free(prefs_path);
        free(prefs_json);
        return false;
    }
    fwrite(prefs_json, 1, strlen(prefs_json), fp);
    fclose(fp);

    free(prefs_path);
    free(prefs_json);
    return true;
}

UserPref *get_user_prefs(char *uname) {

    char *uname_hash = hash_uname(uname);
    if (!util_check_ptr(uname_hash, "Failed to hash username to get preferences"))
        return NULL;

    UserPref *prefs     = NULL;
    int       num_prefs = storage_read_prefs(&prefs);

    for (int i = 0; i < num_prefs; i++)
        if (!strcmp(prefs[i].uname_hash, uname_hash)) {
            free(uname_hash);
            UserPref *pref = ec_malloc(sizeof(UserPref));
            memcpy(pref, &prefs[i], sizeof(UserPref));
            free(prefs);
            return pref;
        }

    // if we reach here, user has no entry; use defaults

    if (prefs)
        free(prefs);

    UserPref *pref   = ec_malloc(sizeof(UserPref));
    pref->uname_hash = uname_hash;
    // fill in other defaults as needed

    return pref;
}

bool create_new_account(char *email, char *uname, char *passwd, bool cloud_sync,
                        sync_job_completion_cb *on_remote_completion) {

    if (cloud_sync && !email) {
        util_log(LOG_ERROR, "email is required for cloud-enabled account!");
        return false;
    }

    uint8_t *new_uname_hash = sha_256_hash((uint8_t *)uname, strlen(uname));
    if (!util_check_ptr(new_uname_hash, "Failed to hash username"))
        return false;

    for (int i = 0; i < num_accounts; i++) {
        if (memcmp(accounts[i].uname_hash, new_uname_hash, HASH_LEN) == 0) {
            free(new_uname_hash);
            util_log(LOG_ERROR, "Duplicate username");
            return false;
        }
    }

    uint8_t *new_passwd_hash = ec_malloc(HASH_LEN + SALT_LEN);

    if (!hash_pw(passwd, new_passwd_hash, HASH_LEN + SALT_LEN)) {
        util_log(LOG_ERROR, "Failed to hash new password");
        free(new_uname_hash);
        free(new_passwd_hash);
        return false;
    }

    num_accounts++;

    accounts = ec_realloc(accounts, sizeof(Account) * num_accounts);
    if (!accounts) {
        num_accounts--;
        free(new_uname_hash);
        free(new_passwd_hash);
        util_log(LOG_ERROR, "Failed to expand accounts array");
        return false;
    }

    sodium_memzero(&accounts[num_accounts - 1], sizeof(Account));

    memcpy(accounts[num_accounts - 1].uname_hash, new_uname_hash, HASH_LEN);
    memcpy(accounts[num_accounts - 1].passwd_hash, new_passwd_hash, HASH_LEN + SALT_LEN);
    randombytes_buf(accounts[num_accounts - 1].recovery_key, RK_LEN);
    randombytes_buf(&accounts[num_accounts - 1].auth_seed_id, sizeof(uint64_t));
    if (accounts[num_accounts - 1].auth_seed_id < 2)
        accounts[num_accounts - 1].auth_seed_id += 2;
    randombytes_buf(accounts[num_accounts - 1].salt, SALT_LEN);

    if (email) {
        accounts[num_accounts - 1].email     = strdup(email);
        accounts[num_accounts - 1].email_len = strlen(email);
    }

    if (!save_accounts()) {
        util_log(LOG_ERROR, "Failed to save new account!");
        free(new_uname_hash);
        free(new_passwd_hash);
        return false;
    }

    if (load_keys(&keys, passwd, accounts[num_accounts - 1].salt, accounts[num_accounts - 1].auth_seed_id)) {
        util_log(LOG_ERROR, "Failed to derive vault & authentication keys!");
        free(new_uname_hash);
        free(new_passwd_hash);
        sodium_memzero(passwd, strlen(passwd));
        return false;
    }

#ifndef NO_CLOUD

    CreateAccArgs *cacc_args = ec_calloc(1, sizeof(CreateAccArgs));
    cacc_args->email         = email;
    cacc_args->username_hash = new_uname_hash;
    cacc_args->password_hash = new_passwd_hash;
    cacc_args->rk            = accounts[num_accounts - 1].recovery_key;
    cacc_args->salt          = accounts[num_accounts - 1].salt;
    cacc_args->auth_seed_id  = accounts[num_accounts - 1].auth_seed_id;

    if (!auth_get_public_key(keys.auth_keys, &cacc_args->auth_pk)) {
        util_log(LOG_ERROR, "Failed to retrieve auth_pk from keys struct!");
        free(cacc_args);
        return false;
    }

    SyncJob cacc_job = {.type = CREATE_ACC_JOB, .args = cacc_args, .on_completion = on_remote_completion};
    remote_add_job(&cacc_job);

#endif

    username = strdup(uname);

    char *vault_path = storage_get_user_vault_path(uname);

    if (!storage_write_vault(vault_path, NULL, 0, accounts[num_accounts - 1].salt)) {
        util_log(LOG_ERROR, "Failed to initialize user vault!");
        free(vault_path);
        return false;
    }

    free(vault_path);

    util_log(LOG_INFO, "Created new account & vault; saved to accounts.bin");

    return true;
}

#ifndef NO_CLOUD

int storage_finish_account_creation(CreateAccRet *args) {

    if (!username) {
        util_log(LOG_ERROR, "storage_finish_account_creation called with no username set!");
        return 1;
    }

    if (args->tmstmp < 500 || !args->token_b64) {
        util_log(LOG_ERROR, "Invalid arguments passed to storage_finish_account_creation!");
        return 2;
    }

    uint8_t *uname_hash = sha_256_hash((uint8_t *)username, strlen(username));
    if (!uname_hash) {
        util_log(LOG_ERROR, "Failed to hash username to find account!");
        return 3;
    }

    Account *acc = NULL;

    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, UNAME_HASH_LEN)) {
            acc = &accounts[i];
            break;
        }
    }

    if (!acc) {
        util_log(LOG_ERROR, "Failed to find account given username %s!", username);
        return 4;
    }

    acc->server_last_modified = (int64_t)args->tmstmp;

    int      token_len;
    uint8_t *token = b64_decode(args->token_b64, &token_len);

    if (!token || token_len != TOKEN_LEN) {
        util_log(LOG_ERROR, "Failed to decode base64 token!");
        if (token) {
            sodium_memzero(token, token_len);
            free(token);
        }
        return 5;
    }

    uint8_t tag[TAG_LEN];
    uint8_t e_token[TOKEN_LEN];
    uint8_t nonce[NONCE_LEN];
    randombytes_buf(nonce, NONCE_LEN);
    int e_token_len = aes_gcm_encrypt(token, TOKEN_LEN, keys.vault_key, nonce, NONCE_LEN, e_token, tag);

    sodium_memzero(token, TOKEN_LEN);
    free(token);

    if (e_token_len != TOKEN_LEN) {
        util_log(LOG_ERROR, "Failed to encrypt token for storage!");
        return 6;
    }

    memcpy(accounts[num_accounts - 1].e_token, nonce, NONCE_LEN);
    memcpy(accounts[num_accounts - 1].e_token + NONCE_LEN, tag, TAG_LEN);
    memcpy(accounts[num_accounts - 1].e_token + NONCE_LEN + TAG_LEN, e_token, TOKEN_LEN);

    if (!save_accounts()) {
        util_log(LOG_ERROR, "Failed to save new token to accounts file!");
        return 7;
    }

    return 0;
}

int storage_finish_cacc_code(int code, sync_job_completion_cb *on_completion) {

    if (!username) {
        util_log(LOG_ERROR, "storage_finish_cacc_code called with no username set!");
        return 1;
    }

    if (code > 999999) {
        util_log(LOG_ERROR, "Invalid verification code! (must be between 0 and 999999)");
        return 2;
    }

    uint8_t *uname_hash = sha_256_hash((uint8_t *)username, strlen(username));
    if (!uname_hash) {
        util_log(LOG_ERROR, "Failed to hash username to find account!");
        return 3;
    }

    for (int i = 0; i < num_accounts; i++)
        if (!memcmp(accounts[i].uname_hash, uname_hash, UNAME_HASH_LEN)) {
            free(uname_hash);

            FinCreateAccArgs *fin_args = ec_calloc(1, sizeof(FinCreateAccArgs));
            fin_args->email            = accounts[i].email;
            fin_args->code             = code;

            SyncJob fin_job = {.type = FIN_CREATE_ACC_JOB, .args = fin_args, .on_completion = on_completion};
            remote_add_job(&fin_job);

            return 0;
        }

    util_log(LOG_ERROR, "No account found for user %s!", username);
    return 4;
}

int storage_update_user_email(uint8_t *uname_hash, char *new_email) {

    if (!uname_hash || !new_email) {
        util_log(LOG_ERROR, "Null args passed to storage_update_user_email!");
        return 1;
    }

    Account *acc = NULL;

    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, UNAME_HASH_LEN)) {
            acc = &accounts[i];
            break;
        }
    }

    if (!acc) {
        util_log(LOG_ERROR, "Failed to find account from provided uname hash!");
        return 2;
    }

    free(acc->email);
    acc->email     = new_email;
    acc->email_len = strlen(new_email);

    if (!save_accounts()) {
        util_log(LOG_ERROR, "Failed to save updated accounts!");
        return 3;
    }

    return 0;
}

#endif

static bool delete_user_data(char *uname) {
    char *vault_path = storage_get_user_vault_path(uname);
    if (!util_check_ptr(vault_path, "Failed to get user vault path"))
        return false;

    GFile *vault = g_file_new_for_path(vault_path);
    free(vault_path);
    GError *err;
    if (!g_file_delete(vault, NULL, &err)) {
        util_log(LOG_ERROR, "Failed to delete user vault");
        g_object_unref(vault);
        return false;
    }

    g_object_unref(vault);

    char *uname_hash = hash_uname(uname);
    if (!util_check_ptr(uname_hash, "Failed to hash username for preferences lookup"))
        return false;

    UserPref *prefs     = NULL;
    int       num_prefs = storage_read_prefs(&prefs);
    if (num_prefs < 0) {
        util_log(LOG_ERROR, "Failed to load user preferences");
        free(uname_hash);
        return false;
    }

    for (int i = 0; i < num_prefs; i++)
        if (!strcmp(prefs[i].uname_hash, uname_hash)) {
            free(prefs[i].uname_hash);
            free(uname_hash);
            for (int j = i; j < num_prefs - 1; j++)
                prefs[j] = prefs[j + 1];

            prefs = ec_realloc(prefs, --num_prefs * sizeof(UserPref));
            if (!prefs)
                return false;
            storage_save_prefs(prefs, num_prefs);
            return true;
        }

    util_log(LOG_DEBUG, "No preferences found for user %s", uname);
    return true;
}

#ifndef NO_CLOUD

int storage_cancel_cacc() {

    if (!username) {
        util_log(LOG_ERROR, "storage_cancel_cacc called with no username set!");
        return 1;
    }

    if (!delete_user_data(username)) {
        util_log(LOG_ERROR, "Failed to delete user data while cleaning up partially-created account!");
        return 2;
    }

    uint8_t *uname_hash = sha_256_hash((uint8_t *)username, strlen(username));
    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, HASH_LEN)) {
            free(uname_hash);

            for (int j = i; j < num_accounts - 1; j++)
                accounts[j] = accounts[j + 1];

            num_accounts--;
            accounts = ec_realloc(accounts, sizeof(Account) * num_accounts);
            if (!accounts)
                return 3;

            if (!save_accounts()) {
                util_log(LOG_ERROR, "Failed to remove account from file!");
                return 4;
            }
            return 0;
        }
    }

    free(uname_hash);
    util_log(LOG_FATAL, "Could not find user account to delete");
    return 5;
}

#endif

bool storage_delete_account(char *uname) {

    // DEPRECATED
    // #ifndef NO_CLOUD

    //     if (!try_pwmngr_connect()) {
    //         util_log(LOG_ERROR, "Failed to connect to remote server!");
    //         return false;
    //     }

    //     Account *acc          = get_account(uname);
    //     uint8_t *salt         = NULL;
    //     uint64_t auth_seed_id = 0;

    //     int64_t tmp = acc->server_last_modified;

    //     int acc_info_res = remote_get_account_info(acc->email, &tmp, &salt, &auth_seed_id, NULL);

    //     acc->server_last_modified = tmp;

    //     if (!acc_info_res) {
    //         // make sure vault is synced (with new salt), then
    //         // memcpy(acc->salt, salt, SALT_LEN);
    //         // acc->auth_seed_id = auth_seed_id;
    //         // key change required
    //         return false; // TODO:
    //     } else if (acc_info_res != E_CLIENTUPTODATE) {
    //         util_log(LOG_ERROR, "Failed to get remote account info! (call returned %d)", acc_info_res);
    //         pwmngr_disconnect();
    //         return false;
    //     } // else: already up to date

    //     int res = remote_delete_account(acc->email, token_b64);
    //     if (res == E_INTERNALERR) {
    //         util_log(LOG_WARN, "Server returned E_INTERNALERR; retrying request...");
    //         res = remote_delete_account(acc->email, token_b64);
    //     }

    //     if (res == E_INVALIDTOKEN || res == E_EXPIREDTOKEN) {

    //         free(token_b64);
    //         token_b64    = NULL;
    //         int auth_res = remote_auth(acc->email, keys.auth_sk, &token_b64);
    //         if (auth_res) {
    //             util_log(LOG_ERROR, "Failed to authenticate with server! (code %d)", auth_res);
    //             pwmngr_disconnect();
    //             return false;
    //         }

    //         if (!save_token()) {
    //             util_log(LOG_ERROR, "Failed to save new token!");
    //             pwmngr_disconnect();
    //             return false;
    //         }

    //         res = remote_delete_account(acc->email, token_b64);
    //         if (res == E_INTERNALERR) {
    //             util_log(LOG_WARN, "Server returned E_INTERNALERR; retrying request...");
    //             res = remote_delete_account(acc->email, token_b64);
    //         }
    //     }

    //     pwmngr_disconnect();

    //     if (res < 0) {
    //         util_log(LOG_ERROR, "Failed to delete remote account! (call returned %d)", res);
    //         return false;
    //     }

    //     if (res) { // at this point, all recoverable errors have been handled
    //         util_log(LOG_ERROR, "Failed to delete remote account! (code %d)", res);
    //         return false;
    //     }

    // #endif

    // delete data
    if (!delete_user_data(uname)) {
        util_log(LOG_ERROR, "Failed to delete user data");
        return false;
    }

    // remove entry from accounts.json
    uint8_t *uname_hash = sha_256_hash((uint8_t *)uname, strlen(uname));
    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, HASH_LEN)) {
            free(uname_hash);

            for (int j = i; j < num_accounts - 1; j++)
                accounts[j] = accounts[j + 1];

            num_accounts--;
            accounts = ec_realloc(accounts, sizeof(Account) * num_accounts);
            if (!accounts)
                return false;

            if (!save_accounts()) {
                util_log(LOG_ERROR, "Failed to remove account from file!");
                return false;
            }
            return true;
        }
    }

    free(uname_hash);
    util_log(LOG_FATAL, "Could not find user account to delete");
    return false;
}

// Expects account has already been verified before calling
bool storage_change_passwd(char *uname, char *new_pass) {

    uint8_t *uname_hash = sha_256_hash((uint8_t *)uname, strlen(uname));
    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, HASH_LEN)) {
            free(uname_hash);
            uint8_t *new_passwd_hash = ec_malloc(HASH_LEN + SALT_LEN);
            if (!hash_pw(new_pass, new_passwd_hash, HASH_LEN + SALT_LEN)) {
                free(new_passwd_hash);
                util_log(LOG_FATAL, "Failed to hash password");
                return false;
            }

            memcpy(accounts[i].passwd_hash, new_passwd_hash, HASH_LEN + SALT_LEN);
            free(new_passwd_hash);
            randombytes_buf(accounts[i].salt, SALT_LEN);
            randombytes_buf(accounts[i].recovery_key, RK_LEN);
            randombytes_buf(&accounts[i].auth_seed_id, sizeof(uint64_t));
            if (accounts[i].auth_seed_id < 2)
                accounts[i].auth_seed_id += 2;
            if (!save_accounts()) {
                util_log(LOG_ERROR, "Failed to save modified account to file!");
                return false;
            }

            sodium_memzero(&keys, sizeof(keys));
            if (load_keys(&keys, new_pass, accounts[i].salt, accounts[i].auth_seed_id)) {
                util_log(LOG_FATAL, "Failed to load new keys!");
                return false;
            }
            keys.set = 1;

            return storage_write_user_vault();
        }
    }

    free(uname_hash);
    util_log(LOG_FATAL, "Failed to find account with username %s in accounts array", uname);
    return false;
}

static void on_fin_sync_account_complete(const int ret_val, const char *msg, void *args) {

    X(msg);

    switch (ret_val) {

    case E_JOBQUEUEFULL:

        g_idle_add(show_warning, "Job queue full! Please try again");
        break;

    case E_AUTHFAILED:

        g_idle_add(show_warning, "Failed to authenticate with server!");
        break;

    case -1:

        g_idle_add(show_warning, "Failed to connect to server!");
        break;

    case 0: // ok

        FinSyncAccRet *fin_ret = (FinSyncAccRet *)args;

        if (memcmp(fin_ret->acc->salt, fin_ret->salt, SALT_LEN)) {
            // error; should have already been synced by first request
            // FIXME: possible race condition in this whole setup between the two requests

            g_idle_add(show_warning, "Server returned different salt value from the first response!");
            break;
        }

        uint8_t *curr_pk = NULL;
        if (!auth_get_public_key(keys.auth_keys, &curr_pk) || !curr_pk) {
            g_idle_add(show_warning, "Failed to get public authentication key from keyring!");
            break;
        }

        if (memcmp(fin_ret->auth_pk, curr_pk, AUTH_PK_LEN)) {
            free(curr_pk);
            g_idle_add(
                show_warning,
                "Server returned inconsistent public authentication key! (key differs from locally derived value)");
            break;
        }
        free(curr_pk);

        fin_ret->acc->server_last_modified = fin_ret->tmstmp;

        uint8_t old_uname_hash[UNAME_HASH_LEN]   = {0};
        uint8_t old_passwd_hash[PASSWD_HASH_LEN] = {0};
        memcpy(old_uname_hash, fin_ret->acc->uname_hash, UNAME_HASH_LEN);
        memcpy(old_passwd_hash, fin_ret->acc->passwd_hash, PASSWD_HASH_LEN);

        memcpy(fin_ret->acc->uname_hash, fin_ret->uname_hash, UNAME_HASH_LEN);
        memcpy(fin_ret->acc->passwd_hash, fin_ret->passwd_hash, PASSWD_HASH_LEN);

        if (!save_accounts()) {
            g_idle_add(show_warning, "Failed to save accounts to disk!");
            break;
        }

        if (memcmp(fin_ret->uname_hash, old_uname_hash, UNAME_HASH_LEN) ||
            memcmp(fin_ret->passwd_hash, old_passwd_hash, PASSWD_HASH_LEN)) {
            g_idle_add(login_reverify_passwd, NULL);
        } else
            g_idle_add(open_mainwin, NULL);

        break;

    case 1: // E_CLIENTUPTODATE; bug

        g_idle_add(show_warning, "Server reports client is up-to-date, but the first request showed it was not!");
        break;

    case -2: // failed

        g_idle_add(show_warning, "Request failed (unhandled error)");
        break;

    default:

        g_idle_add(show_warning, "Invalid return value passed to fin_syncacc callback");
        break;
    }
}

static void on_sync_account_info_complete(const int ret_val, const char *msg, void *args) {

    X(msg);

    switch (ret_val) {

    case E_JOBQUEUEFULL: // job queue full

        g_idle_add(show_warning, "Job queue full! Please try again");
        break;

    case -1:

        g_idle_add(show_warning, "Failed to connect to server!");
        break;

    case 0: // ok; sync needed

        SyncAccInfoRet *ret_args = (SyncAccInfoRet *)args;

        ret_args->acc->auth_seed_id = ret_args->auth_seed_id;
        memcpy(ret_args->acc->recovery_key, ret_args->rk, RK_LEN);
        memcpy(ret_args->acc->salt, ret_args->salt, SALT_LEN);

        if (!save_accounts()) {
            g_idle_add(show_warning, "Failed to save accounts to disk!");
            break;
        }

        sodium_memzero(&keys, sizeof(keys));
        if (load_keys(&keys, ret_args->passwd, ret_args->acc->salt, ret_args->acc->auth_seed_id)) {
            g_idle_add(show_warning, "Failed to load keys!");
            break;
        }
        keys.set = 1;
        sodium_memzero(ret_args->passwd, strlen(ret_args->passwd));

        if (!storage_read_user_vault()) {
            g_idle_add(show_warning, "Failed to load user vault!");
            break;
        }

        curr_prefs = get_user_prefs(ret_args->uname);
        if (!curr_prefs) {
            util_log(LOG_FATAL, "Failed to load user preferences!");
            break;
        }

        FinSyncAccArgs *fin_sync_acc_args = ec_calloc(1, sizeof(FinSyncAccArgs));
        fin_sync_acc_args->acc            = ret_args->acc;
        fin_sync_acc_args->email          = ret_args->email;
        fin_sync_acc_args->auth_keys      = keys.auth_keys;

        SyncJob fin_sync_acc_job = {
            .type = FIN_SYNC_ACCOUNT_JOB, .args = fin_sync_acc_args, .on_completion = on_fin_sync_account_complete};

        remote_add_job(&fin_sync_acc_job);

        break;

    case 1: // ok; up-to-date

        sodium_memzero(&keys, sizeof(keys));
        if (load_keys(&keys, ((SyncAccInfoRet *)args)->passwd, ((SyncAccInfoRet *)args)->acc->salt,
                      ((SyncAccInfoRet *)args)->acc->auth_seed_id)) {
            util_log(LOG_ERROR, "Failed to load keys!");
            break;
        }
        keys.set = 1;
        sodium_memzero(((SyncAccInfoRet *)args)->passwd, strlen(((SyncAccInfoRet *)args)->passwd));

        if (!storage_read_user_vault()) {
            util_log(LOG_ERROR, "Failed to load user vault!");
            break;
        }

        curr_prefs = get_user_prefs(((SyncAccInfoRet *)args)->uname);
        if (!curr_prefs) {
            util_log(LOG_FATAL, "Failed to load user preferences!");
            break;
        }

        g_idle_add(open_mainwin, NULL);

        break;

    case -2:

        g_idle_add(show_warning, "Account sync request failed!");
        break;

    default:

        g_idle_add(show_warning, "Unknown return value passed to syncacc callback!");
        break;
    }
}

// syncs the user's account with the server on login; loads keys
int storage_login(char *uname, char *passwd) {

    if (keys.set) {
        util_log(LOG_WARN, "storage_login called while keys are already set!");
        return -1;
    }

    Account *acc = get_account(uname);
    if (!acc) {
        util_log(LOG_ERROR, "Failed to fetch account from username!");
        return -2;
    }

#ifndef NO_CLOUD

    uint8_t null_tok[60] = {0};

    if (memcmp(acc->e_token, null_tok, E_TOKEN_LEN)) {

        // temporarily load keys (to decrypt token)
        sodium_memzero(&keys, sizeof(keys));
        if (load_keys(&keys, passwd, acc->salt, acc->auth_seed_id)) {
            util_log(LOG_ERROR, "Failed to load keys!");
            return -3;
        }
        keys.set = 1;

        uint8_t token[TOKEN_LEN];

        int token_len = aes_gcm_decrypt(acc->e_token + NONCE_LEN + TAG_LEN, TOKEN_LEN, keys.vault_key, acc->e_token,
                                        NONCE_LEN, acc->e_token + NONCE_LEN, token);

        sodium_memzero(&keys, sizeof(keys));

        if (token_len != TOKEN_LEN) {
            util_log(LOG_ERROR, "Failed to decrypt stored token!");
            return -4;
        }

        if (token_b64)
            free(token_b64);

        token_b64 = b64_encode(token, TOKEN_LEN);
    }

    SyncAccInfoArgs *sync_info_args = ec_calloc(1, sizeof(SyncAccInfoArgs));
    sync_info_args->email           = acc->email;
    sync_info_args->tmstmp          = acc->server_last_modified;
    sync_info_args->uname           = uname;
    sync_info_args->passwd          = passwd; // wiped later
    sync_info_args->acc             = acc;

    SyncJob sync_acc_job = {
        .type = SYNC_ACCOUNT_INFO_JOB, .args = sync_info_args, .on_completion = on_sync_account_info_complete};

    remote_add_job(&sync_acc_job);

    return 0;

#else
    sodium_memzero(&keys, sizeof(keys));
    if (load_keys(&keys, passwd, acc->salt, acc->auth_seed_id)) {
        util_log(LOG_ERROR, "Failed to load keys!");
        return -5;
    }
    keys.set = 1;
    sodium_memzero(passwd, strlen(passwd));

    if (!storage_read_user_vault()) {
        util_log(LOG_ERROR, "Failed to load user vault!");
        return -6;
    }

    curr_prefs = get_user_prefs(uname);
    if (!curr_prefs) {
        util_log(LOG_FATAL, "Failed to load user preferences!");
        return -7;
    }

    return !storage_write_user_vault(); // reencrypt vault with new keys/salt if necessary
#endif
}

void wipe_keys() {
    sodium_memzero(&keys, sizeof(keys));
}

uint8_t *get_user_salt() {

    if (!username) {
        util_log(LOG_ERROR, "get_user_salt called with no username set!");
        return NULL;
    }

    uint8_t *uname_hash = sha_256_hash((uint8_t *)username, strlen(username));
    if (!uname_hash) {
        util_log(LOG_ERROR, "Failed to hash username! (OOM)");
        return false;
    }
    for (int i = 0; i < num_accounts; i++) {
        if (!memcmp(accounts[i].uname_hash, uname_hash, HASH_LEN)) {
            free(uname_hash);
            return accounts[i].salt;
        }
    }

    free(uname_hash);
    util_log(LOG_ERROR, "Failed to find account with username %s in accounts array", username);
    return false;
}

char *storage_get_user_vault_path(char *uname) {

    if (!util_check_ptr(uname, "Failed to build path to user vault: uname is NULL"))
        return NULL;

    char *uname_hash = hash_uname(uname);
    if (!util_check_ptr(uname_hash, "Failed to hash username"))
        return NULL;

    char *app_dir = util_get_app_dir();
    if (!util_check_ptr(app_dir, "Failed to get app dir")) {
        free(uname_hash);
        return NULL;
    }

    int   path_len = strlen(app_dir) + strlen("vaults") + 1 + strlen(uname_hash) + strlen(".pwmngr") + 1;
    char *path     = ec_malloc(path_len);
    sprintf(path, "%svaults%c%s.pwmngr", app_dir, PATH_SEPARATOR, uname_hash);
    free(app_dir);
    free(uname_hash);
    return path;
}

/*
 * yes, this has duplicate logic, but it makes more since for this to be
 * in its own function, since the others return a PasswdEntry array built
 * directly from json, and it would be more complicated to make them work
 * off a function that just returns raw json
 */
int storage_dump_json(char *vault, char **out, uint8_t *key, bool pretty) {
    FILE *fp = fopen(vault, "rb");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open vault");
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (fsize <= (int64_t)HEADER_LEN) {
        util_log(LOG_ERROR, "Vault is too small to contain any data!");
        return -2;
    }

    uint8_t *vault_buf = ec_malloc(fsize);
    ec_fread(vault_buf, 1, fsize, fp);
    fclose(fp);

    VaultHeader *hdr = ec_malloc(HEADER_LEN);
    memcpy(hdr, vault_buf, HEADER_LEN);

    if (memcmp(hdr->magic, VAULT_MAGIC, 6)) { // invalid magic
        util_log(LOG_FATAL, "Invalid file format! (wrong magic bytes)");
        free(vault_buf);
        return -3;
    }

    if (hdr->version != VAULT_SCHEMA_VERSION) {
        util_log(LOG_FATAL, "Invalid file format! (wrong version)");
        free(vault_buf);
        return -4;
    }

    uint8_t *hash = sha_256_hash(vault_buf + 10 + HASH_LEN, fsize - 10 - HASH_LEN);
    if (!util_check_ptr(hash, "Failed to hash vault data!")) {
        free(vault_buf);
        return -5;
    }

    if (memcmp(hdr->hash, hash, HASH_LEN)) {
        util_log(LOG_FATAL, "Could not verify vault integrity; hashes do not match!");
        free(hash);
        free(vault_buf);
        return -6;
    }

    free(hash);

    uint8_t *ciphertext = vault_buf + HEADER_LEN;

    if (key == NULL) {
        if (!keys.set) {
            util_log(LOG_ERROR, "storage_dump_json called with no keys provided/set!");
            free(vault_buf);
            return -7;
        }
        key = keys.vault_key;
    }

    uint8_t *plaintext = ec_malloc(hdr->ciphertext_len + 1);

    int plaintext_len =
        aes_gcm_decrypt(ciphertext, hdr->ciphertext_len, key, hdr->nonce, NONCE_LEN, hdr->tag, plaintext);
    plaintext[plaintext_len] = 0;

    free(vault_buf);
    if (plaintext_len < 0) {
        util_log(LOG_ERROR, "Vault decryption failed (wrong password/corrupted vault)");
        free(plaintext);
        return -8;
    }

    if (pretty) {
        cJSON *root = cJSON_Parse((char *)plaintext);

        if (!root) {
            util_log(LOG_ERROR, "Failed to parse JSON string");
            free(plaintext);
            return -9;
        }

        *out = cJSON_Print(root);
        cJSON_Delete(root);
        free(plaintext);
        return strlen(*out);
    }

    *out = (char *)plaintext;
    return plaintext_len;
}

bool encrypt_entries(PasswdEntry *entries, int num_entries, uint8_t **ciphertext, int *ciphertext_len, uint8_t **nonce,
                     uint8_t **tag) {
    cJSON *root        = cJSON_CreateObject();
    cJSON *entries_arr = cJSON_AddArrayToObject(root, "entries");

    for (int i = 0; i < num_entries; i++) {
        cJSON *obj = cJSON_CreateObject();
        cJSON_AddNumberToObject(obj, "id", entries[i].id);
        cJSON_AddStringToObject(obj, "service", entries[i].service);
        cJSON_AddStringToObject(obj, "username", entries[i].username);
        cJSON_AddStringToObject(obj, "password", entries[i].password);
        cJSON_AddStringToObject(obj, "notes", entries[i].notes);
        cJSON_AddItemToArray(entries_arr, obj);
    }

    char *json_data = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (!keys.set) {
        util_log(LOG_ERROR, "encrypt_entries called with no key set!");
        return false;
    }

    *nonce = ec_malloc(12);
    randombytes_buf(*nonce, 12);

    int plaintext_len = strlen(json_data);
    *ciphertext       = ec_malloc(plaintext_len + 16);
    *tag              = ec_malloc(16);

    *ciphertext_len =
        aes_gcm_encrypt((uint8_t *)json_data, plaintext_len, keys.vault_key, *nonce, 12, *ciphertext, *tag);

    free(json_data);

    if (*ciphertext_len <= 0) {
        util_log(LOG_ERROR, "Vault encryption failed");
        free(*ciphertext);
        free(*nonce);
        free(*tag);
        *ciphertext = NULL;
        *nonce      = NULL;
        *tag        = NULL;
        return false;
    }

    return true;
}

bool decrypt_entries_with_key(uint8_t *key, uint8_t *ciphertext, int ciphertext_len, uint8_t *nonce, uint8_t *tag,
                              PasswdEntry **entries, int *num_entries) {
    uint8_t *plaintext = ec_malloc(ciphertext_len + 1);

    int plaintext_len = aes_gcm_decrypt(ciphertext, ciphertext_len, key, nonce, 12, tag, plaintext);

    if (plaintext_len < 0) {
        util_log(LOG_ERROR, "Vault decryption failed (wrong password/corrupted vault)");
        free(plaintext);
        return false;
    }

    plaintext[plaintext_len] = 0;

    cJSON *root = cJSON_Parse((char *)plaintext);
    if (!root) {
        util_log(LOG_ERROR, "Failed to load json from decrypted vault.bin");
        free(plaintext);
        return false;
    }

    cJSON *entries_array = cJSON_GetObjectItemCaseSensitive(root, "entries");
    if (!entries_array) {
        util_log(LOG_ERROR, "decrypted data missing 'entries' array");
        cJSON_Delete(root);
        return false;
    }

    *num_entries = cJSON_GetArraySize(entries_array);

    *entries = ec_malloc(sizeof(PasswdEntry) * *num_entries);
    if (!entries) {
        util_log(LOG_ERROR, "malloc failed for passwdentry array");
        cJSON_Delete(root);
        return false;
    }

    for (int i = 0; i < *num_entries; i++) {
        cJSON *entry = cJSON_GetArrayItem(entries_array, i);

        int         id       = cJSON_GetNumberValue(cJSON_GetObjectItem(entry, "id"));
        const char *service  = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "service"));
        const char *username = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "username"));
        const char *password = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "password"));
        const char *notes    = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "notes"));

        (*entries)[i].id       = id;
        (*entries)[i].service  = strdup(service);
        (*entries)[i].username = strdup(username);
        (*entries)[i].password = strdup(password);
        (*entries)[i].notes    = strdup(notes);
    }

    cJSON_Delete(root);
    free(plaintext);

    return true;
}

// Uses current user's key
bool decrypt_entries(uint8_t *ciphertext, int ciphertext_len, uint8_t *nonce, uint8_t *tag, PasswdEntry **entries,
                     int *num_entries) {
    if (!keys.set) {
        util_log(LOG_ERROR, "decrypt_entries called with no key set!");
        return false;
    }

    return decrypt_entries_with_key(keys.vault_key, ciphertext, ciphertext_len, nonce, tag, entries, num_entries);
}

int storage_read_vault_with_key(char *vault_path, uint8_t *key, PasswdEntry **entries, VaultHeader **hdr) {
    FILE *fp = fopen(vault_path, "rb");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open vault");
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (fsize <= (int64_t)HEADER_LEN) {
        util_log(LOG_ERROR, "Vault is too small to contain any data!");
        return -2;
    }

    uint8_t *vault_buf = ec_malloc(fsize);
    ec_fread(vault_buf, 1, fsize, fp);
    fclose(fp);

    *hdr = ec_malloc(HEADER_LEN);
    memcpy(*hdr, vault_buf, HEADER_LEN);

    if (memcmp((*hdr)->magic, VAULT_MAGIC, 6)) { // invalid magic
        util_log(LOG_FATAL, "Invalid file format! (wrong magic bytes)");
        free(vault_buf);
        return -3;
    }

    if ((*hdr)->version != VAULT_SCHEMA_VERSION) {
        util_log(LOG_FATAL, "Invalid file format! (wrong version)");
        free(vault_buf);
        return -4;
    }

    uint8_t *hash = sha_256_hash(vault_buf + 10 + HASH_LEN, fsize - 10 - HASH_LEN);
    if (!util_check_ptr(hash, "Failed to hash vault data!")) {
        free(vault_buf);
        return -5;
    }

    if (memcmp((*hdr)->hash, hash, HASH_LEN)) {
        util_log(LOG_FATAL, "Could not verify vault integrity; hashes do not match!");
        free(hash);
        free(vault_buf);
        return -6;
    }

    free(hash);

    uint8_t *ciphertext  = vault_buf + HEADER_LEN;
    int      num_entries = -8;

    if (key == NULL) {
        if (!keys.set) {
            util_log(LOG_ERROR, "No key provided & global keys not set!");
            free(vault_buf);
            return -7;
        }
        key = keys.vault_key;
    }

    if (!decrypt_entries_with_key(key, ciphertext, (*hdr)->ciphertext_len, (*hdr)->nonce, (*hdr)->tag, entries,
                                  &num_entries)) {
        util_log(LOG_FATAL, "Failed to decrypt entries array");
        free(vault_buf);
        return -8;
    }

    free(vault_buf);
    return num_entries;
}

int storage_read_vault(char *vault_path, PasswdEntry **entries, VaultHeader **hdr) {
    // key is autofilled with current user's key if NULL
    return storage_read_vault_with_key(vault_path, NULL, entries, hdr);
}

bool storage_read_user_vault() {

    char *vault_path = storage_get_user_vault_path(username);
    if (!util_check_ptr(vault_path, "Failed to build user vault path"))
        return false;

    VaultHeader *hdr = ec_malloc(HEADER_LEN);
    num_entries      = storage_read_vault(vault_path, &entries, &hdr);
    if (num_entries < 0) {
        util_log(LOG_ERROR, "Failed to load user vault!");
        free(hdr);
        return false;
    }

    time_t     t             = (time_t)hdr->timestamp;
    struct tm *last_modified = localtime(&t);
    char       time_buf[23];
    strftime(time_buf, sizeof(time_buf), "%m-%d-%Y at %H:%M:%S", last_modified);

    util_log(LOG_DEBUG, "Loaded %d entries from user vault; last modified %s", num_entries, time_buf);

    free(hdr);
    return true;
}

bool storage_write_vault(char *vault_path, PasswdEntry *entries, int num_entries, uint8_t *salt) {

    VaultHeader *hdr = ec_malloc(HEADER_LEN);
    memcpy(hdr->magic, VAULT_MAGIC, 6);
    hdr->version = VAULT_SCHEMA_VERSION;
    memcpy(hdr->salt, salt, SALT_LEN);
    hdr->num_entries = num_entries;

    uint8_t *ciphertext = NULL;
    uint8_t *nonce      = NULL;
    uint8_t *tag        = NULL;

    uint32_t clen = 0;
    if (!encrypt_entries(entries, num_entries, &ciphertext, (int32_t *)&clen, &nonce, &tag)) {
        util_log(LOG_ERROR, "Failed to encrypt user vault");
        free(hdr);
        return false;
    }
    hdr->ciphertext_len = clen;

    memcpy(hdr->nonce, nonce, 12);
    memcpy(hdr->tag, tag, 16);
    free(nonce);
    free(tag);

    uint8_t *write_buf = ec_malloc(HEADER_LEN + hdr->ciphertext_len);

    hdr->timestamp = time(NULL);
    memcpy(write_buf, hdr, HEADER_LEN);
    memcpy(write_buf + HEADER_LEN, ciphertext, hdr->ciphertext_len);
    free(ciphertext);

    uint8_t *hash = sha_256_hash(write_buf + 10 + HASH_LEN, HEADER_LEN + hdr->ciphertext_len - 10 - HASH_LEN);
    if (!util_check_ptr(hash, "Failed to hash vault data for writing")) {
        free(write_buf);
        free(hdr);
        return false;
    }

    memcpy(write_buf + 10, hash, HASH_LEN);
    free(hash);

    FILE *fp = fopen(vault_path, "wb");
    if (!fp) {
        util_log(LOG_ERROR, "Failed to open/create vault for writing");
        free(write_buf);
        free(hdr);
        return false;
    }

    fwrite(write_buf, 1, HEADER_LEN + hdr->ciphertext_len, fp);
    fclose(fp);
    free(hdr);

    return true;
}

bool storage_write_user_vault() {

    char *vault_path = storage_get_user_vault_path(username);
    if (!util_check_ptr(vault_path, "Failed to get user vault path"))
        return false;

    uint8_t *salt = get_user_salt();
    if (!util_check_ptr(salt, "Failed to retrieve salt")) {
        free(vault_path);
        return false;
    }

    bool res = storage_write_vault(vault_path, entries, num_entries, salt);

    free(vault_path);

    return res;
}

int storage_get_next_id() {
    int current_id = 0;
    for (int i = 0; i < num_entries; i++)
        current_id = MAX(current_id, i[entries].id); // fun c tricks with arrays :)

    // run id 'defrag' routine to consolidate ids if they have run excessively high
    if (current_id > num_entries * 3 || (num_entries > 10000 && current_id > num_entries + 200)) {
        for (int i = 0; i < num_entries; i++)
            entries[i].id = i + 1;
        storage_write_user_vault();
        return num_entries + 1;
    }

    return current_id + 1;
}

PasswdEntry *storage_get_entry(int id) {

    for (int i = 0; i < num_entries; i++)
        if (entries[i].id == id)
            return &entries[i];

    util_log(LOG_ERROR, "Failed to fetch password entry from id: invalid id");
    return NULL;
}

bool add_entry(PasswdEntry *entry) {

    for (int i = 0; i < num_entries; i++) {
        if (!strcmp(entries[i].service, entry->service)) {
            util_log(LOG_ERROR, "Duplicate service name");
            return false;
        }

        if (entries[i].id == entry->id) {
            util_log(LOG_ERROR, "Duplicate id");
            return false;
        }
    }

    num_entries++;

    if (entries)
        entries = ec_realloc(entries, sizeof(PasswdEntry) * num_entries);
    else
        entries = ec_malloc(sizeof(PasswdEntry));

    entries[num_entries - 1].id       = entry->id;
    entries[num_entries - 1].service  = strdup(entry->service);
    entries[num_entries - 1].username = strdup(entry->username);
    entries[num_entries - 1].password = strdup(entry->password);
    entries[num_entries - 1].notes    = strdup(entry->notes);

    qsort(entries, num_entries, sizeof(PasswdEntry), compare_entries_by_service);

    if (!storage_write_user_vault()) {
        util_log(LOG_ERROR, "Failed to write expanded entry list; this session will not be saved properly");
        return false;
    }

    return true;
}

bool delete_entry(int id) {

    int index = -1;
    for (int i = 0; i < num_entries; i++) {
        if (entries[i].id == id) {
            index = i;
            break;
        }
    }

    if (index < 0) {
        util_log(LOG_ERROR, "Failed to delete entry: id not found");
        return false;
    }

    wipe_mem(entries[index].service, strlen(entries[index].service));
    free(entries[index].service);
    wipe_mem(entries[index].username, strlen(entries[index].username));
    free(entries[index].username);
    wipe_mem(entries[index].password, strlen(entries[index].password));
    free(entries[index].password);
    wipe_mem(entries[index].notes, strlen(entries[index].notes));
    free(entries[index].notes);

    for (int j = index; j < num_entries - 1; j++)
        entries[j] = entries[j + 1];

    num_entries--;
    if (num_entries)
        entries = ec_realloc(entries, sizeof(PasswdEntry) * num_entries);
    else {
        free(entries);
        entries = NULL;
    }

    if (!storage_write_user_vault()) {
        util_log(LOG_ERROR, "Failed to write updated user vault");
        return false;
    }

    return true;
}

bool update_entry(int id, PasswdEntry *new_entry) {

    int index = -1;
    for (int i = 0; i < num_entries; i++) {
        if (entries[i].id == id) {
            index = i;
            continue;
        }

        if (!strcmp(entries[i].service, new_entry->service)) {
            util_log(LOG_ERROR, "Duplicate service name");
            return false;
        }
    }

    if (index < 0) {
        util_log(LOG_ERROR, "Failed to update entry: id not found");
        return false;
    }

    entries[index].service  = strdup(new_entry->service);
    entries[index].username = strdup(new_entry->username);
    entries[index].password = strdup(new_entry->password);
    entries[index].notes    = strdup(new_entry->notes);

    qsort(entries, num_entries, sizeof(PasswdEntry), compare_entries_by_service);

    if (!storage_write_user_vault()) {
        util_log(LOG_ERROR, "Failed to update user vault; edits will not be saved to disk");
        return false;
    }

    return true;
}

// Shred the sensitive entries array
void wipe_passwd_entries(PasswdEntry *entries, int num_entries) {
    for (int i = 0; i < num_entries; i++) {

        if (entries[i].service) {
            wipe_mem(entries[i].service, strlen(entries[i].service));
            free(entries[i].service);
            entries[i].service = NULL;
        }

        if (entries[i].username) {
            wipe_mem(entries[i].username, strlen(entries[i].username));
            free(entries[i].username);
            entries[i].username = NULL;
        }

        if (entries[i].password) {
            wipe_mem(entries[i].password, strlen(entries[i].password));
            free(entries[i].password);
            entries[i].password = NULL;
        }

        if (entries[i].notes) {
            wipe_mem(entries[i].notes, strlen(entries[i].notes));
            free(entries[i].notes);
            entries[i].notes = NULL;
        }
    }

    wipe_mem(entries, sizeof(PasswdEntry) * num_entries);
    free(entries);
}
