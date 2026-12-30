#ifndef NO_CLOUD

#include "cJSON.h"
#include "crypto.h"
#include "server.h"
#include "storage.h"
#include "util.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sodium.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "remote.h"

#define MAX_JOBS 20
SyncJob         job_queue[MAX_JOBS];
int             jq_head = 0, jq_tail = 0;
pthread_cond_t  jq_cond = PTHREAD_COND_INITIALIZER;
pthread_mutex_t jq_mut  = PTHREAD_MUTEX_INITIALIZER;

static int server_fd = -1;

static SSL_CTX *ctx = NULL;
static SSL     *ssl = NULL;

void pwmngr_disconnect();
int  send_packet(uint8_t *data, int data_len, uint8_t *response_buf, int response_buf_size);

char *b64_encode(const uint8_t *input, int input_len) {
    if (!input || input_len <= 0)
        return NULL;

    int   out_len = 4 * ((input_len + 2) / 3);
    char *out     = ec_malloc(out_len + 1);

    int written  = EVP_EncodeBlock((uint8_t *)out, input, input_len);
    out[written] = '\0';

    return out;
}

uint8_t *b64_decode(const char *input, int *out_len) {
    if (!input)
        return NULL;

    int input_len = strlen(input);

    int      max_len = (input_len * 3) / 4;
    uint8_t *out     = ec_malloc(max_len);

    int written = EVP_DecodeBlock(out, (const unsigned char *)input, input_len);

    while (input_len > 0 && input[input_len - 1] == '=') {
        written--;
        input_len--;
    }

    if (out_len)
        *out_len = written;

    return out;
}

int check_response_code(cJSON *response) {
    cJSON *code = cJSON_GetObjectItem(response, "code");

    if (!code) {
        util_log(LOG_ERROR, "Invalid response from server! (no response code)");
        return -1;
    }

    int val = cJSON_GetNumberValue(code);

    // non-zero 'warning' or status codes should be handled by caller
    if (val != RESPONSE_OK && val != DATA_WAIT && val != E_VAULTUPTODATE && val != E_CLIENTUPTODATE) {
        util_log(LOG_ERROR, "Server returned code '%d'", val);

        cJSON *err;
        if ((err = cJSON_GetObjectItem(response, "err")) && cJSON_IsString(err))
            util_log(LOG_ERROR, "  %s", err->valuestring);
    }

    return val;
}

int remote_get_server_info(char **version, char **info, int *smtp);

int pwmngr_connect(const char *server_ip, uint16_t port, char *crt_path) {

    struct addrinfo  hints     = {0};
    struct addrinfo *addresses = NULL;
    struct addrinfo *addr;

    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    if (server_fd >= 0) {
        util_log(LOG_WARN, "Already connected!");
        return 0;
    }

    int res = getaddrinfo(server_ip, port_str, &hints, &addresses);

    if (res != 0) {
        util_log(LOG_ERROR, "Failed to resolve server: %s", gai_strerror(res));
        return 1;
    }

    server_fd = -1;

    for (addr = addresses; addr != NULL; addr = addr->ai_next) {
        int fd = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);

        if (fd < 0)
            continue;

        if (connect(fd, addr->ai_addr, addr->ai_addrlen) == 0) {
            server_fd = fd;
            break;
        }

        close(fd);
    }

    freeaddrinfo(addresses);

    if (server_fd < 0) {
        util_log(LOG_ERROR, "Failed to connect to server!");
        return 2;
    }

    if (!ctx) {
        ctx = SSL_CTX_new(TLS_client_method());

        if (!ctx) {
            util_log(LOG_ERROR, "Failed to create SSL context!");
            goto ctx_error;
        }

        if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
            util_log(LOG_ERROR, "Failed to require TLS 1.3!");
            goto ctx_error;
        }

        // Require post-quantum hybrid key exchange
        if (SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024") != 1) {
            util_log(LOG_ERROR, "Failed to configure PQ key exchange!");
            goto ctx_error;
        }

        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

        if (SSL_CTX_load_verify_locations(ctx, crt_path, NULL) != 1) {
            util_log(LOG_ERROR, "Failed to load CA certificate!");
            goto ctx_error;
        }

        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    }

    ssl = SSL_new(ctx);

    if (!ssl) {
        util_log(LOG_ERROR, "Failed to create SSL object!");
        goto ssl_error;
    }

    if (SSL_set_fd(ssl, server_fd) != 1) {
        util_log(LOG_ERROR, "Failed to attach socket to SSL!");
        goto ssl_error;
    }

    if (SSL_set1_host(ssl, server_ip) != 1) {
        util_log(LOG_ERROR, "Failed to configure server identity verification!");
        goto ssl_error;
    }

    struct in_addr  ipv4;
    struct in6_addr ipv6;

    if (inet_pton(AF_INET, server_ip, &ipv4) != 1 && inet_pton(AF_INET6, server_ip, &ipv6) != 1) {

        if (SSL_set_tlsext_host_name(ssl, server_ip) != 1) {
            util_log(LOG_ERROR, "Failed to configure TLS SNI!");
            goto ssl_error;
        }
    }

    if (SSL_connect(ssl) != 1) {
        util_log(LOG_ERROR, "TLS handshake failed!");
        goto ssl_error;
    }

    long verify_result = SSL_get_verify_result(ssl);

    if (verify_result != X509_V_OK) {
        util_log(LOG_ERROR, "Certificate verification failed: %s", X509_verify_cert_error_string(verify_result));
        goto ssl_error;
    }

    if (SSL_version(ssl) != TLS1_3_VERSION) {
        util_log(LOG_ERROR, "Unexpected TLS version!");
        goto ssl_error;
    }

    int         negotiated_group = SSL_get_negotiated_group(ssl);
    const char *group_name       = SSL_get0_group_name(ssl);

    if (negotiated_group <= 0 || group_name == NULL || strcmp(group_name, "SecP384r1MLKEM1024") != 0) {

        util_log(LOG_ERROR, "Unexpected TLS key-exchange group: %s", group_name ? group_name : "unknown");

        goto ssl_error;
    }

    util_log(LOG_DEBUG, "TLS 1.3 established with post-quantum key exchange: %s", group_name);

    char *version      = NULL;
    char *info         = NULL;
    int   smtp_enabled = 0;

    int server_info_res = remote_get_server_info(&version, &info, &smtp_enabled);

    if (server_info_res) {
        util_log(LOG_ERROR, "Failed to get server info! (api call returned %d)", server_info_res);
        pwmngr_disconnect();
        return 6;
    }

    if (strcmp(version, SERVER_VERSION)) {
        free(info);
        util_log(LOG_ERROR, "Server is running unsupported version! (%s)", version);
        free(version);
        pwmngr_disconnect();
        return 7;
    }

    util_log(LOG_DEBUG, "Successfully connected to server! Server info string: '%s'; SMTP verification %senabled", info,
             smtp_enabled ? "" : "not ");

    free(version);
    free(info);
    return 0;

ctx_error:
    ERR_print_errors_fp(stderr);

    SSL_CTX_free(ctx);
    ctx = NULL;

    if (server_fd >= 0) {
        close(server_fd);
        server_fd = -1;
    }

    return 3;

ssl_error:
    ERR_print_errors_fp(stderr);

    if (ssl) {
        SSL_free(ssl);
        ssl = NULL;
    }

    if (server_fd >= 0) {
        close(server_fd);
        server_fd = -1;
    }

    return 4;
}

void pwmngr_disconnect() {
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(server_fd);
    server_fd = -1;
    ssl       = NULL;
    util_log(LOG_DEBUG, "Successfully disconnected from server!");
}

int send_packet(uint8_t *data, int data_len, uint8_t *response_buf, int response_buf_size) {
    if (!ssl) {
        util_log(LOG_ERROR, "TLS not initialized (call pwmngr_connect() first)");
        return -1;
    }

    int sent = SSL_write(ssl, data, data_len);
    if (sent <= 0) {
        int err = SSL_get_error(ssl, sent);
        util_log(LOG_ERROR, "SSL_write failed: %d", err);
        return -2;
    }
    if (sent != data_len) {
        util_log(LOG_WARN, "Partial TLS write: sent %d of %d bytes", sent, data_len);
        return -3;
    }

    int received = SSL_read(ssl, response_buf, response_buf_size - 1);
    if (received <= 0) {
        int err = SSL_get_error(ssl, received);
        util_log(LOG_ERROR, "SSL_read failed: %d", err);
        return -4;
    }

    response_buf[received] = 0;

    return received;
}

int remote_get_server_info(char **version, char **info, int *smtp) {
    char *get_info_req = "GETSERVERINFO";
    char  response_buf[MAX_RESPONSE_LEN];
    int   returned =
        send_packet((uint8_t *)get_info_req, strlen(get_info_req), (uint8_t *)response_buf, sizeof(response_buf));
    if (returned <= 0) {
        util_log(LOG_ERROR, "send_packet failed!");
        return -1;
    }

    cJSON *root = cJSON_Parse(response_buf);
    if (!root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -2;
    }

    cJSON *version_j = cJSON_GetObjectItem(root, "server_version");
    cJSON *info_j    = cJSON_GetObjectItem(root, "info");
    cJSON *smtp_j    = cJSON_GetObjectItem(root, "smtp_enabled");

    if (!version_j || !info_j || !smtp_j || !cJSON_IsString(version_j) || !cJSON_IsString(info_j) ||
        !cJSON_IsBool(smtp_j)) {
        cJSON_Delete(root);
        util_log(LOG_ERROR, "Invalid server response!");
        return -2;
    }

    int code_check_res = check_response_code(root);

    if (code_check_res) {
        cJSON_Delete(root);
        return -3;
    }

    *version = strdup(version_j->valuestring);
    *info    = strdup(info_j->valuestring);
    *smtp    = smtp_j->type == cJSON_True ? 1 : 0;

    cJSON_Delete(root);

    return 0;
}

int remote_create_account(char *email, uint8_t *username_hash, uint8_t *password_hash, uint8_t *auth_pk, uint8_t *rk,
                          uint8_t *salt, uint64_t auth_seed_id, time_t *timestamp, char **token_out) {

    if (!email || !username_hash || !password_hash || !auth_pk || !rk || !salt || auth_seed_id < 2 || !timestamp ||
        !token_out) {
        util_log(LOG_ERROR, "Invalid arguments passed to remote_create_account!");
        return -1;
    }

    char *username_hash_b64 = b64_encode(username_hash, UNAME_HASH_LEN);
    if (!username_hash_b64) {
        util_log(LOG_ERROR, "Failed to encode username_hash as base64 string!");
        return -2;
    }

    char *password_hash_b64 = b64_encode(password_hash, PASSWD_HASH_LEN);
    if (!password_hash_b64) {
        free(username_hash_b64);
        util_log(LOG_ERROR, "Failed to encode password_hash as base64 string!");
        return -2;
    }

    char *auth_pk_b64 = b64_encode(auth_pk, AUTH_PK_LEN);
    if (!auth_pk_b64) {
        free(username_hash_b64);
        free(password_hash_b64);
        util_log(LOG_ERROR, "Failed to encode auth_pk as base64 string!");
        return -2;
    }

    char *rk_b64 = b64_encode(rk, RK_LEN);
    if (!rk_b64) {
        free(username_hash_b64);
        free(password_hash_b64);
        free(auth_pk_b64);
        util_log(LOG_ERROR, "Failed to encode recovery key as base64 string!");
    }

    char *salt_b64 = b64_encode(salt, SALT_LEN);
    if (!salt_b64) {
        free(username_hash_b64);
        free(password_hash_b64);
        free(auth_pk_b64);
        free(rk_b64);
        util_log(LOG_ERROR, "Failed to encode salt as base64 string!");
        return -2;
    }

    char auth_seed_id_str[17];
    u64_to_hex(auth_seed_id, auth_seed_id_str, sizeof(auth_seed_id_str));

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "request", "CREATEACCOUNT");
    cJSON_AddStringToObject(root, "email", email);
    cJSON_AddStringToObject(root, "username_hash", username_hash_b64);
    cJSON_AddStringToObject(root, "password_hash", password_hash_b64);
    cJSON_AddStringToObject(root, "auth_pk", auth_pk_b64);
    cJSON_AddStringToObject(root, "auth_seed_id", auth_seed_id_str);
    cJSON_AddStringToObject(root, "recovery_key", rk_b64);
    cJSON_AddStringToObject(root, "salt", salt_b64);

    free(username_hash_b64);
    free(password_hash_b64);
    free(auth_pk_b64);
    free(rk_b64);
    free(salt_b64);

    char    *request_j    = cJSON_PrintUnformatted(root);
    uint8_t *request_data = ec_malloc(strlen("REQUEST") + strlen(request_j) + 1);
    sprintf((char *)request_data, "REQUEST%s", request_j);
    char response[MAX_RESPONSE_LEN];
    int  response_len = send_packet(request_data, strlen((char *)request_data), (uint8_t *)response, sizeof(response));
    free(request_data);
    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send CREATEACCOUNT request! (send_packet returned %d)", response_len);
        return -1;
    }

    cJSON *response_root = cJSON_Parse(response);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -2;
    }

    int code_check_res = check_response_code(response_root);
    if (code_check_res < 0) {
        cJSON_Delete(response_root);
        return -3;
    }

    if (!code_check_res) {
        cJSON *token_obj = cJSON_GetObjectItem(response_root, "token");
        if (!token_obj || !cJSON_IsString(token_obj)) {
            util_log(LOG_ERROR, "Missing/invalid field 'token' in server response!");
            cJSON_Delete(response_root);
            return -4;
        }

        cJSON *timestamp_obj = cJSON_GetObjectItem(response_root, "last_modified");
        if (!timestamp_obj || !cJSON_IsString(timestamp_obj)) {
            util_log(LOG_ERROR, "Missing/invalid field 'timestamp' in server response!");
            cJSON_Delete(response_root);
            return -4;
        }

        *token_out = strdup(token_obj->valuestring);
        *timestamp = hex_to_u64(timestamp_obj->valuestring);
    }

    cJSON_Delete(response_root);
    return code_check_res;
}

int remote_update_account(char *current_email, char *token_b64, char *email, uint8_t *username_hash,
                          uint8_t *password_hash, uint8_t *auth_pk, uint8_t *recovery_key, uint8_t *salt,
                          uint64_t auth_seed_id, time_t *last_modified) {

    if (!current_email || !token_b64 || !auth_pk || auth_seed_id < 2) {
        util_log(LOG_ERROR, "Invalid arguments passed to remote_update_account!");
        return -1;
    }

    char *username_hash_b64 = b64_encode(username_hash, UNAME_HASH_LEN);
    if (username_hash && !username_hash_b64) {
        util_log(LOG_ERROR, "Failed to encode username_hash as base64 string!");
        return -2;
    }

    char *password_hash_b64 = b64_encode(password_hash, PASSWD_HASH_LEN);
    if (password_hash && !password_hash_b64) {
        if (username_hash_b64)
            free(username_hash_b64);
        util_log(LOG_ERROR, "Failed to encode password_hash as base64 string!");
        return -2;
    }

    char *auth_pk_b64 = b64_encode(auth_pk, AUTH_PK_LEN);
    if (!auth_pk_b64) {
        if (username_hash_b64)
            free(username_hash_b64);
        if (password_hash_b64)
            free(password_hash_b64);
        util_log(LOG_ERROR, "Failed to encode auth_pk as base64 string!");
        return -2;
    }

    char *rk_b64 = b64_encode(recovery_key, RK_LEN);
    if (recovery_key && !rk_b64) {
        if (username_hash_b64)
            free(username_hash_b64);
        if (password_hash_b64)
            free(password_hash_b64);
        free(auth_pk_b64);
        util_log(LOG_ERROR, "Failed to encode recovery key as base64 string!");
        return -2;
    }

    char *salt_b64 = b64_encode(salt, SALT_LEN);
    if (salt && !salt_b64) {
        if (username_hash_b64)
            free(username_hash_b64);
        if (password_hash_b64)
            free(password_hash_b64);
        free(auth_pk_b64);
        if (recovery_key)
            free(rk_b64);
        util_log(LOG_ERROR, "Failed to encode salt as base64 string!");
        return -2;
    }

    char auth_seed_id_str[17];
    u64_to_hex(auth_seed_id, auth_seed_id_str, sizeof(auth_seed_id_str));

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "request", "UPDATEACCOUNT");
    cJSON_AddStringToObject(root, "email", current_email);
    cJSON_AddStringToObject(root, "token", token_b64);
    if (email)
        cJSON_AddStringToObject(root, "new_email", email);
    if (username_hash_b64)
        cJSON_AddStringToObject(root, "new_username_hash", username_hash_b64);
    if (password_hash_b64)
        cJSON_AddStringToObject(root, "new_password_hash", password_hash_b64);
    cJSON_AddStringToObject(root, "new_auth_pk", auth_pk_b64);
    cJSON_AddStringToObject(root, "new_auth_seed_id", auth_seed_id_str);
    if (recovery_key)
        cJSON_AddStringToObject(root, "new_recovery_key", rk_b64);
    if (salt)
        cJSON_AddStringToObject(root, "new_salt", salt_b64);

    if (username_hash_b64)
        free(username_hash_b64);
    if (password_hash_b64)
        free(password_hash_b64);
    free(auth_pk_b64);
    if (rk_b64)
        free(rk_b64);
    if (salt)
        free(salt);

    char    *request_j    = cJSON_PrintUnformatted(root);
    uint8_t *request_data = ec_malloc(strlen("REQUEST") + strlen(request_j) + 1);
    sprintf((char *)request_data, "REQUEST%s", request_j);
    char response[MAX_RESPONSE_LEN];
    int  response_len = send_packet(request_data, strlen((char *)request_data), (uint8_t *)response, sizeof(response));
    free(request_data);
    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send UPDATEACCOUNT request! (send_packet returned %d)", response_len);
        return -1;
    }

    cJSON *response_root = cJSON_Parse(response);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -2;
    }

    int code_check_res = check_response_code(response_root);

    if (code_check_res < 0)
        return -3;

    if (!code_check_res) {
        cJSON *tmstmp_j = cJSON_GetObjectItem(response_root, "last_modified");
        if (!tmstmp_j || !cJSON_IsString(tmstmp_j)) {
            util_log(LOG_ERROR, "Server response missing timestamp!");
            return -4;
        }
        *last_modified = hex_to_u64(tmstmp_j->valuestring);
    }

    cJSON_Delete(response_root);

    return code_check_res;
}

int remote_request_code_resend(char *email, int mode, char *old_email, char *token_b64) {
    if (!email) {
        util_log(LOG_ERROR, "No email provided!");
        return -1;
    }

    if (mode && (!token_b64 || !old_email)) {
        util_log(LOG_ERROR, "Missing token/old email!");
        return -1;
    }

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "request", !mode ? "CREATEACCOUNT" : "UPDATEACCOUNT");
    if (mode) {
        cJSON_AddStringToObject(root, "email", old_email);
        cJSON_AddStringToObject(root, "token", token_b64);
        cJSON_AddStringToObject(root, "new_email", email);
    } else
        cJSON_AddStringToObject(root, "email", email);
    cJSON_AddBoolToObject(root, "request_resend", cJSON_True);

    char    *request_j    = cJSON_PrintUnformatted(root);
    uint8_t *request_data = ec_malloc(strlen("REQUEST") + strlen(request_j) + 1);
    sprintf((char *)request_data, "REQUEST%s", request_j);
    char response[MAX_RESPONSE_LEN];
    int  response_len = send_packet(request_data, strlen((char *)request_data), (uint8_t *)response, sizeof(response));
    free(request_data);
    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to resend %s request! (send_packet returned %d)",
                 !mode ? "CREATEACCOUNT" : "UPDATEACCOUNT", response_len);
        return -1;
    }

    cJSON *response_root = cJSON_Parse(response);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -2;
    }

    int code_check_res = check_response_code(response_root);
    cJSON_Delete(response_root);

    if (code_check_res == DATA_WAIT)
        return 0;

    if (code_check_res)
        return code_check_res;

    return -3; // error because server didn't return DATA_WAIT
}

int remote_finish_create_account(int verification_code, char *email, time_t *timestamp, char **token_out) {
    uint8_t *request_data = ec_malloc(strlen("DATA") + sizeof(uint32_t) + strlen(email));
    memcpy(request_data, "DATA", 4);
    memcpy(request_data + strlen("DATA"), (uint32_t *)&verification_code, sizeof(uint32_t));
    memcpy(request_data + 8, email, strlen(email));
    char response[MAX_RESPONSE_LEN];
    int response_len = send_packet(request_data, strlen("DATA") + sizeof(uint32_t) + strlen(email), (uint8_t *)response,
                                   sizeof(response));
    free(request_data);

    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send verification code for CREATEACCOUNT request! (send_packet returned %d)",
                 response_len);
        return -1;
    }

    cJSON *response_root = cJSON_Parse(response);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -2;
    }

    *timestamp = 0;

    int code_check_res = check_response_code(response_root);
    if (!code_check_res) {

        cJSON *token_obj = cJSON_GetObjectItem(response_root, "token");
        if (!token_obj || !cJSON_IsString(token_obj)) {
            util_log(LOG_ERROR, "Missing/invalid field 'token' in server response!");
            cJSON_Delete(response_root);
            return -4;
        }

        cJSON *timestamp_obj = cJSON_GetObjectItem(response_root, "last_modified");
        if (!timestamp_obj) {
            util_log(LOG_ERROR, "Missing timestamp from server response!");
            cJSON_Delete(response_root);
            return -3;
        }

        *timestamp = hex_to_u64(timestamp_obj->valuestring);
        *token_out = strdup(token_obj->valuestring);
    }
    cJSON_Delete(response_root);

    if (code_check_res < 0)
        return -4;

    return code_check_res;
}

int remote_finish_update_account(int verification_code, char *email, char *old_email, char *token_b64,
                                 time_t *timestamp) {

    int req_len = strlen("DATA") + sizeof(uint32_t) + sizeof(uint16_t) * 2 + strlen(email) + strlen(old_email);

    int      token_len;
    uint8_t *token = b64_decode(token_b64, &token_len);
    if (!token || token_len != TOKEN_LEN) {
        if (token)
            free(token);
        util_log(LOG_ERROR, "Invalid token!");
        return -1;
    }

    uint16_t email_len     = strlen(email);
    uint16_t old_email_len = strlen(old_email);

    uint8_t *request_data     = ec_malloc(req_len);
    int      written_data_len = 0;
    memcpy(request_data + written_data_len, "DATA", strlen("DATA"));
    written_data_len += strlen("DATA");
    memcpy(request_data + written_data_len, token, TOKEN_LEN);
    written_data_len += TOKEN_LEN;
    memcpy(request_data + written_data_len, (uint32_t *)&verification_code, sizeof(uint32_t));
    written_data_len += sizeof(uint32_t);
    memcpy(request_data + written_data_len, &email_len, sizeof(uint16_t));
    written_data_len += sizeof(uint16_t);
    memcpy(request_data + written_data_len, email, email_len);
    written_data_len += email_len;
    memcpy(request_data + written_data_len, &old_email_len, sizeof(uint16_t));
    written_data_len += sizeof(uint16_t);
    memcpy(request_data + written_data_len, old_email, old_email_len);
    written_data_len += old_email_len;

    if (req_len != written_data_len) {
        free(request_data);
        util_log(LOG_ERROR, "Invalid data length! (bug)");
        return -2;
    }

    char response[MAX_RESPONSE_LEN];
    int  response_len = send_packet(request_data, written_data_len, (uint8_t *)response, sizeof(response));
    free(request_data);

    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send verification code for CREATEACCOUNT request! (send_packet returned %d)",
                 response_len);
        return -3;
    }

    cJSON *response_root = cJSON_Parse(response);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -4;
    }

    int code_check_res = check_response_code(response_root);
    if (!code_check_res) {

        cJSON *timestamp_obj = cJSON_GetObjectItem(response_root, "last_modified");
        if (!timestamp_obj) {
            util_log(LOG_ERROR, "Missing timestamp from server response!");
            cJSON_Delete(response_root);
            return -5;
        }

        *timestamp = hex_to_u64(timestamp_obj->valuestring);
    }
    cJSON_Delete(response_root);

    if (code_check_res < 0)
        return -6;

    return code_check_res;
}

int remote_auth(char *email, EVP_PKEY *auth_keys, char **token_out) {

    if (!email || !strlen(email) || !auth_keys || !token_out) {
        util_log(LOG_ERROR, "Missing email/auth_keys");
        return -1;
    }

    cJSON *auth_req_j = cJSON_CreateObject();
    cJSON_AddStringToObject(auth_req_j, "request", "AUTH");
    cJSON_AddStringToObject(auth_req_j, "email", email);

    char *auth_req_str = cJSON_PrintUnformatted(auth_req_j);
    cJSON_Delete(auth_req_j);

    char *auth_req_buf = ec_malloc(strlen("REQUEST") + strlen(auth_req_str) + 1);

    auth_req_buf[strlen("REQUEST") + strlen(auth_req_str)] = 0;
    sprintf(auth_req_buf, "REQUEST%s", auth_req_str);
    free(auth_req_str);

    char auth_req_response[MAX_RESPONSE_LEN];
    int  response_len = send_packet((uint8_t *)auth_req_buf, strlen(auth_req_buf), (uint8_t *)auth_req_response,
                                    sizeof(auth_req_response));
    free(auth_req_buf);
    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send AUTH request! (send_packet returned %d)", response_len);
        return -2;
    }

    cJSON *auth_req_response_j = cJSON_Parse(auth_req_response);
    if (!auth_req_response_j) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -3;
    }

    int code_check_res = check_response_code(auth_req_response_j);

    if (code_check_res != DATA_WAIT) {
        cJSON_Delete(auth_req_response_j);
        util_log(LOG_ERROR, "Unexpected response from server!");
        return -4;
    }

    cJSON *challenge_obj = cJSON_GetObjectItem(auth_req_response_j, "challenge");
    char  *challenge_b64 = NULL;
    if (!challenge_obj || !cJSON_IsString(challenge_obj) ||
        !strlen((challenge_b64 = cJSON_GetStringValue(challenge_obj)))) {
        cJSON_Delete(auth_req_response_j);
        util_log(LOG_ERROR, "Server response did not contain challenge!");
        return -5;
    }

    int      challenge_len;
    uint8_t *challenge = b64_decode(challenge_b64, &challenge_len);
    cJSON_Delete(auth_req_response_j);
    if (!challenge || challenge_len != CHALLENGE_LEN) {
        if (challenge)
            free(challenge);
        util_log(LOG_ERROR, "Failed to decode challenge!");
        return -6;
    }

    uint8_t sig[SIGNATURE_LEN];
    auth_sign_challenge(auth_keys, challenge, sig);

    uint8_t *auth_fin_data = ec_malloc(strlen("DATA") + SIGNATURE_LEN + strlen(email));
    memcpy(auth_fin_data, "DATA", 4);
    memcpy(auth_fin_data + strlen("DATA"), sig, SIGNATURE_LEN);
    memcpy(auth_fin_data + 4 + SIGNATURE_LEN, email, strlen(email));

    char auth_fin_response[MAX_RESPONSE_LEN];
    int  fin_response_len = send_packet(auth_fin_data, strlen("DATA") + SIGNATURE_LEN + strlen(email),
                                        (uint8_t *)auth_fin_response, sizeof(auth_fin_response));
    free(auth_fin_data);

    if (fin_response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send challenge signature for AUTH request! (send_packet returned %d)",
                 fin_response_len);
        return -7;
    }

    cJSON *auth_fin_response_j = cJSON_Parse(auth_fin_response);
    if (!auth_fin_response_j) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -8;
    }

    int fin_code_check_res = check_response_code(auth_fin_response_j);

    if (fin_code_check_res) {
        cJSON_Delete(auth_fin_response_j);
        return -9;
    }

    cJSON *token_obj = cJSON_GetObjectItem(auth_fin_response_j, "token");
    if (!token_obj || !cJSON_IsString(token_obj)) {
        cJSON_Delete(auth_fin_response_j);
        util_log(LOG_ERROR, "Server failed to return token!");
        return -10;
    }

    int      token_len;
    uint8_t *token = b64_decode(cJSON_GetStringValue(token_obj), &token_len);
    if (token)
        free(token);
    if (!token || token_len != TOKEN_LEN) {
        cJSON_Delete(auth_fin_response_j);
        util_log(LOG_ERROR, "Server returned invalid token!");
        return -11;
    }

    *token_out = strdup(token_obj->valuestring);
    cJSON_Delete(auth_fin_response_j);

    return 0;
}

int remote_invalidate_tokens(char *email, char *token_b64) {

    if (!email || !token_b64) {
        util_log(LOG_ERROR, "Missing email/token!");
        return -1;
    }

    cJSON *req_j = cJSON_CreateObject();
    cJSON_AddStringToObject(req_j, "request", "INVALIDATETOKENS");
    cJSON_AddStringToObject(req_j, "email", email);
    cJSON_AddStringToObject(req_j, "token", token_b64);

    char *req_str = cJSON_PrintUnformatted(req_j);
    cJSON_Delete(req_j);

    char *req_buf = ec_malloc(strlen("REQUEST") + strlen(req_str));
    sprintf(req_buf, "REQUEST%s", req_str);
    free(req_str);

    char req_response[MAX_RESPONSE_LEN];
    int  response_len = send_packet((uint8_t *)req_buf, strlen(req_buf), (uint8_t *)req_response, sizeof(req_response));
    free(req_buf);
    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send INVALIDATETOKENS request! (send_packet returned %d)", response_len);
        return -2;
    }

    cJSON *req_response_j = cJSON_Parse(req_response);
    if (!req_response_j) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -3;
    }

    return check_response_code(req_response_j);
}

int remote_get_account_info(char *email, time_t *last_known_timestamp, uint8_t **salt, uint64_t *auth_seed_id,
                            uint8_t **rk) {

    if (!email) {
        util_log(LOG_ERROR, "Missing email!");
        return -1;
    }

    char timestamp_str[17];
    u64_to_hex(*last_known_timestamp, timestamp_str, sizeof(timestamp_str));

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "request", "GETACCOUNTINFO");
    cJSON_AddStringToObject(request, "email", email);
    cJSON_AddStringToObject(request, "last_known_timestamp", timestamp_str);

    char *request_j = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    uint8_t *request_buf = ec_malloc(strlen(request_j) + strlen("REQUEST") + 1);
    snprintf((char *)request_buf, strlen(request_j) + strlen("REQUEST") + 1, "REQUEST%s", request_j);

    char response_buf[MAX_RESPONSE_LEN];
    int  response_len =
        send_packet(request_buf, strlen(request_j) + strlen("REQUEST"), (uint8_t *)response_buf, sizeof(response_buf));

    free(request_buf);

    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send GETACCOUNTINFO request! (send_packet returned %d)", response_len);
        return -2;
    }

    cJSON *response_root = cJSON_Parse(response_buf);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -3;
    }

    char *auth_seed_id_str  = NULL;
    char *salt_b64          = NULL;
    char *rk_b64            = NULL;
    char *last_modified_str = NULL;

    int code_check_res = check_response_code(response_root);
    if (!code_check_res) {

        cJSON *auth_seed_id_obj = cJSON_GetObjectItem(response_root, "auth_seed_id");
        cJSON *salt_obj         = cJSON_GetObjectItem(response_root, "salt");
        cJSON *rk_obj           = cJSON_GetObjectItem(response_root, "recovery_key");
        cJSON *timestamp_obj    = cJSON_GetObjectItem(response_root, "last_modified");

        if (!auth_seed_id_obj || !salt_obj || !rk_obj || !timestamp_obj || !cJSON_IsString(auth_seed_id_obj) ||
            !cJSON_IsString(salt_obj) || !cJSON_IsString(rk_obj) || !cJSON_IsString(timestamp_obj) ||
            strlen(auth_seed_id_obj->valuestring) != 16 || strlen(timestamp_obj->valuestring) != 16) {
            util_log(LOG_ERROR, "Missing/invalid server response fields!");
            cJSON_Delete(response_root);
            return -4;
        }

        auth_seed_id_str  = strdup(auth_seed_id_obj->valuestring);
        rk_b64            = strdup(rk_obj->valuestring);
        salt_b64          = strdup(salt_obj->valuestring);
        last_modified_str = strdup(timestamp_obj->valuestring);
        cJSON_Delete(response_root);

    } else {
        cJSON_Delete(response_root);
        return code_check_res;
    }

    if (auth_seed_id)
        *auth_seed_id = hex_to_u64(auth_seed_id_str);
    free(auth_seed_id_str);

    if (last_known_timestamp)
        *(time_t *)last_known_timestamp = hex_to_u64(last_modified_str);
    free(last_modified_str);

    int salt_len;
    if (salt)
        *salt = b64_decode(salt_b64, &salt_len);
    free(salt_b64);

    int rk_len;
    if (rk)
        *rk = b64_decode(rk_b64, &rk_len);
    free(rk_b64);

    if (salt && (!*salt || salt_len != SALT_LEN)) {
        if (salt && *salt)
            free(*salt);
        if (rk && *rk)
            free(*rk);
        util_log(LOG_ERROR, "Invalid salt length!");
        return -5;
    }

    if (rk && (!*rk || rk_len != RK_LEN)) {
        if (salt) {
            free(*salt);
            *salt = NULL;
        }
        if (rk && *rk)
            free(*rk);
        util_log(LOG_ERROR, "Invalid recovery key length!");
        return -5;
    }

    return 0;
}

int remote_import_account(char *email, char *token_b64, time_t *last_known_timestamp, uint8_t **uname_hash,
                          uint8_t **passwd_hash, uint8_t **salt, uint8_t **auth_pk, uint64_t *auth_seed_id) {
    if (!email || !token_b64 || !last_known_timestamp || !uname_hash || !passwd_hash || !salt || !auth_pk ||
        !auth_seed_id) {
        util_log(LOG_ERROR, "Missing data inputs/outputs!");
        return -1;
    }

    char timestamp_str[17];
    u64_to_hex(*last_known_timestamp, timestamp_str, sizeof(timestamp_str));

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "request", "IMPORTACCOUNT");
    cJSON_AddStringToObject(request, "email", email);
    cJSON_AddStringToObject(request, "token", token_b64);
    cJSON_AddStringToObject(request, "last_known_timestamp", timestamp_str);

    char *request_j = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    uint8_t *request_buf = ec_malloc(strlen(request_j) + strlen("REQUEST") + 1);
    snprintf((char *)request_buf, strlen(request_j) + strlen("REQUEST") + 1, "REQUEST%s", request_j);

    char response_buf[MAX_RESPONSE_LEN];
    int  response_len =
        send_packet(request_buf, strlen(request_j) + strlen("REQUEST"), (uint8_t *)response_buf, sizeof(response_buf));

    free(request_buf);

    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send IMPORTACCOUNT request! (send_packet returned %d)", response_len);
        return -2;
    }

    cJSON *response_root = cJSON_Parse(response_buf);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -3;
    }

    char *uname_hash_b64    = NULL;
    char *passwd_hash_b64   = NULL;
    char *auth_pk_b64       = NULL;
    char *auth_seed_id_str  = NULL;
    char *salt_b64          = NULL;
    char *last_modified_str = NULL;

    int code_check_res = check_response_code(response_root);
    if (!code_check_res) {
        cJSON *uname_hash_obj   = cJSON_GetObjectItem(response_root, "uname_hash");
        cJSON *passwd_hash_obj  = cJSON_GetObjectItem(response_root, "passwd_hash");
        cJSON *auth_pk_obj      = cJSON_GetObjectItem(response_root, "auth_pk");
        cJSON *auth_seed_id_obj = cJSON_GetObjectItem(response_root, "auth_seed_id");
        cJSON *salt_obj         = cJSON_GetObjectItem(response_root, "salt");
        cJSON *timestamp_obj    = cJSON_GetObjectItem(response_root, "last_modified");

        if (!uname_hash_obj || !passwd_hash_obj || !auth_pk_obj || !auth_seed_id_obj || !salt_obj || !timestamp_obj ||
            !cJSON_IsString(uname_hash_obj) || !cJSON_IsString(passwd_hash_obj) || !cJSON_IsString(auth_pk_obj) ||
            !cJSON_IsString(auth_seed_id_obj) || !cJSON_IsString(salt_obj) || !cJSON_IsString(timestamp_obj) ||
            strlen(auth_seed_id_obj->valuestring) != 16 || strlen(timestamp_obj->valuestring) != 16) {
            util_log(LOG_ERROR, "Missing/invalid server response fields!");
            cJSON_Delete(response_root);
            return -4;
        }

        uname_hash_b64    = strdup(uname_hash_obj->valuestring);
        passwd_hash_b64   = strdup(passwd_hash_obj->valuestring);
        auth_pk_b64       = strdup(auth_pk_obj->valuestring);
        auth_seed_id_str  = strdup(auth_seed_id_obj->valuestring);
        salt_b64          = strdup(salt_obj->valuestring);
        last_modified_str = strdup(timestamp_obj->valuestring);
        cJSON_Delete(response_root);
    } else if (code_check_res == E_CLIENTUPTODATE) {
        cJSON_Delete(response_root);
        return code_check_res;
    } else {
        cJSON_Delete(response_root);
        return -5;
    }

    *auth_seed_id = hex_to_u64(auth_seed_id_str);
    free(auth_seed_id_str);

    *(time_t *)last_known_timestamp = hex_to_u64(last_modified_str);
    free(last_modified_str);

    int uname_hash_len = 0;

    *uname_hash = b64_decode(uname_hash_b64, &uname_hash_len);
    free(uname_hash_b64);

    if (!*uname_hash || uname_hash_len != UNAME_HASH_LEN) {
        if (*uname_hash)
            free(*uname_hash);
        util_log(LOG_ERROR, "Invalid uname_hash length!");
        return -5;
    }

    int passwd_hash_len = 0;

    *passwd_hash = b64_decode(passwd_hash_b64, &passwd_hash_len);
    free(passwd_hash_b64);

    if (!*passwd_hash || passwd_hash_len != PASSWD_HASH_LEN) {
        free(*uname_hash);
        if (*passwd_hash)
            free(*passwd_hash);
        util_log(LOG_ERROR, "Invalid passwd_hash length!");
        return -5;
    }

    int auth_pk_len = 0;

    *auth_pk = b64_decode(auth_pk_b64, &auth_pk_len);
    free(auth_pk_b64);

    if (!*auth_pk || auth_pk_len != AUTH_PK_LEN) {
        free(*uname_hash);
        free(*passwd_hash);
        if (*auth_pk)
            free(*auth_pk);
        util_log(LOG_ERROR, "Invalid auth_pk length!");
        return -5;
    }

    int salt_len;
    *salt = b64_decode(salt_b64, &salt_len);
    free(salt_b64);

    if (!*salt || salt_len != SALT_LEN) {
        free(*uname_hash);
        free(*passwd_hash);
        free(*auth_pk);
        if (*salt)
            free(*salt);
        util_log(LOG_ERROR, "Invalid salt length!");
        return -5;
    }

    return 0;
}

int remote_delete_account(char *email, char *token_b64) {
    if (!email || !token_b64) {
        util_log(LOG_ERROR, "Missing email/token_b64!");
        return -1;
    }

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "request", "DELETEACCOUNT");
    cJSON_AddStringToObject(request, "email", email);
    cJSON_AddStringToObject(request, "token", token_b64);

    char *request_j = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    uint8_t *request_buf = ec_malloc(strlen(request_j) + strlen("REQUEST") + 1);
    snprintf((char *)request_buf, strlen(request_j) + strlen("REQUEST") + 1, "REQUEST%s", request_j);

    char response_buf[MAX_RESPONSE_LEN];
    int  response_len =
        send_packet(request_buf, strlen(request_j) + strlen("REQUEST"), (uint8_t *)response_buf, sizeof(response_buf));

    free(request_buf);

    if (response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send DELETEACCOUNT request! (send_packet returned %d)", response_len);
        return -2;
    }

    cJSON *response_root = cJSON_Parse(response_buf);
    if (!response_root) {
        util_log(LOG_ERROR, "Failed to parse server response!");
        return -3;
    }

    int code_check_res = check_response_code(response_root);
    cJSON_Delete(response_root);
    return code_check_res;
}

static cJSON *process_get_vault(char *request_j, uint8_t **out, int *out_len) {

    if (!ssl) {
        util_log(LOG_ERROR, "TLS not initialized");
        return NULL;
    }

    int sent = SSL_write(ssl, request_j, strlen(request_j));
    if (sent <= 0) {
        int err = SSL_get_error(ssl, sent);
        util_log(LOG_ERROR, "SSL_write failed: %d", err);
        return NULL;
    }
    if (sent != (int)strlen(request_j)) {
        util_log(LOG_WARN, "Partial TLS write: sent %d of %d bytes", sent, (int)strlen(request_j));
        return NULL;
    }

    // enough space for a 4096-byte transfer + metadata
#define MAX_VAULT_RESPONSE_LEN (VAULT_CHUNK_SIZE + 404)

    uint8_t *response_buf = ec_malloc(MAX_VAULT_RESPONSE_LEN);

    int received = SSL_read(ssl, response_buf, MAX_VAULT_RESPONSE_LEN - 1);
    if (received <= 0) {
        int err = SSL_get_error(ssl, received);
        util_log(LOG_ERROR, "SSL_read failed: %d", err);
        return NULL;
    }
    response_buf[received] = 0; // NULL-terminate for cJSON

    cJSON *response = NULL;

    // zero the first 4 bytes so they can be checked for the server response
    // sodium_memzero(response_buf, 4);

    while (!((response = cJSON_Parse((char *)response_buf))) && !memcmp(response_buf, "DATA", 4)) {

        sodium_memzero(response_buf, 4);

        if (received < (int)(strlen("DATA") + sizeof(uint16_t))) {
            util_log(LOG_ERROR, "Response length too short to contain header!");
            break;
        }

        uint16_t data_len = *(uint16_t *)(response_buf + strlen("DATA"));
        if (received != (int)(data_len + strlen("DATA") + sizeof(uint16_t))) {
            util_log(LOG_ERROR, "Invalid data_len while reading vault from network!");
            break;
        }

        if (!*out)
            *out = ec_malloc(((*out_len = data_len)));
        else {
            uint8_t *new_ptr = ec_realloc(*out, ((*out_len += data_len)));
            if (!new_ptr) {
                free(*out);
                *out_len = 0;
                util_log(LOG_ERROR, "Failed to reallocate vault output buffer!");
                break;
            }
            *out = new_ptr;
        }

        memcpy(*out + *out_len - data_len, response_buf + strlen("DATA") + sizeof(uint16_t), data_len);

        received = SSL_read(ssl, response_buf, MAX_VAULT_RESPONSE_LEN - 1);
        if (received <= 0) {
            int err = SSL_get_error(ssl, received);
            util_log(LOG_ERROR, "SSL_read failed: %d", err);
            break;
        }
        response_buf[received] = 0; // NULL-terminate for cJSON
    }

    free(response_buf);
    return response;
}

int remote_get_vault(char *email, char *token_b64, time_t last_known_timestamp, int force, uint8_t **vault_buf,
                     int *vault_len) {

    if (!email || !token_b64) {
        util_log(LOG_ERROR, "Missing email/token_b64!");
        return -1;
    }

    *vault_buf = NULL;
    *vault_len = 0;

    char timestamp_str[17];
    u64_to_hex(last_known_timestamp, timestamp_str, sizeof(timestamp_str));

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "request", "GETVAULT");
    cJSON_AddStringToObject(request, "email", email);
    cJSON_AddStringToObject(request, "token", token_b64);
    // used only to help resolve sync conflicts (where server has client b's vault but client a has also
    // modified its vault, and thus can't get the vault from the server); also ignores hash verification
    cJSON_AddBoolToObject(request, "force", force);
    cJSON_AddStringToObject(request, "last_known_timestamp", timestamp_str);

    char *request_j = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    char *request_buf = ec_malloc(strlen(request_j) + strlen("REQUEST") + 1);
    snprintf(request_buf, strlen(request_j) + strlen("REQUEST") + 1, "REQUEST%s", request_j);
    free(request_j);

    // NULL on client/network error, set on server error/response
    cJSON *response = process_get_vault(request_buf, vault_buf, vault_len);
    free(request_buf);

    if (!response) {
        util_log(LOG_ERROR, "Failed to receive server vault! (client/network error)");
        return -2;
    }

    int code_check = check_response_code(response);
    if (code_check) {
        cJSON_Delete(response);
        return code_check; // caller handles server-side error
    }

    cJSON *bytes_sent_obj = cJSON_GetObjectItem(response, "bytes_sent");
    if (!bytes_sent_obj || !cJSON_IsNumber(bytes_sent_obj)) {
        cJSON_Delete(response);
        util_log(LOG_ERROR, "Missing/invalid response field 'bytes_sent'!");
        return -3;
    }

    if ((int)bytes_sent_obj->valuedouble != *vault_len) {
        cJSON_Delete(response);
        util_log(LOG_WARN, "Server report of bytes sent differs from actual bytes received!");
        return -3;
    }

    cJSON_Delete(response);

    VaultHeader *hdr = (VaultHeader *)*vault_buf;

    if (memcmp(hdr->magic, V_MAGIC, 6)) {
        util_log(LOG_ERROR, "Invalid vault magic!");
        return -4;
    }

    if (hdr->version != V_VERSION) {
        util_log(LOG_ERROR, "Invalid vault version!");
        return -4;
    }

    if (force) // server might return vault with invalid hash, don't bother checking
        return 0;

    uint8_t *hash = sha_256_hash((uint8_t *)hdr + 10 + HASH_LEN, *vault_len - 10 - HASH_LEN);
    if (!hash) {
        util_log(LOG_ERROR, "Failed to hash vault data!");
        return -4;
    }

    if (memcmp(hash, hdr->hash, HASH_LEN)) {
        free(hash);
        util_log(LOG_ERROR, "Verification failed for vault: invalid hash!");
        return -4;
    }

    free(hash);

    return 0; // request ok, vault stored in *vault_buf
}

int remote_push_vault(char *email, char *token_b64, uint8_t *vault_buf, int vault_len) {

    if (!email || !token_b64 || !vault_buf) {
        util_log(LOG_ERROR, "Missing email/token_b64/vault_buf!");
        return -1;
    }

    if (vault_len <= (int)sizeof(VaultHeader)) {
        util_log(LOG_ERROR, "Invalid vault length!");
        return -1;
    }

    VaultHeader *hdr = (VaultHeader *)vault_buf;

    if (memcmp(hdr->magic, V_MAGIC, 6)) {
        util_log(LOG_ERROR, "Invalid vault magic!");
        return -1;
    }

    if (hdr->version != V_VERSION) {
        util_log(LOG_ERROR, "Invalid vault version!");
        return -1;
    }

    uint8_t *hash = sha_256_hash((uint8_t *)hdr + 10 + HASH_LEN, vault_len - 10 - HASH_LEN);
    if (!hash) {
        util_log(LOG_ERROR, "Failed to hash vault data!");
        return -1;
    }

    if (memcmp(hash, hdr->hash, HASH_LEN)) {
        free(hash);
        printf("Verification failed for vault: invalid hash!");
        return -1;
    }

    free(hash);

    time_t vault_timestamp = (time_t)hdr->timestamp;

    char timestamp_str[17];
    u64_to_hex(vault_timestamp, timestamp_str, sizeof(timestamp_str));

    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "request", "PUSHVAULT");
    cJSON_AddStringToObject(request, "email", email);
    cJSON_AddStringToObject(request, "token", token_b64);
    cJSON_AddStringToObject(request, "vault_timestamp", timestamp_str);

    char *request_j = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    uint8_t *request_buf = ec_malloc(strlen(request_j) + strlen("REQUEST") + 1);
    snprintf((char *)request_buf, strlen(request_j) + strlen("REQUEST") + 1, "REQUEST%s", request_j);

    char response_buf[MAX_RESPONSE_LEN];

    int req_response_len =
        send_packet(request_buf, strlen((char *)request_buf), (uint8_t *)response_buf, sizeof(response_buf));

    free(request_buf);

    if (req_response_len <= 0) {
        util_log(LOG_ERROR, "Failed to send PUSHVAULT request! (send_packet returned %d)", req_response_len);
        return -2;
    }

    cJSON *server_response = cJSON_Parse(response_buf);
    if (!server_response) {
        util_log(LOG_ERROR, "Failed to parse initial server response!");
        return -3;
    }

    int server_response_code = check_response_code(server_response);
    if (server_response_code < 0)
        return -4;
    if (server_response_code != DATA_WAIT)
        return server_response_code;

    int bytes_sent = 0;
    int data_response_len;

    int      token_len;
    uint8_t *raw_token = b64_decode(token_b64, &token_len);
    if (!raw_token || token_len != TOKEN_LEN) {
        if (raw_token)
            free(raw_token);
        util_log(LOG_ERROR, "Failed to convert token to raw!");
        return -5;
    }

    uint8_t *packet =
        ec_malloc(strlen("DATA") + TOKEN_LEN + sizeof(uint16_t) + strlen(email) + sizeof(uint16_t) + VAULT_CHUNK_SIZE);

    int start_packet_bytes_written = 0;
    memcpy(packet, "DATA", 4);
    start_packet_bytes_written += 4;
    memcpy(packet + start_packet_bytes_written, raw_token, TOKEN_LEN);
    start_packet_bytes_written += TOKEN_LEN;
    uint16_t email_len = strlen(email);
    memcpy(packet + start_packet_bytes_written, (uint8_t *)&email_len, sizeof(uint16_t));
    start_packet_bytes_written += sizeof(uint16_t);
    memcpy(packet + start_packet_bytes_written, email, email_len);
    start_packet_bytes_written += email_len;

    while (server_response_code == DATA_WAIT) {

        // packet structure: \"DATA\" + token + (uint16_t)email_len + email + (uint16_t)data_len + partial vault

        uint16_t data_to_send_len = MIN(VAULT_CHUNK_SIZE, vault_len - bytes_sent);

        int packet_bytes_written = start_packet_bytes_written;
        memcpy(packet + packet_bytes_written, (uint8_t *)&data_to_send_len, sizeof(uint16_t));
        packet_bytes_written += sizeof(uint16_t);
        memcpy(packet + packet_bytes_written, vault_buf + bytes_sent, data_to_send_len);
        packet_bytes_written += data_to_send_len;

        data_response_len = send_packet(packet, packet_bytes_written, (uint8_t *)response_buf, sizeof(response_buf));
        if (data_response_len < 0) {
            free(raw_token);
            free(packet);
            util_log(LOG_ERROR, "Failed to send data packet for vault transfer!");
            return -6;
        }
        bytes_sent += data_to_send_len;

        cJSON_Delete(server_response);
        server_response = cJSON_Parse(response_buf);
        if (!server_response) {
            free(raw_token);
            free(packet);
            util_log(LOG_ERROR, "Failed to parse server response to data!");
            return -7;
        }

        server_response_code = check_response_code(server_response);
        if (server_response_code < 0) {
            free(raw_token);
            free(packet);
            util_log(LOG_ERROR, "check_response_code returned < 0!");
            return -8;
        }
    }

    free(raw_token);
    free(packet);

    if (server_response_code) // caller must handle server-side error
        return server_response_code;

    cJSON *bytes_written_obj = cJSON_GetObjectItem(server_response, "bytes_written");
    if (!bytes_written_obj || !cJSON_IsNumber(bytes_written_obj)) {
        cJSON_Delete(server_response);
        util_log(LOG_ERROR, "Missing/invalid bytes_written field in server response!");
        return -9;
    }

    if ((int)bytes_written_obj->valuedouble != vault_len) {
        cJSON_Delete(server_response);
        util_log(LOG_ERROR, "Server received a different number of bytes than client sent!");
        return -10;
    }

    cJSON_Delete(server_response);

    return 0; // response ok, server successfully received and stored new vault
}

int auth_job(char *email, EVP_PKEY *auth_keys, int connected) {

    int timeout = 0;
    int res     = -1;

    if (!connected && !try_pwmngr_connect()) {
        util_log(LOG_ERROR, "Failed to connect to server!");
        return -1;
    }

    while (res < 0 && timeout <= 8 && !token_b64) {

        if (timeout == 0)
            timeout = 1;
        else {
            util_log(LOG_WARN, "AUTH request failed, retrying in %d seconds", timeout);
            sleep(timeout);
            timeout *= 2;
        }

        res = remote_auth(email, auth_keys, &token_b64);

        if (res != RESPONSE_OK)
            util_log(LOG_ERROR, "AUTH request failed with code %d", res);
    }

    if (!connected)
        pwmngr_disconnect();
    return res;
}

void remote_add_job(SyncJob *job) {

    pthread_mutex_lock(&jq_mut);
    int next_tail = (jq_tail + 1) % MAX_JOBS;
    if (next_tail == jq_head) {
        util_log(LOG_ERROR, "Job queue full, dropping job");
        pthread_mutex_unlock(&jq_mut);
        void *ret = NULL;
        if (job->type == CREATE_ACC_JOB) {
            ret                               = ec_calloc(1, sizeof(CreateAccRet));
            ((CreateAccRet *)ret)->retry_args = (CreateAccArgs *)job->args;
        } else if (job->type == FIN_CREATE_ACC_JOB) {
            ret                                  = ec_calloc(1, sizeof(FinCreateAccRet));
            ((FinCreateAccRet *)ret)->retry_args = (FinCreateAccArgs *)job->args;
        } else if (job->type == UPDATE_ACC_JOB) {
            ret                               = ec_calloc(1, sizeof(UpdateAccRet));
            ((UpdateAccRet *)ret)->retry_args = (UpdateAccArgs *)job->args;
        } else if (job->type == FIN_UPDATE_ACC_JOB) {
            ret                                  = ec_calloc(1, sizeof(FinUpdateAccRet));
            ((FinUpdateAccRet *)ret)->retry_args = (FinUpdateAccArgs *)job->args;
        } else if (job->type == REQ_CODE_RESEND_JOB) {
            ret = job->args;
        }
        if (job->on_completion)
            job->on_completion(E_JOBQUEUEFULL, "Job queue full", ret);
        return;
    }

    job_queue[jq_tail] = *job;
    jq_tail            = next_tail;

    pthread_cond_signal(&jq_cond);
    pthread_mutex_unlock(&jq_mut);
}

// this thread should not do I/O or excessive globals modification (to reduce locking complexity) (for now)
// TODO: revisit authentication, specifically error paths on invalid tokens
void *cloud_thread(void *arg) {

    (void)(arg);

    while (1) {
        pthread_mutex_lock(&jq_mut);

        while (jq_head == jq_tail)
            pthread_cond_wait(&jq_cond, &jq_mut);

        SyncJob job = job_queue[jq_head];
        jq_head     = (jq_head + 1) % MAX_JOBS;

        pthread_mutex_unlock(&jq_mut);

#define jobret(retval, msg, args)                                                                                      \
    if (job.on_completion) {                                                                                           \
        job.on_completion((retval), (msg), (args));                                                                    \
    }

        int timeout = 0;

        switch (job.type) {

        case AUTH_JOB:

            AuthArgs *auth_args = (AuthArgs *)job.args;

            int auth_res = auth_job(auth_args->email, auth_args->auth_keys, 0);

            if (!auth_res) {
                jobret(1, "AUTH failed", NULL);
            } else {
                jobret(0, "AUTH successful", NULL);
            }

            break;

        case SYNC_ACCOUNT_INFO_JOB:

            SyncAccInfoArgs *sync_acc_args = (SyncAccInfoArgs *)job.args;

            if (!try_pwmngr_connect()) {
                jobret(-1, "Failed to connect to server", NULL);
                break;
            }

            uint8_t *salt_ret         = NULL;
            uint8_t *rk_ret           = NULL;
            uint64_t auth_seed_id_ret = 0;

            int acc_res = -1;

            SyncAccInfoRet *sync_acc_ret = ec_calloc(1, sizeof(SyncAccInfoRet));

            sync_acc_ret->email  = sync_acc_args->email;
            sync_acc_ret->uname  = sync_acc_args->uname;
            sync_acc_ret->passwd = sync_acc_args->passwd;
            sync_acc_ret->acc    = sync_acc_args->acc;

            while (acc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "GETACCOUNTINFO request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                acc_res = remote_get_account_info(sync_acc_args->email, &sync_acc_args->tmstmp, &salt_ret,
                                                  &auth_seed_id_ret, &rk_ret);

                if (acc_res == E_CLIENTUPTODATE) {
                    jobret(1, "Client up-to-date", sync_acc_ret);
                    goto break_syncacc;
                }

                if (!acc_res) {
                    sync_acc_ret->salt         = salt_ret;
                    sync_acc_ret->rk           = rk_ret;
                    sync_acc_ret->auth_seed_id = auth_seed_id_ret;
                    sync_acc_ret->tmstmp       = sync_acc_args->tmstmp;

                    jobret(0, "Request ok", sync_acc_ret);
                    goto break_syncacc;
                }
            }

            sync_acc_ret->tmstmp = acc_res;
            jobret(-2, "Request failed", sync_acc_ret);

        break_syncacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case FIN_SYNC_ACCOUNT_JOB:

            FinSyncAccArgs *fin_sync_acc_args = (FinSyncAccArgs *)job.args;

            if (!try_pwmngr_connect()) {
                jobret(-1, "Failed to connect to server", NULL);
                break;
            }

            FinSyncAccRet *fin_sync_acc_ret = ec_calloc(1, sizeof(FinSyncAccRet));

            fin_sync_acc_ret->acc = fin_sync_acc_args->acc;

            int fin_sync_acc_res = auth_job(fin_sync_acc_args->email, fin_sync_acc_args->auth_keys, 1);
            if (fin_sync_acc_res) {
                fin_sync_acc_ret->tmstmp = fin_sync_acc_res;
                jobret(E_AUTHFAILED, "AUTH request failed", fin_sync_acc_ret);
                goto break_finsyncacc;
            }

            fin_sync_acc_res = -1;

            while (fin_sync_acc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "IMPORTACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                uint8_t *uname_hash  = NULL;
                uint8_t *passwd_hash = NULL;
                uint8_t *salt        = NULL;
                uint8_t *auth_pk     = NULL; // used to verify server has correct key
                uint64_t auth_seed_id;

                fin_sync_acc_res =
                    remote_import_account(fin_sync_acc_args->email, token_b64, &fin_sync_acc_args->tmstmp, &uname_hash,
                                          &passwd_hash, &salt, &auth_pk, &auth_seed_id);

                if (fin_sync_acc_res == E_CLIENTUPTODATE) {
                    jobret(1, "Client up-to-date", NULL);
                    free(fin_sync_acc_ret);
                    goto break_finsyncacc;
                }

                if (!fin_sync_acc_res) {
                    fin_sync_acc_ret->tmstmp      = fin_sync_acc_args->tmstmp;
                    fin_sync_acc_ret->uname_hash  = uname_hash;
                    fin_sync_acc_ret->passwd_hash = passwd_hash;
                    fin_sync_acc_ret->salt        = salt;
                    fin_sync_acc_ret->auth_pk     = auth_pk;

                    jobret(0, "Request ok", fin_sync_acc_ret);
                    goto break_finsyncacc;
                }
            }

            fin_sync_acc_ret->tmstmp = fin_sync_acc_res;
            jobret(-2, "Request failed", fin_sync_acc_ret);

        break_finsyncacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case CREATE_ACC_JOB:

            CreateAccArgs *create_acc_args = (CreateAccArgs *)job.args;
            CreateAccRet  *create_acc_ret  = ec_calloc(1, sizeof(CreateAccRet));

            if (!try_pwmngr_connect()) {
                create_acc_ret->retry_args = create_acc_args;
                jobret(-1, "Failed to connect to server", create_acc_ret);
                break;
            }

            int create_acc_res = -1;

            while (create_acc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "CREATEACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                create_acc_res = remote_create_account(
                    create_acc_args->email, create_acc_args->username_hash, create_acc_args->password_hash,
                    create_acc_args->auth_pk, create_acc_args->rk, create_acc_args->salt, create_acc_args->auth_seed_id,
                    &create_acc_ret->tmstmp, &create_acc_ret->token_b64);

                if (create_acc_res == DATA_WAIT) {
                    jobret(1, "Verification code sent", create_acc_args); // send args for resend job's retry args
                    free(create_acc_ret);
                    goto break_createacc_nofree;
                }

                if (create_acc_res == RESPONSE_OK) {
                    jobret(0, "Account created successfully", create_acc_ret);
                    goto break_createacc;
                }
            }

            if (create_acc_res == E_INVALIDEMAIL || create_acc_res == E_DUPEVAL) {
                create_acc_ret->retry_args = create_acc_args;
                jobret(2, "Invalid/duplicate email address", create_acc_ret);
                goto break_createacc_nofree;
            }

            if (create_acc_res == E_DUPEREQ) {
                free(create_acc_ret);
                jobret(3, "Outstanding verification code", NULL);
                goto break_createacc;
            }

            create_acc_ret->tmstmp = create_acc_res;
            jobret(-2, "Request failed", create_acc_ret);

        break_createacc:
            free(create_acc_args->username_hash);
            free(create_acc_args->password_hash);
            free(create_acc_args);
        break_createacc_nofree:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case FIN_CREATE_ACC_JOB:

            FinCreateAccArgs *fin_cacc_args = (FinCreateAccArgs *)job.args;
            FinCreateAccRet  *fin_cacc_ret  = ec_calloc(1, sizeof(FinCreateAccRet));

            if (!try_pwmngr_connect()) {
                fin_cacc_ret->retry_args = fin_cacc_args;
                jobret(-1, "Failed to connect to server", fin_cacc_ret);
                break;
            }

            int fin_cacc_res = -1;

            while (fin_cacc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "FINCREATEACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                fin_cacc_res = remote_finish_create_account(fin_cacc_args->code, fin_cacc_args->email,
                                                            &fin_cacc_ret->last_modified, &fin_cacc_ret->token_b64);

                if (fin_cacc_res == RESPONSE_OK) {
                    free(fin_cacc_args);
                    jobret(0, "Account created successfully", fin_cacc_ret);
                    goto break_fin_cacc;
                }
            }

            if (fin_cacc_res == E_INVALIDCODE) {
                fin_cacc_ret->retry_args = fin_cacc_args;
                jobret(1, "Incorrect code", fin_cacc_ret);
                goto break_fin_cacc;
            }

            if (fin_cacc_res == E_EXPIREDCODE) {
                fin_cacc_ret->retry_args = fin_cacc_args;
                jobret(2, "Expired code; resend required", fin_cacc_ret);
                goto break_fin_cacc;
            }

            if (fin_cacc_res == E_INVALIDDATA) {
                fin_cacc_ret->retry_args = fin_cacc_args;
                jobret(3, "Code expired & removed, or never registered as sent", fin_cacc_ret);
                goto break_fin_cacc;
            }

            free(fin_cacc_args);
            fin_cacc_ret->last_modified = fin_cacc_res;
            jobret(-2, "Request failed", fin_cacc_ret);

        break_fin_cacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case UPDATE_ACC_JOB:

            UpdateAccArgs *update_acc_args = (UpdateAccArgs *)job.args;
            UpdateAccRet  *update_acc_ret  = ec_calloc(1, sizeof(UpdateAccRet));

            if (!try_pwmngr_connect()) {
                update_acc_ret->retry_args = update_acc_args;
                jobret(-1, "Failed to connect to server", update_acc_ret);
                break;
            }

            int update_acc_res = auth_job(update_acc_args->email, update_acc_args->auth_keys, 1);
            if (!update_acc_res) {
                update_acc_ret->last_modified = update_acc_res;
                jobret(E_AUTHFAILED, "AUTH request failed", update_acc_ret);
                goto break_updateacc;
            }

            update_acc_res = -1;

            while (update_acc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "UPDATEACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                update_acc_res = remote_update_account(
                    update_acc_args->old_email, token_b64, update_acc_args->email, update_acc_args->username_hash,
                    update_acc_args->password_hash, update_acc_args->auth_pk, update_acc_args->rk,
                    update_acc_args->salt, update_acc_args->auth_seed_id, &update_acc_ret->last_modified);

                if (update_acc_res == DATA_WAIT) {
                    jobret(1, "Verification code sent", update_acc_args); // send args for resend job's retry args
                    free(update_acc_ret);
                    goto break_updateacc;
                }

                if (update_acc_res == RESPONSE_OK) {
                    jobret(0, "Account updated successfully", update_acc_ret);
                    goto break_updateacc;
                }
            }

            if (update_acc_res == E_NOACCOUNT) {
                update_acc_ret->retry_args = update_acc_args;
                jobret(2, "No account registered under this email", update_acc_ret);
                goto break_updateacc;
            }

            if (update_acc_res == E_EXPIREDTOKEN) {
                update_acc_ret->retry_args = update_acc_args;
                jobret(3, "Token expired", update_acc_ret);
                goto break_updateacc;
            }

            if (update_acc_res == E_INVALIDTOKEN) {
                update_acc_ret->retry_args = update_acc_args;
                jobret(4, "Token invalid", update_acc_ret);
                goto break_updateacc;
            }

            if (update_acc_res == E_INVALIDEMAIL || update_acc_res == E_DUPEVAL) {
                update_acc_ret->retry_args = update_acc_args;
                jobret(5, "Invalid/duplicate email address", update_acc_ret);
                goto break_updateacc;
            }

            update_acc_ret->last_modified = update_acc_res;
            jobret(-2, "Request failed", update_acc_ret);

        break_updateacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case FIN_UPDATE_ACC_JOB:

            FinUpdateAccArgs *fin_uacc_args = (FinUpdateAccArgs *)job.args;
            FinUpdateAccRet  *fin_uacc_ret  = ec_calloc(1, sizeof(FinUpdateAccRet));

            if (!try_pwmngr_connect()) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(-1, "Failed to connect to server", fin_uacc_ret);
                break;
            }

            int fin_uacc_res = auth_job(fin_uacc_args->email, fin_uacc_args->auth_keys, 1);
            if (!fin_uacc_res) {
                fin_uacc_ret->last_modified = fin_uacc_res;
                jobret(E_AUTHFAILED, "AUTH request failed", fin_uacc_ret);
                goto break_fin_uacc;
            }

            fin_uacc_res = -1;

            while (fin_uacc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "FINUPDATEACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                fin_uacc_res =
                    remote_finish_update_account(fin_uacc_args->code, fin_uacc_args->email, fin_uacc_args->old_email,
                                                 token_b64, &fin_uacc_ret->last_modified);

                if (fin_uacc_res == RESPONSE_OK) {
                    free(fin_uacc_args);
                    jobret(0, "Account updated successfully", fin_uacc_ret);
                    goto break_fin_uacc;
                }
            }

            if (fin_uacc_res == E_NOACCOUNT) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(1, "No account registered under this email", fin_uacc_ret);
                goto break_fin_uacc;
            }

            if (fin_uacc_res == E_EXPIREDTOKEN) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(2, "Token expired", fin_uacc_ret);
                goto break_fin_uacc;
            }

            if (fin_uacc_res == E_INVALIDTOKEN) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(3, "Token invalid", fin_uacc_ret);
                goto break_fin_uacc;
            }

            if (fin_uacc_res == E_INVALIDCODE) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(4, "Incorrect code", fin_uacc_ret);
                goto break_fin_uacc;
            }

            if (fin_uacc_res == E_EXPIREDCODE) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(5, "Expired code; resend required", fin_uacc_ret);
                goto break_fin_uacc;
            }

            if (fin_uacc_res == E_INVALIDDATA) {
                fin_uacc_ret->retry_args = fin_uacc_args;
                jobret(6, "Code expired & removed, or never registered as sent", fin_uacc_ret);
                goto break_fin_uacc;
            }

            free(fin_uacc_args);
            fin_uacc_ret->last_modified = fin_uacc_res;
            jobret(-2, "Request failed", fin_uacc_ret);

        break_fin_uacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case DELETE_ACC_JOB:

            DeleteAccArgs *delacc_args = (DeleteAccArgs *)job.args;

            if (!try_pwmngr_connect()) {
                jobret(-1, "Failed to connect to server", delacc_args);
                break;
            }

            int delacc_res = auth_job(delacc_args->email, delacc_args->auth_keys, 1);
            if (!delacc_res) {
                jobret(E_AUTHFAILED, "AUTH request failed", NULL);
                goto break_delacc;
            }

            delacc_res = -1;

            while (delacc_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "DELETEACCOUNT request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                delacc_res = remote_delete_account(delacc_args->email, token_b64);

                if (delacc_res == RESPONSE_OK) {
                    free(delacc_args);
                    jobret(0, "Account successfully deleted", NULL);
                    goto break_delacc;
                }
            }

            if (delacc_res == E_NOACCOUNT) {
                jobret(1, "No account registered under this email", delacc_args);
                goto break_delacc;
            }

            if (delacc_res == E_EXPIREDTOKEN) {
                jobret(2, "Token expired", delacc_args);
                goto break_delacc;
            }

            if (delacc_res == E_INVALIDTOKEN) {
                jobret(3, "Token invalid", delacc_args);
                goto break_delacc;
            }

        break_delacc:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case REQ_CODE_RESEND_JOB:

            ResendCodeArgs *rscode_args = (ResendCodeArgs *)job.args;

            if (rscode_args->mode > 1) {
                jobret(-2, "Invalid resend mode!", NULL);
                free(rscode_args);
                break;
            }

            if (!try_pwmngr_connect()) {
                jobret(-1, "Failed to connect to server", rscode_args);
                break;
            }

            int rscode_res = -1;

            if (rscode_args->mode == UPDATEACC_RESEND) {
                rscode_res = auth_job(rscode_args->email, rscode_args->auth_keys, 1);
                if (!rscode_res) {
                    jobret(E_AUTHFAILED, "AUTH request failed", NULL);
                    goto break_rscode;
                }
                rscode_res = -1;
            }

            while (rscode_res < 0 && timeout <= 8) {

                if (timeout == 0)
                    timeout = 1;
                else {
                    util_log(LOG_WARN, "RESENDCODE request failed, retrying in %d seconds", timeout);
                    sleep(timeout);
                    timeout *= 2;
                }

                if (rscode_args->mode == CREATEACC_RESEND)
                    rscode_res = remote_request_code_resend(rscode_args->email, CREATEACC_RESEND, NULL, NULL);
                else
                    rscode_res = remote_request_code_resend(rscode_args->email, UPDATEACC_RESEND,
                                                            rscode_args->old_email, token_b64);

                if (rscode_res == 0) {
                    free(rscode_args);
                    jobret(0, "Code resent", NULL);
                    goto break_rscode;
                }
            }

            if (rscode_res == E_NOCODEFOUND) {
                timeout = 0;

                int resend_req_res = -1;

                while (resend_req_res < 0 && timeout <= 8) {

                    if (timeout == 0)
                        timeout = 1;
                    else {
                        util_log(LOG_WARN, "%s request failed, retrying in %d seconds",
                                 rscode_args->mode == CREATEACC_RESEND ? "CREATEACC" : "UPDATEACC", timeout);
                        sleep(timeout);
                        timeout *= 2;
                    }

                    time_t resend_req_tmstmp     = 0;
                    char  *resend_cacc_token_b64 = NULL;

                    if (rscode_args->mode == CREATEACC_RESEND) {
                        CreateAccArgs *retry_req_args = (CreateAccArgs *)rscode_args->retry_args;

                        resend_req_res = remote_create_account(
                            retry_req_args->email, retry_req_args->username_hash, retry_req_args->password_hash,
                            retry_req_args->auth_pk, retry_req_args->rk, retry_req_args->salt,
                            retry_req_args->auth_seed_id, &resend_req_tmstmp, &resend_cacc_token_b64);

                    } else {

                        UpdateAccArgs *retry_req_args = (UpdateAccArgs *)rscode_args->retry_args;

                        resend_req_res = remote_update_account(
                            retry_req_args->old_email, token_b64, retry_req_args->email, retry_req_args->username_hash,
                            retry_req_args->password_hash, retry_req_args->auth_pk, retry_req_args->rk,
                            retry_req_args->salt, retry_req_args->auth_seed_id, &resend_req_tmstmp);
                    }

                    if (resend_req_res == DATA_WAIT) {
                        jobret(0, "Code resent", NULL);
                        goto break_rscode;
                    }
                }

                util_log(LOG_ERROR, "Server returned code %d while retrying %s request!", resend_req_res,
                         rscode_args->mode == CREATEACC_RESEND ? "CREATEACC" : "UPDATEACC");
                jobret(1, "Server returned unexpected code for retry request", NULL);
                goto break_rscode;
            }

            util_log(LOG_ERROR, "Failed to resend code! (error code %d)", rscode_res);
            jobret(-3, "Unexpected error while attempting to resend code!", NULL);

        break_rscode:
            pwmngr_disconnect();
            timeout = 0;
            break;

        case SYNC_VAULT_JOB:
            jobret(-1, "Unimplemented", NULL);
            break;

        default:
            jobret(-1, "Invalid job!", NULL);
            break;
        }
    }

#undef jobret
}

#endif