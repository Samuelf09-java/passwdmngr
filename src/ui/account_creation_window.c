#include "ui/account_creation_window.h"
#include "main.h"
#include "storage.h"
#include "ui/login_window.h"
#include "ui/main_window.h"
#include "util.h"

G_DEFINE_FINAL_TYPE(AccountCreationWindow, account_creation_window, GTK_TYPE_BOX)

#ifndef NO_CLOUD

void on_remote_account_created(const int ret_val, const char *msg, void *args);
void on_remote_code_verification(const int ret_val, const char *msg, void *args);
void on_remote_code_resent(const int ret_val, const char *msg, void *args);

typedef struct _FixEmailDialogData {
    GtkWidget     *dialog;
    GtkWidget     *email_entry;
    CreateAccArgs *retry_args;
} FixEmailDialogData;

typedef struct _VeriCodeDialogData {
    GtkWidget *dialog;
    GtkWidget *code_entry;
} VeriCodeDialogData;

static int        job_push_attempts   = 0;
static GtkWidget *vericode_dialog_win = NULL;

static gboolean show_mainwin_cb(gpointer data) {

    X(data);

    MainWindow *mainwin = g_object_new(MAIN_WINDOW_TYPE, NULL);
    register_actions(mainwin);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(mainwin));

    return G_SOURCE_REMOVE;
}

static gboolean warn_update_failed(gpointer data) {

    X(data);

    util_nonfatal_d(
        "Failed to update account timestamp/token! This may cause the client and server to be out of sync.");

    return G_SOURCE_REMOVE;
}

static gboolean warn_queue_full(gpointer data) {

    X(data);

    util_nonfatal_d("Failed to push createaccount job to queue (queue full)! Retrying in 10 seconds...");

    return G_SOURCE_REMOVE;
}

static gboolean warn_outstanding_code(gpointer data) {

    X(data);

    if (storage_cancel_cacc())
        util_nonfatal_d("Failed to undo account creation! This may result in corrupted data.");

    util_nonfatal_d(
        "Provided email already has an outstanding verification code! Reenter the code or use a different email.");

    return G_SOURCE_REMOVE;
}

static gboolean server_connect_failed(gpointer data) {

    X(data);

    if (storage_cancel_cacc())
        util_nonfatal_d("Failed to undo account creation! This may result in corrupted data.");

    util_nonfatal_d(
        "Failed find or connect to selected server! If you did not select a server, select or add one in the menu on "
        "the login page; if you had selected a server, make sure you have access to it (internet connection or "
        "authentication on a private network) and the server is running correctly.");

    LoginWindow *loginwin = g_object_new(LOGIN_WINDOW_TYPE, NULL);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(loginwin));

    return G_SOURCE_REMOVE;
}

static gboolean fatal_quit(gpointer data) {

    X(data);

    g_application_quit(G_APPLICATION(passwdmngr));

    return G_SOURCE_REMOVE;
}

static void on_resend_vericode_clicked(GtkButton *button, gpointer user_data) {

    X(button);

    CreateAccArgs *cacc_retry = (CreateAccArgs *)user_data;

    ResendCodeArgs *rscode_args = ec_calloc(1, sizeof(ResendCodeArgs));
    rscode_args->email          = cacc_retry->email;
    rscode_args->mode           = CREATEACC_RESEND;
    rscode_args->retry_args     = cacc_retry;

    SyncJob resend_job = {.type = REQ_CODE_RESEND_JOB, .args = rscode_args, .on_completion = on_remote_code_resent};
    remote_add_job(&resend_job);
}

static void on_submit_vericode_clicked(GtkButton *button, gpointer user_data) {

    X(button);

    VeriCodeDialogData *data = (VeriCodeDialogData *)user_data;

    const char *veri_code = gtk_editable_get_text(GTK_EDITABLE(data->code_entry));
    char       *end;

    if (!is_digit(*veri_code) || strlen(veri_code) != 6) {
        util_nonfatal_d("Invalid verification code! (must be 6 numbers 0-9)");
        return;
    }

    int code = (int)strtol(veri_code, &end, 10);

    if (end != veri_code + 6) {
        util_nonfatal_d("Invalid verification code! (must be 6 numbers 0-9)");
        return;
    }

    vericode_dialog_win = data->dialog; // used to close the window later

    if (storage_finish_cacc_code(code, on_remote_code_verification)) {
        util_nonfatal_d("An error occurred while trying to verify the provided code. Please check the logs and try "
                        "again if necessary.");
        return;
    }
}

static gboolean code_prompt(gpointer data) {

    GtkBuilder *builder = gtk_builder_new_from_resource("/com/samuelf09/passwdmngr/vericode_dialog.ui");

    GtkWidget *dialog     = GTK_WIDGET(gtk_builder_get_object(builder, "dialog"));
    GtkWidget *code_entry = GTK_WIDGET(gtk_builder_get_object(builder, "code_entry"));
    GtkWidget *resend_btn = GTK_WIDGET(gtk_builder_get_object(builder, "resend_btn"));
    GtkWidget *submit_btn = GTK_WIDGET(gtk_builder_get_object(builder, "submit_btn"));

    gtk_window_set_transient_for(GTK_WINDOW(dialog), GTK_WINDOW(root_window));

    VeriCodeDialogData *dialog_data = g_new0(VeriCodeDialogData, 1);
    dialog_data->dialog             = dialog;
    dialog_data->code_entry         = code_entry;

    g_signal_connect(resend_btn, "clicked", G_CALLBACK(on_resend_vericode_clicked), (CreateAccArgs *)data);
    g_signal_connect(submit_btn, "clicked", G_CALLBACK(on_submit_vericode_clicked), dialog_data);

    gtk_window_present(GTK_WINDOW(dialog));

    return G_SOURCE_REMOVE;
}

static void on_cancel_fixemail_clicked(GtkButton *button, gpointer user_data) {
    X(button);

    if (storage_cancel_cacc())
        util_nonfatal_d("Failed to undo account creation! This may result in corrupted data.");

    gtk_window_destroy(GTK_WINDOW(((FixEmailDialogData *)user_data)->dialog));
    g_free(user_data);

    LoginWindow *loginwin = g_object_new(LOGIN_WINDOW_TYPE, NULL);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(loginwin));
}

static void on_confirm_fixemail_clicked(GtkButton *button, gpointer user_data) {
    X(button);

    FixEmailDialogData *data = (FixEmailDialogData *)user_data;

    char *new_email = (char *)gtk_editable_get_text(GTK_EDITABLE(data->email_entry));

    util_log(LOG_DEBUG, "Retrying CREATEACC job with new email");

    if (storage_update_user_email(data->retry_args->username_hash, new_email)) {
        util_nonfatal_d("Failed to update user email!");
        return;
    }

    data->retry_args->email = new_email;

    SyncJob *retry_job       = ec_calloc(1, sizeof(SyncJob));
    retry_job->type          = CREATE_ACC_JOB;
    retry_job->args          = data->retry_args;
    retry_job->on_completion = on_remote_account_created;

    remote_add_job(retry_job);

    gtk_window_destroy(GTK_WINDOW(data->dialog));
    g_free(user_data);
}

static gboolean invalid_email(gpointer data) {

    GtkBuilder *builder = gtk_builder_new_from_resource("/com/samuelf09/passwdmngr/fixemail_dialog.ui");

    GtkWidget *dialog      = GTK_WIDGET(gtk_builder_get_object(builder, "dialog"));
    GtkWidget *email_entry = GTK_WIDGET(gtk_builder_get_object(builder, "email_entry"));
    GtkWidget *cancel_btn  = GTK_WIDGET(gtk_builder_get_object(builder, "cancel_btn"));
    GtkWidget *conf_btn    = GTK_WIDGET(gtk_builder_get_object(builder, "conf_btn"));

    gtk_window_set_transient_for(GTK_WINDOW(dialog), GTK_WINDOW(root_window));

    FixEmailDialogData *dialog_data = g_new0(FixEmailDialogData, 1);
    dialog_data->dialog             = dialog;
    dialog_data->email_entry        = email_entry;
    dialog_data->retry_args         = (CreateAccArgs *)data;

    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_cancel_fixemail_clicked), dialog_data);
    g_signal_connect(conf_btn, "clicked", G_CALLBACK(on_confirm_fixemail_clicked), dialog_data);

    gtk_window_present(GTK_WINDOW(dialog));

    return G_SOURCE_REMOVE;
}

static gboolean incorrect_code(gpointer data) {

    X(data);

    util_nonfatal_d("Incorrect verification code!");

    return G_SOURCE_REMOVE;
}

static gboolean expired_code(gpointer data) {

    X(data);

    util_nonfatal_d("Verification code expired/bugged; try resending it.");

    return G_SOURCE_REMOVE;
}

static gboolean close_vericode_dialog(gpointer data) {

    X(data);

    gtk_window_destroy(GTK_WINDOW(vericode_dialog_win));

    return G_SOURCE_REMOVE;
}

static gboolean warn_resend_failed(gpointer data) {

    X(data);

    util_nonfatal_d("Failed to resend code: invalid response from server. Server configuration may have changed, or "
                    "state may be out of sync.");

    return G_SOURCE_REMOVE;
}

static gboolean inform_resend_success(gpointer data) {

    X(data);

    util_info_d(
        "Verification code resent! This will be a different code than before, so make sure you use the correct one.");

    return G_SOURCE_REMOVE;
}

void on_remote_code_resent(const int ret_val, const char *msg, void *args) {

    X(msg);

    switch (ret_val) {

    case 0: // ok

        util_log(LOG_INFO, "Verification code resent successfully");
        job_push_attempts = 0;
        g_idle_add(inform_resend_success, NULL);

        break;

    case E_JOBQUEUEFULL: // Job queue full

        if (job_push_attempts > 3) {
            util_log(LOG_FATAL, "Failed to push RESENDCODE job to queue!");
            g_idle_add(fatal_quit, NULL);
            break;
        }

        job_push_attempts++;
        util_log(LOG_WARN, "Failed to push RESENDCODE job to queue; retrying in 10 seconds. (attempt %d/3)",
                 job_push_attempts);

        g_idle_add(warn_queue_full, NULL);
        sleep(10);

        SyncJob *retry_job       = ec_calloc(1, sizeof(SyncJob));
        retry_job->type          = REQ_CODE_RESEND_JOB;
        retry_job->args          = (ResendCodeArgs *)args;
        retry_job->on_completion = on_remote_code_resent;

        remote_add_job(retry_job);

        break;

    case -2: // invalid resend mode

        util_log(LOG_ERROR, "Invalid resend mode! (bug)");
        job_push_attempts = 0;
        g_idle_add(fatal_quit, NULL);

        break;

    case -1: // failed to connect to server

        util_log(LOG_ERROR, "Failed to connect to selected server!");
        job_push_attempts = 0;
        g_idle_add(server_connect_failed, NULL);

        break;

    case 1: // invalid response from server on second request

        util_log(LOG_WARN, "Invalid response from server on second resend attempt!");
        job_push_attempts = 0;
        g_idle_add(warn_resend_failed, NULL);

        break;

    default: // unknown/unexpected error

        util_log(
            LOG_FATAL,
            "Unexpected error while trying to resend verification code: remote_resend_code returned unhandled code!");
        job_push_attempts = 0;
        g_idle_add(fatal_quit, NULL);

        break;
    }
}

void on_remote_code_verification(const int ret_val, const char *msg, void *args) {

    X(msg);

    switch (ret_val) {

    case 0: // ok

        // convert fin* args to the format storage_finish_account_creation expects, in case of future struct changes
        CreateAccRet    *fin_args = ec_calloc(1, sizeof(CreateAccRet));
        FinCreateAccRet *fin_ret  = (FinCreateAccRet *)args;
        fin_args->tmstmp          = fin_ret->last_modified;
        fin_args->token_b64       = fin_ret->token_b64;

        if (storage_finish_account_creation(fin_args))
            g_idle_add(warn_update_failed, NULL);
        else
            util_log(LOG_INFO, "Remote account creation ok");

        free(fin_args);

        job_push_attempts = 0;

        g_idle_add(close_vericode_dialog, NULL);
        g_idle_add(show_mainwin_cb, NULL);

        break;

    case E_JOBQUEUEFULL: // Job queue full

        if (job_push_attempts > 3) {
            util_log(LOG_FATAL, "Failed to push FINCREATEACC job to queue!");
            g_idle_add(fatal_quit, NULL);
            break;
        }

        job_push_attempts++;
        util_log(LOG_WARN, "Failed to push FINCREATEACC job to queue; retrying in 10 seconds. (attempt %d/3)",
                 job_push_attempts);

        g_idle_add(warn_queue_full, NULL);
        sleep(10);

        SyncJob *retry_job       = ec_calloc(1, sizeof(SyncJob));
        retry_job->type          = FIN_CREATE_ACC_JOB;
        retry_job->args          = ((FinCreateAccRet *)args)->retry_args;
        retry_job->on_completion = on_remote_code_verification;

        remote_add_job(retry_job);

        break;

    case -1: // failed to connect to server

        util_log(LOG_ERROR, "Failed to connect to selected server!");
        job_push_attempts = 0;
        g_idle_add(server_connect_failed, NULL);

        break;

    case 1: // incorrect code

        util_log(LOG_ERROR, "Incorrect verification code entered!");
        job_push_attempts = 0;
        g_idle_add(incorrect_code, NULL);

        break;

    case 2: // E_EXPIRED_CODE (not removed from server-side array yet)
    case 3: // E_INVALID_DATA (code expired and removed, or never added to array (bug))

        util_log(LOG_ERROR, "Verification code expired or bugged; resend required");
        job_push_attempts = 0;
        g_idle_add(expired_code, NULL);

        break;

    default: // unknown/unexpected error

        util_log(
            LOG_FATAL,
            "Unexpected error while trying to finish creating remote account: remote_finish_create_account returned "
            "unhandled code %d!",
            (int)((FinCreateAccRet *)args)->last_modified);
        job_push_attempts = 0;
        g_idle_add(fatal_quit, NULL);
        break;
    }
}

void on_remote_account_created(const int ret_val, const char *msg, void *args) {

    X(msg);

    switch (ret_val) {

    case 0: // ok

        if (storage_finish_account_creation((CreateAccRet *)args))
            g_idle_add(warn_update_failed, NULL);
        else
            util_log(LOG_INFO, "Remote account creation ok");

        job_push_attempts = 0;

        g_idle_add(show_mainwin_cb, NULL);

        break;

    case E_JOBQUEUEFULL: // job queue full

        if (job_push_attempts > 3) {
            util_log(LOG_FATAL, "Failed to push CREATEACC job to queue!");
            g_idle_add(fatal_quit, NULL);
            break;
        }

        job_push_attempts++;
        util_log(LOG_WARN, "Failed to push CREATEACC job to queue; retrying in 10 seconds. (attempt %d/3)",
                 job_push_attempts);

        g_idle_add(warn_queue_full, NULL);
        sleep(10);

        SyncJob *retry_job       = ec_calloc(1, sizeof(SyncJob));
        retry_job->type          = CREATE_ACC_JOB;
        retry_job->args          = ((CreateAccRet *)args)->retry_args;
        retry_job->on_completion = on_remote_account_created;

        remote_add_job(retry_job);

        break;

    case -1: // failed to connect to server

        util_log(LOG_ERROR, "Failed to connect to selected server!");
        job_push_attempts = 0;
        g_idle_add(server_connect_failed, NULL);

        break;

    case 1: // prompt for verification code

        util_log(LOG_INFO, "Successful response from server; waiting for verification code from user");
        job_push_attempts = 0;
        g_idle_add(code_prompt, args); // forward retry CreateAccArgs for resend job

        break;

    case 2: // invalid email

        util_log(LOG_ERROR, "Invalid/duplicate email address %s!", ((CreateAccRet *)args)->retry_args->email);
        job_push_attempts = 0;
        g_idle_add(invalid_email, ((CreateAccRet *)args)->retry_args);

        break;

    case 3: // outstanding verification code

        util_log(LOG_ERROR,
                 "Provided email already has an outstanding verification code! Reenter the code or switch email");
        job_push_attempts = 0;
        g_idle_add(warn_outstanding_code, NULL); // resets account creation

        break;

    default: // unknown/unexpected error

        util_log(
            LOG_FATAL,
            "Unexpected error while trying to create remote account: remote_create_account returned unhandled code %d!",
            (int)((CreateAccRet *)args)->tmstmp);
        job_push_attempts = 0;
        g_idle_add(fatal_quit, NULL);
        break;
    }
}
#endif

static void on_create_account_clicked(GtkButton *button, AccountCreationWindow *self) {
    X(button);
#ifndef NO_CLOUD
    char *email      = strdup(gtk_editable_get_text(GTK_EDITABLE(self->email_entry)));
    bool  cloud_sync = gtk_check_button_get_active(GTK_CHECK_BUTTON(self->cloud_enabled_btn));
#endif
    char *uname          = strdup(gtk_editable_get_text(GTK_EDITABLE(self->uname_entry)));
    char *passwd         = strdup(gtk_editable_get_text(GTK_EDITABLE(self->passwd_entry)));
    char *confirm_passwd = strdup(gtk_editable_get_text(GTK_EDITABLE(self->confirm_passwd_entry)));

    if (strlen(uname) == 0 || strlen(passwd) == 0 || strlen(confirm_passwd) == 0) {
        util_nonfatal_d("Could not create account: fields cannot be blank");
        free(uname);
        free(passwd);
        free(confirm_passwd);
        return;
    }

    if (!strcmp(passwd, confirm_passwd)) {

#ifndef NO_CLOUD
        bool res = create_new_account(email, uname, passwd, cloud_sync, on_remote_account_created);
#else
        bool res = create_new_account(NULL, uname, passwd, false, NULL);
#endif
        if (!res) {
            util_nonfatal_d("Could not create account; check log for more information");
            free(uname);
            free(passwd);
            free(confirm_passwd);
        } else {
            util_log(LOG_INFO, "New user %s: local login successful", uname);
            free(uname);
            free(passwd);
            free(confirm_passwd);

#ifndef NO_CLOUD
            // disable 'create account' button so user doesn't get impatient and click it again :)
            gtk_widget_set_sensitive(GTK_WIDGET(button), false);
            // now wait on job callback
#else
            MainWindow *mainwin = g_object_new(MAIN_WINDOW_TYPE, NULL);
            register_actions(mainwin);
            gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(mainwin));
#endif
        }
    } else {
        util_nonfatal_d("Could not create account: passwords do not match");
        free(uname);
        free(passwd);
        free(confirm_passwd);
    }
}

static void on_cancel_clicked(GtkButton *button, AccountCreationWindow *self) {
    X(button);
    X(self);
    LoginWindow *loginwin = g_object_new(LOGIN_WINDOW_TYPE, NULL);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(loginwin));
}

static void on_cloud_enabled_toggled(GtkCheckButton *btn, AccountCreationWindow *self) {

    bool enabled = gtk_check_button_get_active(btn);
    if (enabled)
        gtk_widget_set_visible(self->email_entry, true);
    else
        gtk_widget_set_visible(self->email_entry, false);
}

static void account_creation_window_class_init(AccountCreationWindowClass *klass) {
    GtkWidgetClass *widget_class = GTK_WIDGET_CLASS(klass);

    gtk_widget_class_set_template_from_resource(widget_class, "/com/samuelf09/passwdmngr/account_creation_window.ui");

    REGISTER_CHILD(AccountCreationWindow, email_entry);
    REGISTER_CHILD(AccountCreationWindow, uname_entry);
    REGISTER_CHILD(AccountCreationWindow, passwd_entry);
    REGISTER_CHILD(AccountCreationWindow, confirm_passwd_entry);
    REGISTER_CHILD(AccountCreationWindow, cloud_enabled_btn);

    REGISTER_CALLBACK(on_create_account_clicked);
    REGISTER_CALLBACK(on_cancel_clicked);
    REGISTER_CALLBACK(on_cloud_enabled_toggled);
}

static void account_creation_window_init(AccountCreationWindow *self) {
    gtk_widget_init_template(GTK_WIDGET(self));

    gtk_window_set_title(GTK_WINDOW(root_window), "Password Manager - Create Account");
}
