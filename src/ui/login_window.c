#include "ui/login_window.h"
#include "crypto.h"
#include "main.h"
#include "storage.h"
#include "ui/account_creation_window.h"
#include "ui/main_window.h"
#include "ui/server_edit_box.h"
#include "util.h"

G_DEFINE_FINAL_TYPE(LoginWindow, login_window, GTK_TYPE_BOX)

#ifndef NO_CLOUD
typedef struct ServerEntryUI {
    int         id;
    ServerEntry entry;
    GtkWidget  *sbox; // container
    GtkWidget  *select_rbtn;
    GtkWidget  *edit_btn;
    GtkWidget  *del_btn;
} ServerEntryUI;

typedef struct ServerDialogData {
    GtkWidget *dialog;
    GtkWidget *main_view_box;
    GtkWidget *servers_box;
    GtkWidget *edit_area;
    GtkWidget *add_server_btn;
    GtkWidget *cancel_btn;
    GtkWidget *save_btn;

    ServerEntryUI *servers;        // array of server rows
    int            num_ui_servers; // count of rows
} ServerDialogData;

typedef struct EditData {
    ServerDialogData *sdata;
    ServerEntryUI    *entry;
} EditData;

typedef struct RelogDialogData {
    GtkWidget *dialog;
    GtkWidget *uname_entry;
    GtkWidget *passwd_entry;
    GtkWidget *cancel_btn;
    GtkWidget *login_btn;
} RelogDialogData;

static void on_servers_clicked(GtkButton *button, LoginWindow *self);

static void box_remove_children(GtkBox *box) {
    GtkWidget *child = gtk_widget_get_first_child(GTK_WIDGET(box));
    while (child != NULL) {
        GtkWidget *next = gtk_widget_get_next_sibling(child);
        gtk_box_remove(box, child);
        child = next;
    }
}

gboolean open_mainwin(gpointer data) {

    X(data);

    MainWindow *mainwin = g_object_new(MAIN_WINDOW_TYPE, NULL);
    register_actions(mainwin);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(mainwin));

    return G_SOURCE_REMOVE;
}

gboolean show_warning(gpointer data) {

    util_nonfatal_d((const char *)data);

    return G_SOURCE_REMOVE;
}

static void on_login_relog_clicked(GtkButton *button, gpointer data) {

    X(button);

    RelogDialogData *rdata = (RelogDialogData *)data;

    const char *uname  = gtk_editable_get_text(GTK_EDITABLE(rdata->uname_entry));
    const char *passwd = gtk_editable_get_text(GTK_EDITABLE(rdata->passwd_entry));

    if (!strlen(uname) || !strlen(passwd)) {
        util_nonfatal_d("Missing username/password!");
        if (strlen(passwd))
            sodium_memzero((char *)passwd, strlen(passwd));
        return;
    }

    if (verify_account(uname, passwd)) {

        sodium_memzero((char *)passwd, strlen(passwd));

        // read/write to reencrypt with new password (assuming it was changed)
        if (!storage_read_user_vault()) {
            util_fatal_d("Failed to read user vault!");
            return;
        }

        free(username); // set to old username
        username = strdup(uname);

        if (!storage_write_user_vault()) {
            util_fatal_d("Failed to write user vault to disk!");
            return;
        }

        open_mainwin(NULL);
    } else
        util_nonfatal_d("Invalid username/password!");

    gtk_window_destroy(GTK_WINDOW(rdata->dialog));
}

static void on_cancel_relog_clicked(GtkButton *button, gpointer data) {

    X(button);

    util_log(LOG_INFO, "Canceling relog operation; old credentials will no longer work");
    gtk_window_destroy(GTK_WINDOW(((RelogDialogData *)data)->dialog));
    g_free(data);
}

gboolean login_reverify_passwd(gpointer data) {

    X(data);

    GtkBuilder *builder = gtk_builder_new_from_resource("/com/samuelf09/passwdmngr/relogin_dialog.ui");

    GtkWidget *dialog       = GTK_WIDGET(gtk_builder_get_object(builder, "dialog"));
    GtkWidget *uname_entry  = GTK_WIDGET(gtk_builder_get_object(builder, "uname_entry"));
    GtkWidget *passwd_entry = GTK_WIDGET(gtk_builder_get_object(builder, "passwd_entry"));
    GtkWidget *cancel_btn   = GTK_WIDGET(gtk_builder_get_object(builder, "cancel_btn"));
    GtkWidget *login_btn    = GTK_WIDGET(gtk_builder_get_object(builder, "login_btn"));

    gtk_window_set_transient_for(GTK_WINDOW(dialog), GTK_WINDOW(root_window));

    RelogDialogData *dialog_data = g_new0(RelogDialogData, 1);
    dialog_data->dialog          = dialog;
    dialog_data->uname_entry     = uname_entry;
    dialog_data->passwd_entry    = passwd_entry;
    dialog_data->cancel_btn      = cancel_btn;
    dialog_data->login_btn       = login_btn;

    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_cancel_relog_clicked), dialog_data);
    g_signal_connect(login_btn, "clicked", G_CALLBACK(on_login_relog_clicked), dialog_data);

    gtk_window_present(GTK_WINDOW(dialog));

    return G_SOURCE_REMOVE;
}
#endif

static void on_login_clicked(GtkButton *button, LoginWindow *self) {
    X(button);
    const char *uname  = gtk_editable_get_text(GTK_EDITABLE(self->uname_entry));
    const char *passwd = gtk_editable_get_text(GTK_EDITABLE(self->passwd_entry));

    if (verify_account(uname, passwd)) {
        username = strdup(uname);

        if (storage_login((char *)uname, (char *)passwd)) {
            util_fatal_d("Failed to login user!");
            return;
        }

#ifdef NO_CLOUD
        MainWindow *mainwin = g_object_new(MAIN_WINDOW_TYPE, NULL);
        register_actions(mainwin);
        gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(mainwin));

        util_log(LOG_INFO, "User %s: Login successful", uname);
#else
        util_log(LOG_INFO, "Attempting remote login...");
#endif
    } else
        util_nonfatal_d("Invalid username or password");
}

static void on_account_button_clicked(GtkButton *button, LoginWindow *self) {
    X(button);
    X(self);
    AccountCreationWindow *create_account_win = g_object_new(ACCOUNT_CREATION_WINDOW_TYPE, NULL);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(create_account_win));
}

#ifndef NO_CLOUD

static void on_ca_selected(GObject *source, GAsyncResult *result, gpointer data) {
    GtkFileDialog *dialog = GTK_FILE_DIALOG(source);
    GError        *error  = NULL;

    GFile *file = gtk_file_dialog_open_finish(dialog, result, &error);

    if (file != NULL) {
        char *filename = g_file_get_path(file);

        if (filename != NULL) {
            gtk_label_set_text(GTK_LABEL(((ServerEditBox *)data)->ca_path_lbl), filename);
            g_free(filename);
        }

        g_object_unref(file);
    } else {
        if (!g_error_matches(error, GTK_DIALOG_ERROR, GTK_DIALOG_ERROR_DISMISSED))
            util_log(LOG_WARN, "File selection failed: %s", error->message);

        g_clear_error(&error);
    }
}

static void on_sedit_select_ca(ServerEditBox *self, gpointer data) {
    GtkFileDialog *dialog = gtk_file_dialog_new();

    gtk_file_dialog_set_title(dialog, "Select server's Certificate Authority (CA) file");
    gtk_file_dialog_open(dialog, GTK_WINDOW(((EditData *)data)->sdata->dialog), NULL, on_ca_selected, self);
    g_object_unref(dialog);
}

static void on_sedit_save(ServerEditBox *self, gpointer data) {

    ServerDialogData *sdata = ((EditData *)data)->sdata;

    const char *new_ip      = gtk_editable_get_text(GTK_EDITABLE(self->ip_entry));
    const char *new_port    = gtk_editable_get_text(GTK_EDITABLE(self->port_entry));
    const char *new_ca_path = gtk_label_get_text(GTK_LABEL(self->ca_path_lbl));

    int p_len = strlen(new_port);

    if (!strlen(new_ip) || !p_len || !strlen(new_ca_path) || !is_digit(*new_port) || p_len > 5) {
        util_nonfatal_d("Invalid server options! (fields cannot be blank & 'port' must be a positive integer < 65536)");
        return;
    }

    char    *p_end;
    uint16_t port = (uint16_t)strtoul(new_port, &p_end, 10);

    if (new_port + p_len != p_end) {
        util_nonfatal_d("Invalid port! (must be in range '0 < port < 65536')");
        return;
    }

    free(server_entries[((EditData *)data)->entry->id].ip);
    free(server_entries[((EditData *)data)->entry->id].ca);
    server_entries[((EditData *)data)->entry->id].ip    = (char *)new_ip;
    server_entries[((EditData *)data)->entry->id].port  = port;
    server_entries[((EditData *)data)->entry->id].ca    = (char *)new_ca_path;
    sdata->servers[((EditData *)data)->entry->id].entry = server_entries[((EditData *)data)->entry->id];

    gtk_window_destroy(GTK_WINDOW(sdata->dialog));
    on_servers_clicked(NULL, NULL); // rebuild window
}

static void on_sedit_cancel(ServerEditBox *self, gpointer data) {

    X(self);

    ServerDialogData *sdata = ((EditData *)data)->sdata;

    box_remove_children(GTK_BOX(sdata->edit_area));
    gtk_widget_set_visible(sdata->main_view_box, true);
}

static void on_edit_server_clicked(GtkButton *button, gpointer data) {
    X(button);

    ServerDialogData *sdata = ((EditData *)data)->sdata;

    ServerEditBox *edit_box = g_object_new(SERVER_EDIT_BOX_TYPE, NULL);
    g_signal_connect(edit_box, "ca", G_CALLBACK(on_sedit_select_ca), data);
    g_signal_connect(edit_box, "save", G_CALLBACK(on_sedit_save), data);
    g_signal_connect(edit_box, "cancel", G_CALLBACK(on_sedit_cancel), data);

    edit_box->id = ((EditData *)data)->entry->id;
    gtk_editable_set_text(GTK_EDITABLE(edit_box->ip_entry), server_entries[edit_box->id].ip);
    char *port = ec_malloc(6);
    sprintf(port, "%" PRIu16, server_entries[edit_box->id].port);
    gtk_editable_set_text(GTK_EDITABLE(edit_box->port_entry), port);
    free(port);
    gtk_label_set_text(GTK_LABEL(edit_box->ca_path_lbl), server_entries[edit_box->id].ca);

    gtk_widget_set_visible(sdata->main_view_box, false);
    box_remove_children(GTK_BOX(sdata->edit_area));
    gtk_box_append(GTK_BOX(sdata->edit_area), GTK_WIDGET(edit_box));
}

static void on_del_server_clicked(GtkButton *button, gpointer data) {
    X(button);

    EditData *edata = (EditData *)data;

    if (storage_remove_server(edata->entry->id)) {
        util_nonfatal_d("Failed to delete server entry!");
        return;
    }

    gtk_window_destroy(GTK_WINDOW(edata->sdata->dialog));
    on_servers_clicked(NULL, NULL); // rebuild ui
}

static void on_sadd_select_ca(ServerEditBox *self, gpointer data) {

    GtkFileDialog *dialog = gtk_file_dialog_new();

    gtk_file_dialog_set_title(dialog, "Select server's Certificate Authority (CA) file");
    gtk_file_dialog_open(dialog, GTK_WINDOW(((ServerDialogData *)data)->dialog), NULL, on_ca_selected, self);
    g_object_unref(dialog);
}

static void on_sadd_save(ServerEditBox *self, gpointer data) {

    ServerDialogData *sdata = (ServerDialogData *)data;

    const char *new_ip      = gtk_editable_get_text(GTK_EDITABLE(self->ip_entry));
    const char *new_port    = gtk_editable_get_text(GTK_EDITABLE(self->port_entry));
    const char *new_ca_path = gtk_label_get_text(GTK_LABEL(self->ca_path_lbl));

    int p_len = strlen(new_port);

    if (!strlen(new_ip) || !p_len || !strlen(new_ca_path) || !is_digit(*new_port) || p_len > 5) {
        util_nonfatal_d("Invalid server options! (fields cannot be blank & 'port' must be a positive integer < 65536)");
        return;
    }

    char    *p_end;
    uint16_t port = (uint16_t)strtoul(new_port, &p_end, 10);

    if (new_port + p_len != p_end) {
        util_nonfatal_d("Invalid port! (must be in range '0 < port < 65536')");
        return;
    }

    ServerEntry new_entry = {.ip = (char *)new_ip, .port = port, .ca = (char *)new_ca_path, .selected = false};

    if (storage_add_server(&new_entry)) {
        util_nonfatal_d("Failed to add new server entry!");
        return;
    }

    gtk_window_destroy(GTK_WINDOW(sdata->dialog));
    on_servers_clicked(NULL, NULL); // rebuild window
}

static void on_sadd_cancel(ServerEditBox *self, gpointer data) {

    X(self);

    ServerDialogData *sdata = (ServerDialogData *)data;

    box_remove_children(GTK_BOX(sdata->edit_area));
    gtk_widget_set_visible(sdata->main_view_box, true);
}

static void on_add_server_clicked(GtkButton *button, gpointer data) {
    X(button);

    ServerDialogData *sdata = (ServerDialogData *)data;

    gtk_widget_set_visible(sdata->main_view_box, false);
    box_remove_children(GTK_BOX(sdata->edit_area));

    ServerEditBox *edit_box = g_object_new(SERVER_EDIT_BOX_TYPE, NULL);
    g_signal_connect(edit_box, "ca", G_CALLBACK(on_sadd_select_ca), data);
    g_signal_connect(edit_box, "save", G_CALLBACK(on_sadd_save), data);
    g_signal_connect(edit_box, "cancel", G_CALLBACK(on_sadd_cancel), data);
    edit_box->id = sdata->num_ui_servers;
    gtk_box_append(GTK_BOX(sdata->edit_area), GTK_WIDGET(edit_box));
}

static void on_cancel_servers_clicked(GtkButton *button, gpointer data) {
    X(button);

    gtk_window_destroy(GTK_WINDOW(((ServerDialogData *)data)->dialog));
    g_free(data);
}

static void on_save_servers_clicked(GtkButton *button, gpointer data) {
    X(button);

    for (int i = 0; i < ((ServerDialogData *)data)->num_ui_servers; i++) {
        if (gtk_check_button_get_active(GTK_CHECK_BUTTON(((ServerDialogData *)data)->servers[i].select_rbtn)))
            server_entries[((ServerDialogData *)data)->servers[i].id].selected = true;
        else
            server_entries[((ServerDialogData *)data)->servers[i].id].selected = false;
    }

    if (!save_servers())
        util_log(LOG_ERROR, "Failed to save servers array to disk!");

    gtk_window_destroy(GTK_WINDOW(((ServerDialogData *)data)->dialog));
    free(((ServerDialogData *)data)->servers);
    g_free(data);
}

static void on_servers_clicked(GtkButton *button, LoginWindow *self) {
    X(button);
    X(self);

    GtkBuilder *builder = gtk_builder_new_from_resource("/com/samuelf09/passwdmngr/selectserver_dialog.ui");

    GtkWidget *dialog         = GTK_WIDGET(gtk_builder_get_object(builder, "dialog"));
    GtkWidget *main_view_box  = GTK_WIDGET(gtk_builder_get_object(builder, "main_view_box"));
    GtkWidget *servers_box    = GTK_WIDGET(gtk_builder_get_object(builder, "servers_box"));
    GtkWidget *edit_area      = GTK_WIDGET(gtk_builder_get_object(builder, "edit_area"));
    GtkWidget *add_server_btn = GTK_WIDGET(gtk_builder_get_object(builder, "add_server_btn"));
    GtkWidget *cancel_btn     = GTK_WIDGET(gtk_builder_get_object(builder, "cancel_btn"));
    GtkWidget *save_btn       = GTK_WIDGET(gtk_builder_get_object(builder, "save_btn"));

    gtk_window_set_transient_for(GTK_WINDOW(dialog), GTK_WINDOW(root_window));

    ServerDialogData *dialog_data = g_new0(ServerDialogData, 1);
    dialog_data->dialog           = dialog;
    dialog_data->main_view_box    = main_view_box;
    dialog_data->servers_box      = servers_box;
    dialog_data->edit_area        = edit_area;
    dialog_data->add_server_btn   = add_server_btn;
    dialog_data->cancel_btn       = cancel_btn;
    dialog_data->save_btn         = save_btn;

    dialog_data->servers = ec_calloc(num_servers, sizeof(ServerEntryUI));

    for (int i = 0; i < num_servers; i++) {

        dialog_data->servers[i].id    = i;
        dialog_data->servers[i].entry = server_entries[i];
        dialog_data->num_ui_servers++;

        GtkWidget *sbox              = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        dialog_data->servers[i].sbox = sbox;

        char *server_label = ec_malloc(strlen(server_entries[i].ip) + 5 + 1);
        sprintf(server_label, "%s:%" PRIu16, server_entries[i].ip, server_entries[i].port);

        dialog_data->servers[i].select_rbtn = gtk_check_button_new_with_label(server_label);
        free(server_label);

        if (i > 0)
            gtk_check_button_set_group(GTK_CHECK_BUTTON(dialog_data->servers[i].select_rbtn),
                                       GTK_CHECK_BUTTON(dialog_data->servers[0].select_rbtn));

        gtk_check_button_set_active(GTK_CHECK_BUTTON(dialog_data->servers[i].select_rbtn), server_entries[i].selected);

        gtk_box_append(GTK_BOX(sbox), dialog_data->servers[i].select_rbtn);

        dialog_data->servers[i].edit_btn = gtk_button_new_from_icon_name("document-edit-symbolic");
        gtk_widget_set_valign(dialog_data->servers[i].edit_btn, GTK_ALIGN_CENTER);
        gtk_widget_add_css_class(dialog_data->servers[i].edit_btn, "edit-button");
        dialog_data->servers[i].del_btn = gtk_button_new_from_icon_name("user-trash-symbolic");
        gtk_widget_set_valign(dialog_data->servers[i].del_btn, GTK_ALIGN_CENTER);
        gtk_widget_add_css_class(dialog_data->servers[i].del_btn, "edit-button");
        EditData *edit_data = ec_calloc(1, sizeof(EditData));
        edit_data->sdata    = dialog_data;
        edit_data->entry    = &dialog_data->servers[i];
        g_signal_connect(dialog_data->servers[i].edit_btn, "clicked", G_CALLBACK(on_edit_server_clicked), edit_data);
        g_signal_connect(dialog_data->servers[i].del_btn, "clicked", G_CALLBACK(on_del_server_clicked), edit_data);
        gtk_box_append(GTK_BOX(sbox), dialog_data->servers[i].edit_btn);
        gtk_box_append(GTK_BOX(sbox), dialog_data->servers[i].del_btn);

        gtk_box_append(GTK_BOX(servers_box), sbox);
    }

    g_signal_connect(add_server_btn, "clicked", G_CALLBACK(on_add_server_clicked), dialog_data);
    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_cancel_servers_clicked), dialog_data);
    g_signal_connect(save_btn, "clicked", G_CALLBACK(on_save_servers_clicked), dialog_data);

    gtk_window_present(GTK_WINDOW(dialog));
}
#endif

static void login_window_class_init(LoginWindowClass *klass) {
    GtkWidgetClass *widget_class = GTK_WIDGET_CLASS(klass);

    gtk_widget_class_set_template_from_resource(widget_class, "/com/samuelf09/passwdmngr/login_window.ui");

    REGISTER_CHILD(LoginWindow, logo);
    REGISTER_CHILD(LoginWindow, uname_entry);
    REGISTER_CHILD(LoginWindow, passwd_entry);
    REGISTER_CHILD(LoginWindow, login_button);

    REGISTER_CALLBACK(on_login_clicked);
    REGISTER_CALLBACK(on_account_button_clicked);

#ifndef NO_CLOUD
    REGISTER_CHILD(LoginWindow, servers_btn);
    REGISTER_CALLBACK(on_servers_clicked);
#endif
}

static void login_window_init(LoginWindow *self) {
    gtk_widget_init_template(GTK_WIDGET(self));

    gtk_window_set_title(GTK_WINDOW(root_window), "Password Manager - Login");
}
