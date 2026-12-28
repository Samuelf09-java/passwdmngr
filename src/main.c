#include "main.h"
#include "cli.h"
#include "storage.h"
#include "ui/login_window.h"
#include "ui/main_window.h"
#include "util.h"
#include <sodium.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#endif
#ifndef NO_CLOUD
#include "remote.h"
#endif

AppMode mode;

GtkApplication *passwdmngr  = NULL;
GtkWindow      *root_window = NULL;

static bool app_init() {

    util_log(LOG_INFO, "Started passwdmngr app");
    util_log(LOG_DEBUG, "Debug messages are enabled");

    if (sodium_init() < 0) {
        util_log(LOG_FATAL, "Failed to initialize libsodium");
        return false;
    }

    // Verify app files are present
    char *root = util_get_app_dir();
    if (!root) {
        util_log(LOG_FATAL, "Could not determine app data directory.");
        return false;
    }

    if (!dir_exists(root)) {
        g_mkdir_with_parents(root, 0755);
        util_log(LOG_DEBUG, "App dir does not exist; creating it (first install or data wipe)");
    }

    char *user_vaults_dir = ec_malloc(strlen(root) + strlen("vaults") + 1);
    sprintf(user_vaults_dir, "%svaults", root);
    if (!dir_exists(user_vaults_dir))
        g_mkdir_with_parents(user_vaults_dir, 0755);

    char *accounts_path = util_get_accounts_file();
    char *pref_path     = util_get_prefs_file();

    gchar *contents    = NULL;
    gsize  length      = 0;
    bool   file_exists = g_file_get_contents(accounts_path, &contents, &length, NULL);
    g_free(contents);
    contents = NULL;

    // If accounts.bin does not exist, write empty header
    if (!file_exists || length == 0)
        if (!init_accounts()) {
            util_log(LOG_ERROR, "Failed to initialize accounts.bin");
            free(accounts_path);
            free(pref_path);
            free(user_vaults_dir);
            free(root);
            return false;
        }

    length      = 0;
    file_exists = g_file_get_contents(pref_path, &contents, &length, NULL);
    g_free(contents);
    contents = NULL;

    // Same for preferences.json
    if (!file_exists || length == 0)
        init_pref_json(pref_path);

    char *servers_path = util_get_servers_file();

    length      = 0;
    file_exists = g_file_get_contents(servers_path, &contents, &length, NULL);
    free(servers_path);
    g_free(contents);
    contents = NULL;

    free(accounts_path);
    free(pref_path);
    free(user_vaults_dir);
    free(root);

    // Same for servers.json
    if (!file_exists || length == 0)
        if (!init_servers()) {
            util_log(LOG_FATAL, "Failed to initialize servers.json!");
            return false;
        }

    // Load accounts.bin
    if (!load_accounts()) {
        util_log(LOG_FATAL, "Failed to load account data from accounts.bin; check log for more information");
        return false;
    }

    if (load_servers() < 0) {
        util_log(LOG_FATAL, "Failed to load server list from servers.json!");
        return false;
    }

#ifndef NO_CLOUD

    pthread_t cloud_tid;
    pthread_create(&cloud_tid, NULL, cloud_thread, NULL); // cloud sync worker
    pthread_detach(cloud_tid);

#endif

    return true;
}

static void on_activate(GtkApplication *app) {

    util_log(LOG_DEBUG, "Runtime gtk v%d.%d.%d", gtk_get_major_version(), gtk_get_minor_version(),
             gtk_get_micro_version());

    passwdmngr = app;

    GtkSettings *settings = gtk_settings_get_default();
    g_object_set(settings, "gtk-application-prefer-dark-theme", TRUE, NULL);

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_resource(provider, "/com/samuelf09/passwdmngr/style.css");

    gtk_style_context_add_provider_for_display(gdk_display_get_default(), GTK_STYLE_PROVIDER(provider),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    GtkApplicationWindow *win = GTK_APPLICATION_WINDOW(gtk_application_window_new(app));
    root_window               = GTK_WINDOW(win);
    gtk_window_set_default_size(root_window, 1200, 800);

    LoginWindow *login_win = g_object_new(LOGIN_WINDOW_TYPE, NULL);
    gtk_window_set_child(GTK_WINDOW(root_window), GTK_WIDGET(login_win));

    if (!app_init()) {
        util_log(LOG_FATAL, "app_init failed");
        g_application_quit(G_APPLICATION(passwdmngr));
    }

    gtk_window_present(GTK_WINDOW(win));
}

static void on_shutdown(GApplication *app, gpointer user_data) {

    X(app);
    X(user_data);

    if (entries)
        wipe_passwd_entries(entries, num_entries);
    entries     = NULL;
    num_entries = 0;
    wipe_keys();
    if (username) {
        free(username);
        username = NULL;
    }

    if (accounts)
        free(accounts);

    util_log(LOG_INFO, "App shut down (cleanup successful)");
}

static int run_cli(int argc, char **argv) {

    X(argc);
    X(argv);

    mode = CLI;

#ifdef _WIN32
    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        AllocConsole();
    }

    freopen("CONOUT$", "w", stdout);
    freopen("CONOUT$", "w", stderr);
    freopen("CONIN$", "r", stdin);
#endif

    if (!app_init()) {
        util_log(LOG_FATAL, "app init failed");
        exit(-1);
    }

    util_log(LOG_INFO, "passwdmngr started in cli mode");

    if (!cli_init()) {
        util_log(LOG_FATAL, "cli init failed");
        exit(-2);
    }

    int exit_code = cli_run_shell();

    on_shutdown(NULL, NULL);
    return exit_code;
}

int main(int argc, char **argv) {

    if (argc > 1) {
        if (!strcmp(argv[1], "--cli")) {
            for (int i = 2; i < argc; i++)
                util_log(LOG_WARN, "Ignoring unrecognized argument '%s'", argv[i]);
            return run_cli(argc, argv); // Run in cli mode
        } else {
            for (int i = 1; i < argc; i++)
                util_log(LOG_WARN, "Ignoring unrecognized argument '%s'", argv[i]);
        }
    }

    mode = GUI;

    GtkApplication *app = gtk_application_new("com.samuelf09.passwdmngr", G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    g_signal_connect(app, "shutdown", G_CALLBACK(on_shutdown), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);

    return status;
}
