#pragma once

#include <gtk/gtk.h>

#define SERVER_EDIT_BOX_TYPE (server_edit_box_get_type())
G_DECLARE_FINAL_TYPE(ServerEditBox, server_edit_box, SERVER, EDIT_BOX, GtkBox)

struct _ServerEditBox {
    GtkBox parent_instance;

    GtkWidget *ip_entry;
    GtkWidget *port_entry;

    GtkWidget *ca_path_lbl;

    GtkWidget *select_ca_button;
    GtkWidget *save_button;
    GtkWidget *cancel_button;

    int id;
};