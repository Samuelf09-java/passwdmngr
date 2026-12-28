#include "ui/server_edit_box.h"
#include "ui/main_window.h"
#include "util.h"

G_DEFINE_FINAL_TYPE(ServerEditBox, server_edit_box, GTK_TYPE_BOX)

enum { SIGNAL_CA, SIGNAL_SAVE, SIGNAL_CANCEL, N_SIGNALS };

static guint server_edit_box_signals[N_SIGNALS];

static void on_select_ca_clicked(GtkButton *button, ServerEditBox *self) {
    X(button);
    g_signal_emit(self, server_edit_box_signals[SIGNAL_CA], 0);
}

static void on_save_clicked(GtkButton *button, ServerEditBox *self) {
    X(button);
    g_signal_emit(self, server_edit_box_signals[SIGNAL_SAVE], 0);
}

static void on_cancel_clicked(GtkButton *button, ServerEditBox *self) {
    X(button);
    g_signal_emit(self, server_edit_box_signals[SIGNAL_CANCEL], 0);
}

static void server_edit_box_class_init(ServerEditBoxClass *klass) {
    GtkWidgetClass *widget_class = GTK_WIDGET_CLASS(klass);

    gtk_widget_class_set_template_from_resource(widget_class, "/com/samuelf09/passwdmngr/serveredit_box.ui");

    REGISTER_CHILD(ServerEditBox, ip_entry);
    REGISTER_CHILD(ServerEditBox, port_entry);
    REGISTER_CHILD(ServerEditBox, ca_path_lbl);
    REGISTER_CHILD(ServerEditBox, select_ca_button);
    REGISTER_CHILD(ServerEditBox, save_button);
    REGISTER_CHILD(ServerEditBox, cancel_button);

    REGISTER_CALLBACK(on_select_ca_clicked);
    REGISTER_CALLBACK(on_save_clicked);
    REGISTER_CALLBACK(on_cancel_clicked);

    server_edit_box_signals[SIGNAL_CA] =
        g_signal_new("ca", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);

    server_edit_box_signals[SIGNAL_SAVE] =
        g_signal_new("save", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);

    server_edit_box_signals[SIGNAL_CANCEL] =
        g_signal_new("cancel", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL, G_TYPE_NONE, 0);
}

static void server_edit_box_init(ServerEditBox *self) {
    gtk_widget_init_template(GTK_WIDGET(self));
}