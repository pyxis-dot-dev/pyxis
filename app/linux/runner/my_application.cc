#include "my_application.h"

#include <flutter_linux/flutter_linux.h>

#include "flutter/generated_plugin_registrant.h"

struct _MyApplication {
  GtkApplication parent_instance;
  char** dart_entrypoint_arguments;
  FlMethodChannel* drop_channel;
  gboolean dragging;
};

G_DEFINE_TYPE(MyApplication, my_application, GTK_TYPE_APPLICATION)

// Called when first Flutter frame received.
static void first_frame_cb(MyApplication* self, FlView* view) {
  gtk_widget_show(gtk_widget_get_toplevel(GTK_WIDGET(view)));
}

static gboolean on_drag_motion(GtkWidget* widget,
                               GdkDragContext* context,
                               gint x,
                               gint y,
                               guint time,
                               gpointer user_data) {
  (void)widget;
  (void)context;
  (void)x;
  (void)y;
  (void)time;
  MyApplication* self = MY_APPLICATION(user_data);
  if (!self->dragging) {
    self->dragging = TRUE;
    if (self->drop_channel != nullptr) {
      fl_method_channel_invoke_method(self->drop_channel, "hover", nullptr,
                                      nullptr, nullptr, nullptr);
    }
  }
  return FALSE;
}

static void on_drag_leave(GtkWidget* widget,
                          GdkDragContext* context,
                          guint time,
                          gpointer user_data) {
  (void)widget;
  (void)context;
  (void)time;
  MyApplication* self = MY_APPLICATION(user_data);
  if (self->dragging) {
    self->dragging = FALSE;
    if (self->drop_channel != nullptr) {
      fl_method_channel_invoke_method(self->drop_channel, "leave", nullptr,
                                      nullptr, nullptr, nullptr);
    }
  }
}

static void on_drag_data_received(GtkWidget* widget,
                                  GdkDragContext* context,
                                  gint x,
                                  gint y,
                                  GtkSelectionData* selection_data,
                                  guint info,
                                  guint time,
                                  gpointer user_data) {
  (void)widget;
  (void)x;
  (void)y;
  (void)info;
  MyApplication* self = MY_APPLICATION(user_data);
  self->dragging = FALSE;

  gboolean success = FALSE;
  gchar** uris = gtk_selection_data_get_uris(selection_data);
  if (uris != nullptr) {
    g_autoptr(FlValue) list = fl_value_new_list();
    for (gchar** p = uris; *p != nullptr; ++p) {
      g_autofree gchar* path = g_filename_from_uri(*p, nullptr, nullptr);
      if (path != nullptr && path[0] != '\0') {
        fl_value_append_take(list, fl_value_new_string(path));
      }
    }
    g_strfreev(uris);

    if (fl_value_get_length(list) > 0 && self->drop_channel != nullptr) {
      fl_method_channel_invoke_method(self->drop_channel, "drop", list, nullptr,
                                      nullptr, nullptr);
      success = TRUE;
    }
  }
  gtk_drag_finish(context, success, FALSE, time);
}

// Implements GApplication::activate.
static void my_application_activate(GApplication* application) {
  MyApplication* self = MY_APPLICATION(application);

  GtkWindow* window =
      GTK_WINDOW(gtk_application_window_new(GTK_APPLICATION(application)));
  gtk_window_set_default_size(window, 1280, 720);

  // If you want to use a header bar, uncomment the following lines.
  // Header bars are commonly used in GNOME based desktop environments and
  // allow additional widgets to be added to the title bar.
  // See https://docs.gtk.org/gtk3/class.HeaderBar.html
  // GtkHeaderBar* header_bar = GTK_HEADER_BAR(gtk_header_bar_new());
  // gtk_widget_show(GTK_WIDGET(header_bar));
  // gtk_header_bar_set_show_close_button(header_bar, TRUE);
  // gtk_window_set_titlebar(window, GTK_WIDGET(header_bar));

  gtk_window_set_title(window, "pyxis");

  g_autoptr(FlDartProject) project = fl_dart_project_new();
  fl_dart_project_set_dart_entrypoint_arguments(
      project, self->dart_entrypoint_arguments);

  FlView* view = fl_view_new(project);
  GdkRGBA background_color;
  // Background defaults to black, override it here if necessary, e.g. #00000000
  // for transparent.
  gdk_rgba_parse(&background_color, "#000000");
  fl_view_set_background_color(view, &background_color);
  gtk_widget_show(GTK_WIDGET(view));
  gtk_container_add(GTK_CONTAINER(window), GTK_WIDGET(view));

  // Show the window when Flutter renders.
  // Requires the view to be realized so we can start rendering.
  g_signal_connect_swapped(view, "first-frame", G_CALLBACK(first_frame_cb),
                           self);
  gtk_widget_realize(GTK_WIDGET(view));

  fl_register_plugins(FL_PLUGIN_REGISTRY(view));

  FlEngine* engine = fl_view_get_engine(view);
  FlBinaryMessenger* messenger = fl_engine_get_binary_messenger(engine);
  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  g_clear_object(&self->drop_channel);
  self->drop_channel = fl_method_channel_new(messenger, "dev.pyxis/drag_drop",
                                             FL_METHOD_CODEC(codec));
  self->dragging = FALSE;

  // Connect drag signals before gtk_drag_dest_set so on_drag_motion runs
  // before GTK's default motion handler (which returns TRUE and stops
  // emission).
  g_signal_connect(view, "drag-motion", G_CALLBACK(on_drag_motion), self);
  g_signal_connect(view, "drag-leave", G_CALLBACK(on_drag_leave), self);
  g_signal_connect(view, "drag-data-received",
                   G_CALLBACK(on_drag_data_received), self);

  static GtkTargetEntry kDropTargets[] = {
      {const_cast<gchar*>("text/uri-list"), 0, 0},
  };
  gtk_drag_dest_set(GTK_WIDGET(view),
                    static_cast<GtkDestDefaults>(GTK_DEST_DEFAULT_MOTION |
                                                 GTK_DEST_DEFAULT_DROP),
                    kDropTargets, G_N_ELEMENTS(kDropTargets), GDK_ACTION_COPY);

  gtk_widget_grab_focus(GTK_WIDGET(view));
}

// Implements GApplication::local_command_line.
static gboolean my_application_local_command_line(GApplication* application,
                                                  gchar*** arguments,
                                                  int* exit_status) {
  MyApplication* self = MY_APPLICATION(application);
  // Strip out the first argument as it is the binary name.
  self->dart_entrypoint_arguments = g_strdupv(*arguments + 1);

  g_autoptr(GError) error = nullptr;
  if (!g_application_register(application, nullptr, &error)) {
    g_warning("Failed to register: %s", error->message);
    *exit_status = 1;
    return TRUE;
  }

  g_application_activate(application);
  *exit_status = 0;

  return TRUE;
}

// Implements GApplication::startup.
static void my_application_startup(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application startup.

  G_APPLICATION_CLASS(my_application_parent_class)->startup(application);
}

// Implements GApplication::shutdown.
static void my_application_shutdown(GApplication* application) {
  // MyApplication* self = MY_APPLICATION(object);

  // Perform any actions required at application shutdown.

  G_APPLICATION_CLASS(my_application_parent_class)->shutdown(application);
}

// Implements GObject::dispose.
static void my_application_dispose(GObject* object) {
  MyApplication* self = MY_APPLICATION(object);
  g_clear_object(&self->drop_channel);
  g_clear_pointer(&self->dart_entrypoint_arguments, g_strfreev);
  G_OBJECT_CLASS(my_application_parent_class)->dispose(object);
}

static void my_application_class_init(MyApplicationClass* klass) {
  G_APPLICATION_CLASS(klass)->activate = my_application_activate;
  G_APPLICATION_CLASS(klass)->local_command_line =
      my_application_local_command_line;
  G_APPLICATION_CLASS(klass)->startup = my_application_startup;
  G_APPLICATION_CLASS(klass)->shutdown = my_application_shutdown;
  G_OBJECT_CLASS(klass)->dispose = my_application_dispose;
}

static void my_application_init(MyApplication* self) {
  self->drop_channel = nullptr;
  self->dragging = FALSE;
}

MyApplication* my_application_new() {
  // Set the program name to the application ID, which helps various systems
  // like GTK and desktop environments map this running application to its
  // corresponding .desktop file. This ensures better integration by allowing
  // the application to be recognized beyond its binary name.
  g_set_prgname(APPLICATION_ID);

  return MY_APPLICATION(g_object_new(my_application_get_type(),
                                     "application-id", APPLICATION_ID, "flags",
                                     G_APPLICATION_NON_UNIQUE, nullptr));
}
