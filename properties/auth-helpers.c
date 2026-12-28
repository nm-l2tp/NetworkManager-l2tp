/* SPDX-License-Identifier: GPL-2.0-or-later */
/***************************************************************************
 *
 * Copyright (C) 2008 - 2010 Dan Williams, <dcbw@redhat.com>
 * Copyright (C) 2008 - 2015 Red Hat, Inc.
 * Copyright (C) 2019 Douglas Kosovic, <doug@uq.edu.au>
 *
 */

#include "nm-default.h"

#include "auth-helpers.h"
#include "nm-l2tp-editor.h"

void
show_password_cb(GtkCheckButton *checkbutton, GtkEntry *password_entry)
{
    gtk_entry_set_visibility(password_entry, gtk_check_button_get_active(checkbutton));
}

/* Not set in the .ui file: gtk4-builder-tool does not convert the relation. */
void
set_labelled_by(GtkBuilder *builder, const char *widget_name, const char *label_name)
{
    GtkWidget *widget = GTK_WIDGET(gtk_builder_get_object(builder, widget_name));
    GtkWidget *label  = GTK_WIDGET(gtk_builder_get_object(builder, label_name));

#if GTK_CHECK_VERSION(4,0,0)
    gtk_accessible_update_relation(GTK_ACCESSIBLE(widget),
                                   GTK_ACCESSIBLE_RELATION_LABELLED_BY,
                                   label,
                                   NULL,
                                   -1);
#else
    atk_object_add_relationship(gtk_widget_get_accessible(widget),
                                ATK_RELATION_LABELLED_BY,
                                gtk_widget_get_accessible(label));
#endif
}
