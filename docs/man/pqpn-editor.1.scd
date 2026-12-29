PQPN-EDITOR(1) "pqpn" "User Commands"

# NAME

pqpn-editor - standalone desktop configuration editor and integrated screenshare viewer for PQPN

# SYNOPSIS

*pqpn-editor* [*--gtk*|*--qt*] [_URI_]

*pqpn-editor* *--viewer-stdio* [*--gtk*|*--qt*]

# DESCRIPTION

*pqpn-editor* is a graphical desktop application for creating and managing PQPN
VPN client profiles, gateway configurations, *kuipa*-sealed identities,
*NetworkManager* connections, interactive remote graphics sessions, and
in-session file transfers.

It supports both a GTK4 / Libadwaita interface and a Qt6 (PyQt6) interface.
When neither *--gtk* nor *--qt* is passed, *pqpn-editor* automatically selects
Qt6 on KDE Plasma and LXQt desktops (based on *$XDG_CURRENT_DESKTOP* and
*$DESKTOP_SESSION*) and GTK4 / Libadwaita elsewhere, falling back to the other
toolkit if the preferred bindings are unavailable.

When given a *pqpn://* invite URI (for example from a web browser or desktop
URI handler), *pqpn-editor* immediately re-executes itself after moving the
URI from the process arguments into a private environment variable so that
other local users cannot observe the one-time invite token in process listings.

# OPTIONS

*--gtk*
	Force the GTK4 / Libadwaita user interface (or GTK4 integrated viewer
	with *--viewer-stdio*).

*--qt*
	Force the Qt6 (PyQt6) user interface (or Qt6 integrated viewer with
	*--viewer-stdio*).

*--viewer-stdio*
	Run the integrated PQPN IronRDP remote graphics viewer attached to
	anonymous standard input and standard output pipes using the binary
	viewer protocol.  This mode is invoked automatically by
	*pqpn screenshare connect --viewer integrated* (and *--viewer auto* on
	*plain-in-e2e* hosts) and supports interactive video, keyboard/pointer
	input, audio, clipboard, and *PQPN_FILE_TRANSFER* DVC file transfers
	with zero loopback TCP ports.

_URI_
	Optional *pqpn://* one-time invite URI to redeem in the join dialog.

*-h*, *--help*
	Print usage information and exit.

# ENVIRONMENT

*XDG_CURRENT_DESKTOP*, *DESKTOP_SESSION*
	Used to choose between the Qt6 and GTK4 / Libadwaita toolkits when
	neither *--gtk* nor *--qt* is specified.

*XDG_CONFIG_HOME*
	Directory containing PQPN client profiles (*$XDG_CONFIG_HOME/pqpn*,
	default *~/.config/pqpn*).

# FILES

*~/.config/pqpn/\*.toml*
	Client profile configuration files managed by *pqpn-editor*.

*/usr/share/applications/org.pqpn.Editor.desktop*
	Desktop entry registering *pqpn-editor* and the *pqpn://* URI scheme.

# EXIT STATUS

*0*
	Normal exit.

*1*
	Neither GTK4 / Libadwaita nor PyQt6 bindings could be loaded, or an
	unrecoverable runtime error occurred.

# EXAMPLES

Launch the editor using the desktop's preferred toolkit:

```
pqpn-editor
```

Force the Qt6 interface:

```
pqpn-editor --qt
```

# SEE ALSO

*pqpn*(1), *pqpn-server*(8), *pqpn-screenshare-host*(8), *nmcli*(1)

# AUTHORS

The pqpn project contributors.
