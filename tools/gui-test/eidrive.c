// eidrive: real pointer and keyboard input for a headless KWin, through libei.
//
// It asks KWin for an input socket (org.kde.KWin.EIS.RemoteDesktop.connectToEIS on the
// session bus, so run it inside the private D-Bus session of the test compositor, as
// run.sh does) and replays steps read from stdin, one per line:
//
//   move X Y          absolute pointer position in screen pixels
//   click [right]     press and release a button (default left)
//   dclick            double click
//   scroll DY         vertical scroll by DY (positive: down)
//   key K [K...]      press keys together, release in reverse: "key ctrl n", "key enter"
//   type TEXT         type text (US layout, ASCII)
//   sleep MS          wait, while still processing compositor events
//   shot NAME         full-screen screenshot to $RV_GUI_OUT/NAME.png (Spectacle)
//   !COMMAND          run a shell command
//   # comment
//
// Build: cc -O1 -o eidrive eidrive.c $(pkg-config --cflags --libs gio-unix-2.0 libei-1.0)
#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <libei.h>
#include <linux/input-event-codes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static struct ei *ei;
static struct ei_device *ptr, *kbd;
static int ptr_ready, kbd_ready;
static uint32_t seq = 1;

// Process compositor events for `ms` milliseconds.
static void pump(int ms) {
    struct pollfd p = {.fd = ei_get_fd(ei), .events = POLLIN};
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long el = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000;
        if (el >= ms) break;
        if (poll(&p, 1, ms - el) > 0) ei_dispatch(ei);
        struct ei_event *e;
        while ((e = ei_get_event(ei))) {
            struct ei_device *d = ei_event_get_device(e);
            switch (ei_event_get_type(e)) {
            case EI_EVENT_SEAT_ADDED:
                ei_seat_bind_capabilities(ei_event_get_seat(e), EI_DEVICE_CAP_POINTER_ABSOLUTE, EI_DEVICE_CAP_BUTTON,
                                          EI_DEVICE_CAP_SCROLL, EI_DEVICE_CAP_KEYBOARD, NULL);
                break;
            case EI_EVENT_DEVICE_ADDED:
                if (ei_device_has_capability(d, EI_DEVICE_CAP_POINTER_ABSOLUTE) && !ptr) ptr = ei_device_ref(d);
                if (ei_device_has_capability(d, EI_DEVICE_CAP_KEYBOARD) && !kbd) kbd = ei_device_ref(d);
                break;
            case EI_EVENT_DEVICE_RESUMED:
                ei_device_start_emulating(d, seq++);
                if (d == ptr) ptr_ready = 1;
                if (d == kbd) kbd_ready = 1;
                break;
            case EI_EVENT_DISCONNECT:
                fprintf(stderr, "eidrive: the compositor disconnected\n");
                exit(1);
            default:
                break;
            }
            ei_event_unref(e);
        }
    }
}

static void frame(struct ei_device *d) {
    ei_device_frame(d, ei_now(ei));
    pump(15);
}

static void key(int code, bool down) {
    ei_device_keyboard_key(kbd, code, down);
    frame(kbd);
}

static int keycode(const char *n) {
    static const struct { const char *n; int c; } t[] = {
        {"ctrl", KEY_LEFTCTRL}, {"shift", KEY_LEFTSHIFT}, {"alt", KEY_LEFTALT}, {"super", KEY_LEFTMETA},
        {"enter", KEY_ENTER}, {"return", KEY_ENTER}, {"esc", KEY_ESC}, {"escape", KEY_ESC}, {"tab", KEY_TAB},
        {"space", KEY_SPACE}, {"backspace", KEY_BACKSPACE}, {"delete", KEY_DELETE}, {"up", KEY_UP}, {"down", KEY_DOWN},
        {"left", KEY_LEFT}, {"right", KEY_RIGHT}, {"home", KEY_HOME}, {"end", KEY_END}, {"pageup", KEY_PAGEUP},
        {"pagedown", KEY_PAGEDOWN}, {"f1", KEY_F1}, {"f2", KEY_F2}, {"f3", KEY_F3}, {"f4", KEY_F4}, {"f5", KEY_F5},
        {"f6", KEY_F6}, {"f7", KEY_F7}, {"f8", KEY_F8}, {"f9", KEY_F9}, {"f10", KEY_F10}, {"f11", KEY_F11},
        {"f12", KEY_F12}, {"comma", KEY_COMMA}, {"period", KEY_DOT}, {"minus", KEY_MINUS}, {"slash", KEY_SLASH},
        {"a", KEY_A}, {"b", KEY_B}, {"c", KEY_C}, {"d", KEY_D}, {"e", KEY_E}, {"f", KEY_F}, {"g", KEY_G}, {"h", KEY_H},
        {"i", KEY_I}, {"j", KEY_J}, {"k", KEY_K}, {"l", KEY_L}, {"m", KEY_M}, {"n", KEY_N}, {"o", KEY_O}, {"p", KEY_P},
        {"q", KEY_Q}, {"r", KEY_R}, {"s", KEY_S}, {"t", KEY_T}, {"u", KEY_U}, {"v", KEY_V}, {"w", KEY_W}, {"x", KEY_X},
        {"y", KEY_Y}, {"z", KEY_Z}, {"0", KEY_0}, {"1", KEY_1}, {"2", KEY_2}, {"3", KEY_3}, {"4", KEY_4}, {"5", KEY_5},
        {"6", KEY_6}, {"7", KEY_7}, {"8", KEY_8}, {"9", KEY_9}, {"-", KEY_MINUS}, {".", KEY_DOT}, {",", KEY_COMMA},
        {"/", KEY_SLASH}, {"=", KEY_EQUAL}, {";", KEY_SEMICOLON}, {"'", KEY_APOSTROPHE}, {"[", KEY_LEFTBRACE},
        {"]", KEY_RIGHTBRACE}, {"\\", KEY_BACKSLASH}, {"`", KEY_GRAVE},
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++)
        if (!strcasecmp(n, t[i].n)) return t[i].c;
    return -1;
}

// US layout: the shifted characters and their unshifted keys, position by position.
static const char *SHIFTED = "~!@#$%^&*()_+{}|:\"<>?";
static const char *UNSHIFTED = "`1234567890-=[]\\;',./";

static void type_char(char ch) {
    char buf[2] = {ch, 0};
    bool shift = false;
    const char *s;
    if (ch == ' ') {
        key(KEY_SPACE, true);
        key(KEY_SPACE, false);
        return;
    }
    if (ch >= 'A' && ch <= 'Z') {
        shift = true;
        buf[0] = (char)(ch - 'A' + 'a');
    } else if ((s = strchr(SHIFTED, ch))) {
        shift = true;
        buf[0] = UNSHIFTED[s - SHIFTED];
    }
    int c = keycode(buf);
    if (c < 0) {
        fprintf(stderr, "eidrive: cannot type '%c'\n", ch);
        return;
    }
    if (shift) key(KEY_LEFTSHIFT, true);
    key(c, true);
    key(c, false);
    if (shift) key(KEY_LEFTSHIFT, false);
}

static void screenshot(const char *name) {
    const char *dir = getenv("RV_GUI_OUT");
    char path[4096];
    snprintf(path, sizeof path, "%s/%s.png", dir ? dir : ".", name);
    pid_t pid = fork();
    if (pid == 0) {
        setenv("QT_QPA_PLATFORM", "wayland", 1);
        freopen("/dev/null", "w", stdout);
        freopen("/dev/null", "w", stderr);
        execlp("spectacle", "spectacle", "--background", "--nonotify", "--fullscreen", "--output", path, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    // Keep answering the compositor while Spectacle works.
    while (waitpid(pid, &st, WNOHANG) == 0) pump(50);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) fprintf(stderr, "eidrive: screenshot %s failed\n", name);
}

int main(void) {
    GError *err = NULL;
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &err);
    if (!bus) {
        fprintf(stderr, "eidrive: %s\n", err->message);
        return 1;
    }
    GUnixFDList *fds = NULL;
    // Capabilities as in the RemoteDesktop portal: 1 keyboard, 2 pointer.
    GVariant *r = g_dbus_connection_call_with_unix_fd_list_sync(
        bus, "org.kde.KWin", "/org/kde/KWin/EIS/RemoteDesktop", "org.kde.KWin.EIS.RemoteDesktop", "connectToEIS",
        g_variant_new("(i)", 3), G_VARIANT_TYPE("(hi)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, &fds, NULL, &err);
    if (!r) {
        fprintf(stderr, "eidrive: connectToEIS: %s\n", err->message);
        return 1;
    }
    gint32 h, cookie;
    g_variant_get(r, "(hi)", &h, &cookie);
    int fd = g_unix_fd_list_get(fds, h, &err);
    ei = ei_new_sender(NULL);
    ei_configure_name(ei, "eidrive");
    if (fd < 0 || ei_setup_backend_fd(ei, fd) < 0) {
        fprintf(stderr, "eidrive: cannot set up the input connection\n");
        return 1;
    }
    for (int i = 0; i < 100 && !(ptr_ready && kbd_ready); i++) pump(50);
    if (!ptr_ready || !kbd_ready) {
        fprintf(stderr, "eidrive: no input devices (pointer %d, keyboard %d)\n", ptr_ready, kbd_ready);
        return 1;
    }

    char line[4096];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\n")] = 0;
        if (line[0] == '!') {
            pump(10);
            if (system(line + 1) != 0) fprintf(stderr, "eidrive: command failed: %s\n", line + 1);
            continue;
        }
        char *cmd = strtok(line, " ");
        if (!cmd || cmd[0] == '#') continue;
        char *arg = strtok(NULL, "");
        if (!strcmp(cmd, "move") && arg) {
            double x = 0, y = 0;
            sscanf(arg, "%lf %lf", &x, &y);
            ei_device_pointer_motion_absolute(ptr, x, y);
            frame(ptr);
        } else if (!strcmp(cmd, "click") || !strcmp(cmd, "dclick")) {
            int btn = arg && !strcmp(arg, "right") ? BTN_RIGHT : BTN_LEFT;
            for (int i = 0; i < (cmd[0] == 'd' ? 2 : 1); i++) {
                ei_device_button_button(ptr, btn, true);
                frame(ptr);
                pump(60);
                ei_device_button_button(ptr, btn, false);
                frame(ptr);
                pump(60);
            }
        } else if (!strcmp(cmd, "scroll") && arg) {
            ei_device_scroll_delta(ptr, 0, atof(arg));
            frame(ptr);
        } else if (!strcmp(cmd, "key") && arg) {
            int codes[8], n = 0;
            for (char *k = strtok(arg, " "); k && n < 8; k = strtok(NULL, " ")) {
                int c = keycode(k);
                if (c < 0) fprintf(stderr, "eidrive: unknown key %s\n", k);
                else codes[n++] = c;
            }
            for (int i = 0; i < n; i++) key(codes[i], true);
            for (int i = n - 1; i >= 0; i--) key(codes[i], false);
        } else if (!strcmp(cmd, "type") && arg) {
            for (char *p = arg; *p; p++) type_char(*p);
        } else if (!strcmp(cmd, "sleep") && arg) {
            pump(atoi(arg));
        } else if (!strcmp(cmd, "shot") && arg) {
            screenshot(arg);
        } else {
            fprintf(stderr, "eidrive: cannot read step: %s%s%s\n", cmd, arg ? " " : "", arg ? arg : "");
        }
        pump(30);
    }
    pump(200);
    return 0;
}
