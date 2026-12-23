#pragma once

#include <QString>
#include <cstdint>

// Creates the QApplication, loads Main.qml and runs the event loop.
std::int32_t run_app();

// The Qt clipboard (used when the compositor has no data-control protocol). Secrets are
// marked with x-kde-passwordManagerHint so clipboard managers skip them.
void set_clipboard(const QString &text, bool secret);
// Empty the clipboard if it still holds `text`.
void clear_clipboard_if(const QString &text);

// Milliseconds since the epoch of the last key press, click or scroll in the app.
std::int64_t last_input_ms();
