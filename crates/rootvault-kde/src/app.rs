//! The C++ side: the `QApplication` (cxx-qt-lib has none), the Qt clipboard and the
//! input watch for the idle lock.

#[cxx_qt::bridge]
pub mod ffi {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    unsafe extern "C++" {
        include!("rootvault-kde/cpp/run.h");
        fn run_app() -> i32;
        fn set_clipboard(text: &QString, secret: bool);
        fn clear_clipboard_if(text: &QString);
        fn last_input_ms() -> i64;
    }
}
