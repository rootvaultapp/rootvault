use cxx_qt_build::{CxxQtBuilder, QmlModule};

fn main() {
    CxxQtBuilder::new_qml_module(
        QmlModule::new("io.github.rootvaultapp.Rootvault").qml_files([
            "qml/Main.qml",
            "qml/ReadablePage.qml",
            "qml/UnlockPage.qml",
            "qml/VaultsPage.qml",
            "qml/AddVaultPage.qml",
            "qml/JoiningPage.qml",
            "qml/CodeView.qml",
            "qml/VaultPage.qml",
            "qml/TagChips.qml",
            "qml/TagChip.qml",
            "qml/ItemDetail.qml",
            "qml/HistoryDialog.qml",
            "qml/EditorPage.qml",
            "qml/FieldEditor.qml",
            "qml/DateField.qml",
            "qml/ColorPicker.qml",
            "qml/TagDialog.qml",
            "qml/GeneratorPage.qml",
            "qml/GenHistoryPage.qml",
            "qml/TagsPage.qml",
            "qml/TypesPage.qml",
            "qml/TypeEditorPage.qml",
            "qml/ExportPage.qml",
            "qml/ImportPage.qml",
            "qml/AuditPage.qml",
            "qml/StorePage.qml",
            "qml/PrefsPage.qml",
            "qml/QrView.qml",
            "qml/ScanDialog.qml",
            "qml/DevicesPage.qml",
            "qml/PaperPage.qml",
            "qml/PaperRestorePage.qml",
            "qml/SecurityPage.qml",
            "qml/AlertsPage.qml",
            "qml/ForkPage.qml",
            "qml/LinksPage.qml",
        ]),
    )
    // qqc2-desktop-style (the Breeze look) needs a QApplication, which lives in QtWidgets.
    .qt_module("Widgets")
    .qt_module("QuickControls2")
    .files(["src/app.rs", "src/controller.rs"])
    .cpp_file("cpp/run.cpp")
    .build();
}
