#include "rootvault-kde/cpp/run.h"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QEvent>
#include <QIcon>
#include <QMimeData>
#include <QQmlApplicationEngine>
#include <QQuickStyle>

#include <atomic>

namespace {

std::atomic<std::int64_t> g_last_input{0};

// Notes the time of every user input, for the idle lock.
class InputWatch : public QObject
{
protected:
    bool eventFilter(QObject *obj, QEvent *ev) override
    {
        switch (ev->type()) {
        case QEvent::KeyPress:
        case QEvent::MouseButtonPress:
        case QEvent::Wheel:
        case QEvent::TouchBegin:
            g_last_input.store(QDateTime::currentMSecsSinceEpoch(), std::memory_order_relaxed);
            break;
        default:
            break;
        }
        return QObject::eventFilter(obj, ev);
    }
};

}

std::int32_t run_app()
{
    static int argc = 1;
    static char name[] = "rootvault-kde";
    static char *argv[] = { name, nullptr };

    QApplication app(argc, argv);
    QApplication::setApplicationName(QStringLiteral("Rootvault"));
    QApplication::setOrganizationDomain(QStringLiteral("rootvaultapp.github.io"));
    QApplication::setDesktopFileName(QStringLiteral("io.github.rootvaultapp.Rootvault"));
    QApplication::setWindowIcon(QIcon::fromTheme(QStringLiteral("io.github.rootvaultapp.Rootvault")));
    // Breeze look on Plasma; elsewhere fall back to Qt's default style.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE")) {
        QQuickStyle::setStyle(QStringLiteral("org.kde.desktop"));
    }
    g_last_input.store(QDateTime::currentMSecsSinceEpoch());
    InputWatch watch;
    app.installEventFilter(&watch);

    QQmlApplicationEngine engine;
    QObject::connect(
        &engine, &QQmlApplicationEngine::objectCreationFailed, &app,
        []() { QCoreApplication::exit(1); }, Qt::QueuedConnection);
    engine.loadFromModule("io.github.rootvaultapp.Rootvault", "Main");
    return app.exec();
}

void set_clipboard(const QString &text, bool secret)
{
    auto *mime = new QMimeData;
    mime->setText(text);
    if (secret) {
        mime->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
    }
    QGuiApplication::clipboard()->setMimeData(mime);
}

void clear_clipboard_if(const QString &text)
{
    QClipboard *c = QGuiApplication::clipboard();
    if (c->text() == text) {
        c->clear();
    }
}

std::int64_t last_input_ms()
{
    return g_last_input.load(std::memory_order_relaxed);
}
