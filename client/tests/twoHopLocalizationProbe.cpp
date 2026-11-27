// Test-only preload probe: read the actual installed executable's Qt resources.
// No translator replacement, VPN calls, profile access or networking.
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QTimer>
#include <QDebug>
#include <cstdlib>

namespace {
void schedule()
{
    QTimer::singleShot(0, [] {
        const QString root = "/run/two-hop-fixture/localization-catalogs";
        bool ok = QDir().mkdir(root);
        const QStringList languages {"ru_RU", "fr_FR", "es_ES", "uk_UA", "zh_CN", "ko_KR",
                                     "hi_IN", "ar_EG", "fa_IR", "ur_PK", "th_TH", "my_MM"};
        for (const auto &language : languages) {
            QFile source(":/translations/amneziavpn_" + language + ".qm");
            QFile target(root + "/amneziavpn_" + language + ".qm");
            if (!ok || !source.open(QIODevice::ReadOnly) || source.size() <= 0
                || source.size() > 2 * 1024 * 1024
                || !target.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
                ok = false;
                qWarning("localization_probe_resource_or_output_unavailable");
                break;
            }
            const auto bytes = source.readAll();
            ok = bytes.size() == source.size() && target.write(bytes) == bytes.size() && target.flush();
        }
        QFile marker("/run/two-hop-fixture/localization-extracted");
        ok = ok && marker.open(QIODevice::WriteOnly | QIODevice::NewOnly);
        qInfo(ok ? "PASS: installed executable embedded catalogs extracted"
                 : "FAIL: installed executable catalog extraction");
        // Startup can process a nested event loop before main exec(). exit()
        // there would not terminate the later main loop. This disposable probe
        // has no VPN/session ownership; terminate only its own process.
        std::_Exit(ok ? 0 : 73);
    });
}
}
Q_COREAPP_STARTUP_FUNCTION(schedule)
