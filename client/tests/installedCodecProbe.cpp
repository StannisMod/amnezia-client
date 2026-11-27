// Test-only preload: invoke the installed app's UI importer, never a linked copy.
#include <QAbstractItemModel>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QWindow>
#include <QQmlContext>
#include <QQmlEngine>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QSettings>
#include <QFile>
#include <QTimer>
#include <cstdlib>

namespace {
void require(bool ok)
{
    if (!ok) {
        qCritical("FAIL: installed codec import/storage regression");
        std::_Exit(74);
    }
}
QJsonArray records()
{
    QSettings settings;
    settings.sync();
    require(settings.status() == QSettings::NoError);
    return QJsonDocument::fromJson(settings.value("Servers/serversList").toByteArray()).array();
}
void run()
{
    QQmlContext *context = nullptr;
    for (auto *window : QGuiApplication::allWindows())
        if ((context = QQmlEngine::contextForObject(window))) break;
    require(context);
    auto *importer = context->contextProperty("ImportController").value<QObject *>();
    auto *model = qobject_cast<QAbstractItemModel *>(context->contextProperty("ServersModel").value<QObject *>());
    require(importer && model);
    const auto phase = qEnvironmentVariable("AMNEZIA_CODEC_PROBE_PHASE");
    require(phase == "import" || phase == "reopen");
    const bool reopen = phase == "reopen";
    const QString snapshotPath = "/run/codec-probe/snapshot.json";
    if (!reopen) {
        require(model->rowCount() == 0 && records().isEmpty());
        const QJsonObject subscription {
            {"airport", "InstalledSSD"}, {"port", 8388}, {"encryption", "aes-256-gcm"},
            {"password", "synthetic-ssd-password"},
            {"servers", QJsonArray {QJsonObject {{"server", "192.0.2.35"}, {"remarks", "First"}}}}
        };
        const QStringList inputs {
            "ssd://" + QString::fromLatin1(QJsonDocument(subscription).toJson(QJsonDocument::Compact).toBase64()),
            "vmess://ws+tls:11111111-2222-4333-8444-555555555555-0@192.0.2.37:443"
            "?host=example.org&path=%2Ffixture&tlsServerName=example.org&allowInsecure=false#InstalledVMessNew"
        };
        for (const auto &input : inputs) {
            bool extracted = false;
            require(QMetaObject::invokeMethod(importer, "extractConfigFromData", Qt::DirectConnection,
                                             Q_RETURN_ARG(bool, extracted), Q_ARG(QString, input)) && extracted);
            require(QMetaObject::invokeMethod(importer, "importConfig", Qt::DirectConnection));
        }
    }
    require(model->rowCount() == 2);
    const auto saved = records();
    require(saved.size() == 2);
    const auto roles = model->roleNames();
    const auto idRole = roles.key("serverId", -1);
    const auto defaultRole = roles.key("isDefault", -1);
    require(idRole >= 0 && defaultRole >= 0);
    for (int row = 0; row < 2; ++row) {
        const auto record = saved.at(row).toObject();
        const auto id = record.value("storageServerId").toString();
        require(!id.isEmpty());
        require(model->data(model->index(row, 0), idRole).toString() == id);
        require(model->data(model->index(row, 0), defaultRole).toBool() == (row == 1));
        const auto containers = saved.at(row).toObject().value("containers").toArray();
        require(containers.size() == 1);
        const auto container = containers.first().toObject();
        const auto protocol = container.value(row == 0 ? "ssxray" : "xray").toObject();
        const auto payload = QJsonDocument::fromJson(protocol.value("last_config").toString().toUtf8()).object();
        require(payload.value("inbounds").isArray() && !payload.contains("inbound"));
        const auto outbounds = payload.value("outbounds").toArray();
        require(outbounds.size() == 1);
        const auto outbound = outbounds.first().toObject();
        require(outbound.value("protocol") == (row == 0 ? "shadowsocks" : "vmess"));
        const auto settings = outbound.value("settings").toObject();
        const auto servers = settings.value(row == 0 ? "servers" : "vnext").toArray();
        require(servers.size() == 1);
        const auto server = servers.first().toObject();
        require(server.value("address") == (row == 0 ? "192.0.2.35" : "192.0.2.37"));
        require(server.value("port").toInt() == (row == 0 ? 8388 : 443));
        if (row == 0) {
            require(server.value("method") == "aes-256-gcm");
            require(server.value("password") == "synthetic-ssd-password");
        } else {
            const auto users = server.value("users").toArray();
            require(users.size() == 1);
            require(users.first().toObject().value("id") == "11111111-2222-4333-8444-555555555555");
            const auto stream = outbound.value("streamSettings").toObject();
            require(stream.value("network") == "ws" && stream.value("security") == "tls");
            require(stream.value("tlsSettings").toObject().value("serverName") == "example.org");
            require(!stream.value("tlsSettings").toObject().value("allowInsecure").toBool());
            require(stream.value("wsSettings").toObject().value("path") == "/fixture");
        }
    }
    QSettings settings;
    require(settings.value("Servers/defaultServerId").toString()
            == saved.at(1).toObject().value("storageServerId").toString());
    const QJsonObject snapshot {{"records", saved}, {"default", settings.value("Servers/defaultServerId").toString()}};
    QFile file(snapshotPath);
    if (reopen) {
        require(file.open(QIODevice::ReadOnly));
        require(QJsonDocument::fromJson(file.readAll()).object() == snapshot);
    } else {
        require(file.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        const auto bytes = QJsonDocument(snapshot).toJson();
        require(file.write(bytes) == bytes.size() && file.flush());
    }
    qInfo(reopen ? "PASS: installed codec records/model restored after process restart"
                 : "PASS: installed SSD/VMess-new UI import and persisted payloads");
    std::_Exit(0);
}
void schedule()
{
    // Wait until the actual application's QML context and settings are initialized.
    QTimer::singleShot(3000, run);
}
}
Q_COREAPP_STARTUP_FUNCTION(schedule)
