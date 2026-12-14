#include <QJsonObject>
#include <QMetaObject>
#include <QThread>
#include <QTest>

#include "core/controllers/connectionController.h"
#include "vpnConnection.h"

using namespace amnezia;

namespace {
QThread *g_stateChangeThread = nullptr;
}

class TestConnectionController : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase() {
        // Registered by amneziaApplication in the real app; queued delivery
        // of the controller signals needs them in this process too.
        qRegisterMetaType<DockerContainer>("DockerContainer");
        qRegisterMetaType<Vpn::ConnectionState>("Vpn::ConnectionState");
    }

    // The app moves VpnConnection onto a dedicated thread before the UI
    // exists (amneziaApplication), so a connect request emitted from the GUI
    // thread must land connectToVpn on that thread. Called synchronously on
    // the caller's thread it created the protocol and its local-socket
    // controller with the wrong affinity, and the vpn-thread entries (Ipc
    // reconnects, the two-hop probe poll) then raced them: measured
    // 2026-12-14 as cross-thread timer/socket warnings ending in a heap
    // abort during the second connect cycle.
    void openConnectionRequestRunsConnectOnTheVpnThread() {
        QThread vpnThread;
        vpnThread.start();

        VpnConnection connection(nullptr, nullptr);
        connection.moveToThread(&vpnThread);
        ConnectionController controller(nullptr, nullptr, &connection);

        QObject::connect(&connection, &VpnConnection::connectionStateChanged, &connection,
                         [](Vpn::ConnectionState) { g_stateChangeThread = QThread::currentThread(); },
                         Qt::DirectConnection);

        // The same emission openConnection() performs. Repositories are null,
        // so connectToVpn reports the error and returns - but the state
        // change still records the thread the request executed on.
        QVERIFY(QMetaObject::invokeMethod(&controller, "openConnectionRequested",
            Qt::QueuedConnection, Q_ARG(QString, QStringLiteral("affinity-test")),
            Q_ARG(DockerContainer, DockerContainer::WireGuard), Q_ARG(QJsonObject, QJsonObject())));

        QTest::qWait(200);

        vpnThread.quit();
        QVERIFY(vpnThread.wait(5000));
        QVERIFY2(g_stateChangeThread == &vpnThread,
                 "connectToVpn must run on the vpn connection thread, not the caller's");
    }
};

QTEST_MAIN(TestConnectionController)
#include "testConnectionController.moc"
