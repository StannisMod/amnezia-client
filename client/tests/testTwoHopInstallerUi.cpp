#include <QTest>
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QScopedPointer>
#include <QUuid>
#include "utils/testCoreController.h"
#include "ui/utils/pageEnum.h"
#include "ui/controllers/selfhosted/twoHopInstallUiController.h"

class TwoHopInstallerUiTest : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { PageLoader::declareQmlPageEnum(); }
    void loadsManualTopologyAndTwoHopPages_data()
    {
        QTest::addColumn<QString>("page");
        QTest::newRow("topology") << QString("PageSetupWizardTopology");
        QTest::newRow("two-hop") << QString("PageSetupWizardTwoHop");
    }
    void loadsManualTopologyAndTwoHopPages()
    {
        QFETCH(QString, page);
        SecureQSettings settings("TwoHopUi-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto *controller = core.findChild<TwoHopInstallUiController *>();
        QVERIFY(controller);
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/" + page + ".qml"));
        QVERIFY2(component.isReady(), qPrintable(component.errorString()));
        QScopedPointer<QObject> item(component.create());
        QVERIFY2(item, qPrintable(component.errorString()));
        QVERIFY(!controller->busy());
        QVERIFY(controller->pairId().isEmpty());
        QVERIFY(controller->review().isEmpty());
        settings.clearSettings();
    }
};
QTEST_MAIN(TwoHopInstallerUiTest)
#include "testTwoHopInstallerUi.moc"
