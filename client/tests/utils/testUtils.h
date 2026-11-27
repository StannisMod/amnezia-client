#ifndef TESTUTILS_H
#define TESTUTILS_H

#include <optional>

#include <QString>
#include "core/utils/containerEnum.h"

class SecureServersRepository;

namespace amnezia::test
{

QString getEnvValue(const QString &key);

bool isEnvValueConfigured(const QString &value);

// Logs presence/length only, never the value; no CI masking dependency.
void logEnvValueState(const QString &key);
// Offline codec/repository fixtures only; no VPN connectivity claim.
QString syntheticNativeKey(amnezia::ContainerEnumNS::DockerContainer type);

std::optional<QString> serverDescription(SecureServersRepository *repo, const QString &serverId);
std::optional<QString> serverDescriptionAt(SecureServersRepository *repo, int index);

} // namespace amnezia::test

#endif // TESTUTILS_H
