#pragma once
#include <string>
#include <string_view>
#include "WindowsMinimumBuild.h"

namespace devour::installer {
inline std::wstring plainInstallFailure(std::wstring_view code) {
    if (code == L"RB_WINDOWS_VERSION_UNSUPPORTED") return minimumWindowsMessage;
    if (code == L"RB_WINDOWS_VERSION_QUERY_FAILED")
        return L"Не удалось определить версию Windows. Точная причина записана в журнале установки. Работающая служба не остановлена.";
    if (code == L"RB_CORE_FILE_UNAVAILABLE")
        return L"Не удалось заменить обязательный файл Devour после трёх повторных попыток. Файл может быть занят приложением или проверкой антивируса. Закройте Devour, дождитесь завершения проверки, проверьте карантин и запустите Setup снова.";
    if (code == L"RB_DESKTOP_UPDATE_STOP_PENDING")
        return L"Devour is still disconnecting. Wait for the app to close, then try the update again.\n\n"
               L"Devour ещё завершает отключение. Дождитесь закрытия приложения и повторите обновление.";
    if (code == L"RB_CLIENT_REBOOT_REQUIRED" || code.find(L"CUTOVER_STOP") != code.npos ||
        code.find(L"PROCESS_TIMEOUT") != code.npos || code.find(L"SERVICE_STOP_TIMEOUT") != code.npos)
        return L"Windows ещё использует файлы Devour. Перезагрузите компьютер и запустите Setup снова.";
    if (code.find(L"POLICY") != code.npos || code == L"RB_MSI_ROLLBACK_DISABLED")
        return L"Политика Windows запрещает безопасную установку. Обратитесь к администратору, затем запустите Setup снова.";
    if (code.find(L"OWNER_SCOPE") != code.npos)
        return L"Состояние Devour принадлежит другой установке. Обратитесь к администратору; повторная попытка без исправления не поможет.";
    if (code.find(L"RECEIPT") != code.npos || code.find(L"TRANSACTION_REFUSED") != code.npos)
        return L"Не удалось безопасно восстановить предыдущую установку Devour. Обратитесь к администратору с журналом установки.";
    if (code.find(L"PIN") != code.npos || code.find(L"PRIVILEGED_SCRIPT") != code.npos || code.find(L"IMAGE_ACCESS") != code.npos)
        return L"Не удалось проверить обязательные файлы Devour. Проверьте карантин антивируса или загрузите Setup заново.";
    if (code.find(L"ROOT") != code.npos || code.find(L"PATH_REFUSED") != code.npos || code.find(L"FILE_REFUSED") != code.npos)
        return L"Не удалось проверить защищённую папку Devour. Обратитесь к администратору для восстановления её прав.";
    if (code.find(L"TARGET_USER") != code.npos || code.find(L"ACCOUNT") != code.npos)
        return L"Не удалось определить пользователя для Devour. Запустите Setup из своей обычной учётной записи Windows.";
    if (code.find(L"SCRIPT_FAILED") != code.npos)
        return L"Windows не смогла выполнить настройку Devour. Точная причина сохранена в журнале установки; передайте его администратору.";
    if (code.find(L"TIMEOUT") != code.npos || code.find(L"STOP") != code.npos)
        return L"Операция Devour не завершилась вовремя. Перезагрузите компьютер и запустите Setup снова.";
    if (code.find(L"AGENT") != code.npos || code.find(L"BOOT") != code.npos || code.find(L"SCM") != code.npos)
        return L"Не удалось запустить службу Devour. Проверьте карантин антивируса и передайте журнал установки администратору.";
    return L"Не удалось завершить установку Devour. Закройте приложение, проверьте свободное место и карантин антивируса, затем запустите Setup снова.";
}
inline bool installRetryIsUseful(std::wstring_view code, unsigned long status) noexcept {
    // An immediate repeat cannot repair a refused ownership/pin/policy or a
    // still-used native image. Only a terminal user cancel / MSI contention is
    // safe to repeat unchanged. The synchronous owner has already returned.
    return code.empty() && (status == 1618UL || status == 1602UL);
}
}
